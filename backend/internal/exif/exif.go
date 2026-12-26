package exif

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	_ "golang.org/x/image/webp"
)

const (
	maxParseBytes     = 512 * 1024 // 512 KiB safety cap when reading headers
	maxIFDEntries     = 512
	maxVisitedIFDs    = 16
	maxTagValueBytes  = 64 * 1024
	maxCameraFieldLen = 128

	// TIFF / EXIF tag IDs
	tagMake              uint16 = 0x010F
	tagModel             uint16 = 0x0110
	tagOrientation       uint16 = 0x0112
	tagDateTime          uint16 = 0x0132
	tagExifIFDPointer    uint16 = 0x8769
	tagGPSInfoIFDPointer uint16 = 0x8825

	// Exif SubIFD tag IDs
	tagDateTimeOriginal  uint16 = 0x9003
	tagDateTimeDigitized uint16 = 0x9004
	tagPixelXDimension   uint16 = 0xA002
	tagPixelYDimension   uint16 = 0xA003

	// GPS SubIFD tag IDs
	tagGPSLatitudeRef  uint16 = 0x0001
	tagGPSLatitude     uint16 = 0x0002
	tagGPSLongitudeRef uint16 = 0x0003
	tagGPSLongitude    uint16 = 0x0004

	// TIFF data types
	typeByte      uint16 = 1
	typeASCII     uint16 = 2
	typeShort     uint16 = 3
	typeLong      uint16 = 4
	typeRational  uint16 = 5
	typeUndefined uint16 = 7
	typeSLong     uint16 = 9
	typeSRational uint16 = 10
)

var (
	exifMagic = []byte("Exif\x00\x00")

	ErrNoMetadata = errors.New("exif: no image or EXIF metadata found")
)

// Metadata holds extracted EXIF camera/capture/GPS metadata and image dimensions.
type Metadata struct {
	TakenAt     *time.Time
	CameraMake  string
	CameraModel string
	Width       int
	Height      int
	Orientation int
	GPSLat      *float64
	GPSLon      *float64
}

// Parse reads up to 512 KiB from r and extracts JPEG EXIF metadata (IFD0, ExifIFD, GPSIFD)
// along with image dimensions, falling back to image.DecodeConfig for JPEG/PNG/WebP/GIF.
// Truncated, malformed, or adversarial inputs are strictly bounds-checked and never panic.
func Parse(r io.Reader) (*Metadata, error) {
	if r == nil {
		return nil, errors.New("exif: nil reader")
	}

	buf, err := io.ReadAll(io.LimitReader(r, maxParseBytes))
	if err != nil {
		return nil, err
	}
	if len(buf) == 0 {
		return nil, ErrNoMetadata
	}

	meta := &Metadata{}
	parsedEXIF := false

	if len(buf) >= 2 && buf[0] == 0xFF && buf[1] == 0xD8 {
		parsedEXIF = parseJPEGEXIF(buf, meta)
	}

	parsedDim := false
	if meta.Width <= 0 || meta.Height <= 0 {
		if cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(buf)); cfgErr == nil {
			if cfg.Width > 0 && cfg.Height > 0 {
				meta.Width = cfg.Width
				meta.Height = cfg.Height
				parsedDim = true
			}
		}
	}

	if !parsedEXIF && !parsedDim {
		return nil, ErrNoMetadata
	}
	return meta, nil
}

// parseJPEGEXIF scans JPEG markers for APP1 (0xFFE1) carrying an "Exif\x00\x00" TIFF block.
func parseJPEGEXIF(data []byte, meta *Metadata) bool {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return false
	}

	pos := 2
	for pos < len(data) {
		if data[pos] != 0xFF {
			return false
		}
		// Skip one or more 0xFF fill bytes before marker code.
		for pos < len(data) && data[pos] == 0xFF {
			pos++
		}
		if pos >= len(data) {
			return false
		}

		marker := data[pos]
		pos++

		// Standalone markers without length field.
		if marker == 0x00 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8) {
			continue
		}
		// End of Image or Start of Scan: stop scanning metadata headers.
		if marker == 0xD9 || marker == 0xDA {
			break
		}

		if len(data)-pos < 2 {
			return false
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		pos += 2
		if segLen < 2 {
			return false
		}
		payloadLen := segLen - 2
		if payloadLen > len(data)-pos {
			return false
		}

		seg := data[pos : pos+payloadLen]
		pos += payloadLen

		if marker == 0xE1 && len(seg) >= len(exifMagic) && bytes.Equal(seg[:len(exifMagic)], exifMagic) {
			if parseTIFF(seg[len(exifMagic):], meta) {
				return true
			}
		}
	}
	return false
}

func parseTIFF(tiff []byte, meta *Metadata) bool {
	if len(tiff) < 8 {
		return false
	}

	var bo binary.ByteOrder
	switch {
	case tiff[0] == 'I' && tiff[1] == 'I':
		bo = binary.LittleEndian
	case tiff[0] == 'M' && tiff[1] == 'M':
		bo = binary.BigEndian
	default:
		return false
	}

	if bo.Uint16(tiff[2:4]) != 42 {
		return false
	}

	ifd0Offset := bo.Uint32(tiff[4:8])
	visited := make(map[uint32]bool)

	var (
		exifIFDOffset uint32
		gpsIFDOffset  uint32
		hasExifPtr    bool
		hasGPSPtr     bool
		ifd0DateTime  *time.Time
		exifOrigTime  *time.Time
		exifDigTime   *time.Time
	)

	ok := walkIFD(tiff, bo, ifd0Offset, visited, func(tag, typ uint16, count uint32, val []byte) {
		switch tag {
		case tagMake:
			if s := parseTIFFASCII(val); s != "" {
				meta.CameraMake = truncateString(s, maxCameraFieldLen)
			}
		case tagModel:
			if s := parseTIFFASCII(val); s != "" {
				meta.CameraModel = truncateString(s, maxCameraFieldLen)
			}
		case tagOrientation:
			if v, ok := parseTIFFUint(bo, typ, val); ok && v >= 1 && v <= 8 {
				meta.Orientation = int(v)
			}
		case tagDateTime:
			if t, ok := parseEXIFTime(parseTIFFASCII(val)); ok {
				ifd0DateTime = &t
			}
		case tagExifIFDPointer:
			if v, ok := parseTIFFUint(bo, typ, val); ok && v > 0 {
				exifIFDOffset = v
				hasExifPtr = true
			}
		case tagGPSInfoIFDPointer:
			if v, ok := parseTIFFUint(bo, typ, val); ok && v > 0 {
				gpsIFDOffset = v
				hasGPSPtr = true
			}
		}
	})
	if !ok {
		return false
	}

	if hasExifPtr {
		walkIFD(tiff, bo, exifIFDOffset, visited, func(tag, typ uint16, count uint32, val []byte) {
			switch tag {
			case tagDateTimeOriginal:
				if t, ok := parseEXIFTime(parseTIFFASCII(val)); ok {
					exifOrigTime = &t
				}
			case tagDateTimeDigitized:
				if t, ok := parseEXIFTime(parseTIFFASCII(val)); ok {
					exifDigTime = &t
				}
			case tagPixelXDimension:
				if v, ok := parseTIFFUint(bo, typ, val); ok && v > 0 && v <= math.MaxInt32 {
					meta.Width = int(v)
				}
			case tagPixelYDimension:
				if v, ok := parseTIFFUint(bo, typ, val); ok && v > 0 && v <= math.MaxInt32 {
					meta.Height = int(v)
				}
			}
		})
	}

	switch {
	case exifOrigTime != nil:
		meta.TakenAt = exifOrigTime
	case exifDigTime != nil:
		meta.TakenAt = exifDigTime
	case ifd0DateTime != nil:
		meta.TakenAt = ifd0DateTime
	}

	if hasGPSPtr {
		var (
			latRef string
			lonRef string
			latVal float64
			lonVal float64
			hasLat bool
			hasLon bool
		)
		walkIFD(tiff, bo, gpsIFDOffset, visited, func(tag, typ uint16, count uint32, val []byte) {
			switch tag {
			case tagGPSLatitudeRef:
				latRef = strings.ToUpper(parseTIFFASCII(val))
			case tagGPSLatitude:
				if d, ok := parseGPSDMS(bo, typ, count, val); ok {
					latVal = d
					hasLat = true
				}
			case tagGPSLongitudeRef:
				lonRef = strings.ToUpper(parseTIFFASCII(val))
			case tagGPSLongitude:
				if d, ok := parseGPSDMS(bo, typ, count, val); ok {
					lonVal = d
					hasLon = true
				}
			}
		})

		if hasLat {
			if strings.HasPrefix(latRef, "S") {
				latVal = -math.Abs(latVal)
			} else if strings.HasPrefix(latRef, "N") {
				latVal = math.Abs(latVal)
			}
			if !math.IsNaN(latVal) && !math.IsInf(latVal, 0) && latVal >= -90 && latVal <= 90 {
				v := latVal
				meta.GPSLat = &v
			}
		}
		if hasLon {
			if strings.HasPrefix(lonRef, "W") {
				lonVal = -math.Abs(lonVal)
			} else if strings.HasPrefix(lonRef, "E") {
				lonVal = math.Abs(lonVal)
			}
			if !math.IsNaN(lonVal) && !math.IsInf(lonVal, 0) && lonVal >= -180 && lonVal <= 180 {
				v := lonVal
				meta.GPSLon = &v
			}
		}
	}

	return true
}

func walkIFD(
	tiff []byte,
	bo binary.ByteOrder,
	offset uint32,
	visited map[uint32]bool,
	fn func(tag, typ uint16, count uint32, val []byte),
) bool {
	if visited[offset] || len(visited) >= maxVisitedIFDs {
		return false
	}
	if uint64(offset)+2 > uint64(len(tiff)) {
		return false
	}
	visited[offset] = true

	numEntries := int(bo.Uint16(tiff[offset : offset+2]))
	if numEntries < 0 || numEntries > maxIFDEntries {
		return false
	}

	entriesStart := uint64(offset) + 2
	entriesBytes := uint64(numEntries) * 12
	if entriesStart > uint64(len(tiff)) || entriesBytes > uint64(len(tiff))-entriesStart {
		return false
	}

	for i := 0; i < numEntries; i++ {
		entryOff := entriesStart + uint64(i)*12
		tag := bo.Uint16(tiff[entryOff : entryOff+2])
		typ := bo.Uint16(tiff[entryOff+2 : entryOff+4])
		count := bo.Uint32(tiff[entryOff+4 : entryOff+8])
		valOrOff := tiff[entryOff+8 : entryOff+12]

		typeSize := tiffTypeSize(typ)
		if typeSize == 0 || count == 0 {
			continue
		}
		totalBytes := uint64(count) * uint64(typeSize)
		if totalBytes > maxTagValueBytes {
			continue
		}

		var val []byte
		if totalBytes <= 4 {
			val = valOrOff[:totalBytes]
		} else {
			valOffset := uint64(bo.Uint32(valOrOff))
			if valOffset > uint64(len(tiff)) || totalBytes > uint64(len(tiff))-valOffset {
				continue
			}
			val = tiff[valOffset : valOffset+totalBytes]
		}

		fn(tag, typ, count, val)
	}
	return true
}

func tiffTypeSize(typ uint16) int {
	switch typ {
	case typeByte, typeASCII, typeUndefined:
		return 1
	case typeShort:
		return 2
	case typeLong, typeSLong:
		return 4
	case typeRational, typeSRational:
		return 8
	default:
		return 0
	}
}

func parseTIFFUint(bo binary.ByteOrder, typ uint16, val []byte) (uint32, bool) {
	switch typ {
	case typeShort:
		if len(val) < 2 {
			return 0, false
		}
		return uint32(bo.Uint16(val[:2])), true
	case typeLong:
		if len(val) < 4 {
			return 0, false
		}
		return bo.Uint32(val[:4]), true
	case typeSLong:
		if len(val) < 4 {
			return 0, false
		}
		v := int32(bo.Uint32(val[:4]))
		if v < 0 {
			return 0, false
		}
		return uint32(v), true
	default:
		return 0, false
	}
}

func parseTIFFASCII(val []byte) string {
	if idx := bytes.IndexByte(val, 0); idx >= 0 {
		val = val[:idx]
	}
	valid := strings.ToValidUTF8(string(val), "")
	var b strings.Builder
	b.Grow(len(valid))
	for _, r := range valid {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func parseEXIFTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "0000:00:00") {
		return time.Time{}, false
	}
	for _, layout := range []string{
		"2006:01:02 15:04:05",
		"2006-01-02 15:04:05",
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func parseGPSDMS(bo binary.ByteOrder, typ uint16, count uint32, val []byte) (float64, bool) {
	if (typ != typeRational && typ != typeSRational) || count < 3 || len(val) < 24 {
		return 0, false
	}

	var parts [3]float64
	for i := 0; i < 3; i++ {
		off := i * 8
		if typ == typeSRational {
			num := int32(bo.Uint32(val[off : off+4]))
			den := int32(bo.Uint32(val[off+4 : off+8]))
			if den == 0 {
				return 0, false
			}
			parts[i] = float64(num) / float64(den)
		} else {
			num := bo.Uint32(val[off : off+4])
			den := bo.Uint32(val[off+4 : off+8])
			if den == 0 {
				return 0, false
			}
			parts[i] = float64(num) / float64(den)
		}
		if math.IsNaN(parts[i]) || math.IsInf(parts[i], 0) {
			return 0, false
		}
	}

	return parts[0] + parts[1]/60.0 + parts[2]/3600.0, true
}

func truncateString(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if len(s) <= maxBytes {
		return s
	}
	n := 0
	for n < len(s) {
		_, size := utf8.DecodeRuneInString(s[n:])
		if size <= 0 || n+size > maxBytes {
			break
		}
		n += size
	}
	return s[:n]
}
