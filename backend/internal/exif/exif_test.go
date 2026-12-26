package exif

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type syntheticEXIFSpec struct {
	byteOrder        binary.ByteOrder
	makeStr          string
	modelStr         string
	orientation      uint16
	dateTime         string
	dateTimeOriginal string
	pixelX           uint32
	pixelY           uint32
	latRef           string
	latDMS           [3][2]uint32
	lonRef           string
	lonDMS           [3][2]uint32
	includeGPS       bool
}

// buildSyntheticEXIFJPEG encodes a real JPEG image and injects a spec-compliant APP1 EXIF segment
// right after the JPEG SOI (0xFFD8) marker using either LittleEndian ("II") or BigEndian ("MM").
func buildSyntheticEXIFJPEG(t *testing.T, imgW, imgH int, spec syntheticEXIFSpec) []byte {
	t.Helper()

	img := image.NewRGBA(image.Rect(0, 0, imgW, imgH))
	for y := 0; y < imgH; y++ {
		for x := 0; x < imgW; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 120, G: 180, B: 240, A: 255})
		}
	}
	var jpgBuf bytes.Buffer
	if err := jpeg.Encode(&jpgBuf, img, &jpeg.Options{Quality: 75}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	rawJPEG := jpgBuf.Bytes()
	if len(rawJPEG) < 2 || rawJPEG[0] != 0xFF || rawJPEG[1] != 0xD8 {
		t.Fatalf("unexpected encoded JPEG header")
	}

	tiff := buildTIFFBlock(spec)
	app1Payload := append(append([]byte(nil), exifMagic...), tiff...)
	segLen := uint16(len(app1Payload) + 2)

	var out bytes.Buffer
	out.Write(rawJPEG[:2]) // SOI
	out.Write([]byte{0xFF, 0xE1})
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], segLen)
	out.Write(lenBuf[:])
	out.Write(app1Payload)
	out.Write(rawJPEG[2:])
	return out.Bytes()
}

type rawIFDEntry struct {
	tag   uint16
	typ   uint16
	count uint32
	data  []byte
}

func buildTIFFBlock(spec syntheticEXIFSpec) []byte {
	bo := spec.byteOrder
	var buf bytes.Buffer
	if bo == binary.LittleEndian {
		buf.WriteString("II")
	} else {
		buf.WriteString("MM")
	}
	var tmp2 [2]byte
	var tmp4 [4]byte
	bo.PutUint16(tmp2[:], 42)
	buf.Write(tmp2[:])
	bo.PutUint32(tmp4[:], 8) // IFD0 starts immediately at offset 8
	buf.Write(tmp4[:])

	encodeShort := func(v uint16) []byte {
		b := make([]byte, 2)
		bo.PutUint16(b, v)
		return b
	}
	encodeLong := func(v uint32) []byte {
		b := make([]byte, 4)
		bo.PutUint32(b, v)
		return b
	}
	encodeASCII := func(s string) []byte {
		return append([]byte(s), 0x00)
	}
	encodeRationals := func(dms [3][2]uint32) []byte {
		b := make([]byte, 24)
		for i := 0; i < 3; i++ {
			bo.PutUint32(b[i*8:i*8+4], dms[i][0])
			bo.PutUint32(b[i*8+4:i*8+8], dms[i][1])
		}
		return b
	}

	// Build Exif SubIFD entries
	var exifEntries []rawIFDEntry
	if spec.dateTimeOriginal != "" {
		d := encodeASCII(spec.dateTimeOriginal)
		exifEntries = append(exifEntries, rawIFDEntry{tag: tagDateTimeOriginal, typ: typeASCII, count: uint32(len(d)), data: d})
	}
	if spec.pixelX > 0 {
		exifEntries = append(exifEntries, rawIFDEntry{tag: tagPixelXDimension, typ: typeLong, count: 1, data: encodeLong(spec.pixelX)})
	}
	if spec.pixelY > 0 {
		exifEntries = append(exifEntries, rawIFDEntry{tag: tagPixelYDimension, typ: typeLong, count: 1, data: encodeLong(spec.pixelY)})
	}

	// Build GPS SubIFD entries
	var gpsEntries []rawIFDEntry
	if spec.includeGPS {
		latRef := encodeASCII(spec.latRef)
		lonRef := encodeASCII(spec.lonRef)
		gpsEntries = append(gpsEntries,
			rawIFDEntry{tag: tagGPSLatitudeRef, typ: typeASCII, count: uint32(len(latRef)), data: latRef},
			rawIFDEntry{tag: tagGPSLatitude, typ: typeRational, count: 3, data: encodeRationals(spec.latDMS)},
			rawIFDEntry{tag: tagGPSLongitudeRef, typ: typeASCII, count: uint32(len(lonRef)), data: lonRef},
			rawIFDEntry{tag: tagGPSLongitude, typ: typeRational, count: 3, data: encodeRationals(spec.lonDMS)},
		)
	}

	// Build IFD0 entries (reserve placeholders for Exif & GPS pointers)
	var ifd0Entries []rawIFDEntry
	if spec.makeStr != "" {
		d := encodeASCII(spec.makeStr)
		ifd0Entries = append(ifd0Entries, rawIFDEntry{tag: tagMake, typ: typeASCII, count: uint32(len(d)), data: d})
	}
	if spec.modelStr != "" {
		d := encodeASCII(spec.modelStr)
		ifd0Entries = append(ifd0Entries, rawIFDEntry{tag: tagModel, typ: typeASCII, count: uint32(len(d)), data: d})
	}
	if spec.orientation != 0 {
		ifd0Entries = append(ifd0Entries, rawIFDEntry{tag: tagOrientation, typ: typeShort, count: 1, data: encodeShort(spec.orientation)})
	}
	if spec.dateTime != "" {
		d := encodeASCII(spec.dateTime)
		ifd0Entries = append(ifd0Entries, rawIFDEntry{tag: tagDateTime, typ: typeASCII, count: uint32(len(d)), data: d})
	}

	exifPtrIdx := -1
	if len(exifEntries) > 0 {
		exifPtrIdx = len(ifd0Entries)
		ifd0Entries = append(ifd0Entries, rawIFDEntry{tag: tagExifIFDPointer, typ: typeLong, count: 1, data: encodeLong(0)})
	}
	gpsPtrIdx := -1
	if len(gpsEntries) > 0 {
		gpsPtrIdx = len(ifd0Entries)
		ifd0Entries = append(ifd0Entries, rawIFDEntry{tag: tagGPSInfoIFDPointer, typ: typeLong, count: 1, data: encodeLong(0)})
	}

	writeIFD := func(base []byte, entries []rawIFDEntry) ([]byte, uint32) {
		startOff := uint32(len(base))
		ifdSize := 2 + len(entries)*12 + 4
		out := append(base, make([]byte, ifdSize)...)
		bo.PutUint16(out[startOff:startOff+2], uint16(len(entries)))

		for i, e := range entries {
			pos := int(startOff) + 2 + i*12
			bo.PutUint16(out[pos:pos+2], e.tag)
			bo.PutUint16(out[pos+2:pos+4], e.typ)
			bo.PutUint32(out[pos+4:pos+8], e.count)
			if len(e.data) <= 4 {
				copy(out[pos+8:pos+12], e.data)
			} else {
				valOff := uint32(len(out))
				bo.PutUint32(out[pos+8:pos+12], valOff)
				out = append(out, e.data...)
			}
		}
		// nextIFDOffset = 0
		return out, startOff
	}

	raw := buf.Bytes()
	raw, ifd0Start := writeIFD(raw, ifd0Entries)

	if len(exifEntries) > 0 {
		var exifStart uint32
		raw, exifStart = writeIFD(raw, exifEntries)
		ptrPos := int(ifd0Start) + 2 + exifPtrIdx*12 + 8
		bo.PutUint32(raw[ptrPos:ptrPos+4], exifStart)
	}
	if len(gpsEntries) > 0 {
		var gpsStart uint32
		raw, gpsStart = writeIFD(raw, gpsEntries)
		ptrPos := int(ifd0Start) + 2 + gpsPtrIdx*12 + 8
		bo.PutUint32(raw[ptrPos:ptrPos+4], gpsStart)
	}

	return raw
}

func TestParse_ValidEXIFLittleAndBigEndian(t *testing.T) {
	tests := []struct {
		name string
		spec syntheticEXIFSpec
		wantLat float64
		wantLon float64
	}{
		{
			name: "LittleEndian II full EXIF + GPS (San Francisco)",
			spec: syntheticEXIFSpec{
				byteOrder:        binary.LittleEndian,
				makeStr:          "Apple",
				modelStr:         "iPhone 16 Pro",
				orientation:      6,
				dateTime:         "2026:07:15 15:00:00",
				dateTimeOriginal: "2026:07:15 14:30:45",
				pixelX:           4032,
				pixelY:           3024,
				includeGPS:       true,
				latRef:           "N",
				latDMS:           [3][2]uint32{{37, 1}, {46, 1}, {2976, 100}},
				lonRef:           "W",
				lonDMS:           [3][2]uint32{{122, 1}, {25, 1}, {984, 100}},
			},
			wantLat: 37.0 + 46.0/60.0 + 29.76/3600.0,
			wantLon: -(122.0 + 25.0/60.0 + 9.84/3600.0),
		},
		{
			name: "BigEndian MM full EXIF + Southern/Eastern GPS (Sydney)",
			spec: syntheticEXIFSpec{
				byteOrder:        binary.BigEndian,
				makeStr:          "SONY",
				modelStr:         "ILCE-7M4",
				orientation:      8,
				dateTimeOriginal: "2026:11:02 09:15:20",
				pixelX:           7008,
				pixelY:           4672,
				includeGPS:       true,
				latRef:           "S",
				latDMS:           [3][2]uint32{{33, 1}, {52, 1}, {768, 100}},
				lonRef:           "E",
				lonDMS:           [3][2]uint32{{151, 1}, {12, 1}, {3348, 100}},
			},
			wantLat: -(33.0 + 52.0/60.0 + 7.68/3600.0),
			wantLon: 151.0 + 12.0/60.0 + 33.48/3600.0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			jpg := buildSyntheticEXIFJPEG(t, 64, 48, tc.spec)
			meta, err := Parse(bytes.NewReader(jpg))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if meta.CameraMake != tc.spec.makeStr {
				t.Errorf("CameraMake = %q, want %q", meta.CameraMake, tc.spec.makeStr)
			}
			if meta.CameraModel != tc.spec.modelStr {
				t.Errorf("CameraModel = %q, want %q", meta.CameraModel, tc.spec.modelStr)
			}
			if meta.Orientation != int(tc.spec.orientation) {
				t.Errorf("Orientation = %d, want %d", meta.Orientation, tc.spec.orientation)
			}
			wantTime, _ := time.Parse("2006:01:02 15:04:05", tc.spec.dateTimeOriginal)
			if meta.TakenAt == nil || !meta.TakenAt.Equal(wantTime.UTC()) {
				t.Errorf("TakenAt = %v, want %v", meta.TakenAt, wantTime.UTC())
			}
			if meta.Width != int(tc.spec.pixelX) || meta.Height != int(tc.spec.pixelY) {
				t.Errorf("dimensions = %dx%d, want %dx%d", meta.Width, meta.Height, tc.spec.pixelX, tc.spec.pixelY)
			}
			if meta.GPSLat == nil || math.Abs(*meta.GPSLat-tc.wantLat) > 1e-6 {
				t.Errorf("GPSLat = %v, want %.6f", meta.GPSLat, tc.wantLat)
			}
			if meta.GPSLon == nil || math.Abs(*meta.GPSLon-tc.wantLon) > 1e-6 {
				t.Errorf("GPSLon = %v, want %.6f", meta.GPSLon, tc.wantLon)
			}
		})
	}
}

func TestParse_DecodeConfigFallbackForPNGGIFAndPlainJPEG(t *testing.T) {
	// PNG fallback
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, image.NewRGBA(image.Rect(0, 0, 320, 180))); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	pngMeta, err := Parse(bytes.NewReader(pngBuf.Bytes()))
	if err != nil {
		t.Fatalf("Parse(PNG): %v", err)
	}
	if pngMeta.Width != 320 || pngMeta.Height != 180 {
		t.Fatalf("PNG dimensions = %dx%d, want 320x180", pngMeta.Width, pngMeta.Height)
	}

	// GIF fallback
	var gifBuf bytes.Buffer
	if err := gif.Encode(&gifBuf, image.NewPaletted(image.Rect(0, 0, 120, 90), color.Palette{color.Black, color.White}), nil); err != nil {
		t.Fatalf("gif.Encode: %v", err)
	}
	gifMeta, err := Parse(bytes.NewReader(gifBuf.Bytes()))
	if err != nil {
		t.Fatalf("Parse(GIF): %v", err)
	}
	if gifMeta.Width != 120 || gifMeta.Height != 90 {
		t.Fatalf("GIF dimensions = %dx%d, want 120x90", gifMeta.Width, gifMeta.Height)
	}

	// JPEG with EXIF DateTime fallback (no DateTimeOriginal, no PixelX/Y -> falls back to DecodeConfig)
	jpg := buildSyntheticEXIFJPEG(t, 200, 100, syntheticEXIFSpec{
		byteOrder:   binary.LittleEndian,
		makeStr:     "Canon",
		orientation: 1,
		dateTime:    "2025:05:10 12:00:00",
	})
	jpgMeta, err := Parse(bytes.NewReader(jpg))
	if err != nil {
		t.Fatalf("Parse(JPEG fallback): %v", err)
	}
	if jpgMeta.Width != 200 || jpgMeta.Height != 100 {
		t.Fatalf("JPEG fallback dimensions = %dx%d, want 200x100", jpgMeta.Width, jpgMeta.Height)
	}
	if jpgMeta.TakenAt == nil || jpgMeta.TakenAt.Year() != 2025 {
		t.Fatalf("expected fallback IFD0 DateTime year 2025, got %v", jpgMeta.TakenAt)
	}
}

func TestParse_MalformedAndAdversarialInputsNeverPanic(t *testing.T) {
	// Construct circular IFD0 -> ExifIFDPointer pointing back to offset 8 (IFD0 itself!).
	circularTIFF := func() []byte {
		var b bytes.Buffer
		b.WriteString("II")
		b.Write([]byte{42, 0})
		b.Write([]byte{8, 0, 0, 0}) // IFD0 offset = 8
		b.Write([]byte{1, 0})       // 1 entry
		// tag=0x8769 (ExifIFDPointer), type=4 (LONG), count=1, value=8 (circular!)
		b.Write([]byte{0x69, 0x87, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00})
		b.Write([]byte{0, 0, 0, 0})
		payload := append(append([]byte(nil), exifMagic...), b.Bytes()...)
		var out bytes.Buffer
		out.Write([]byte{0xFF, 0xD8, 0xFF, 0xE1})
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(payload)+2))
		out.Write(l[:])
		out.Write(payload)
		return out.Bytes()
	}()

	// Construct huge offset / count overflow attempt.
	hugeOffsets := func() []byte {
		var b bytes.Buffer
		b.WriteString("MM")
		b.Write([]byte{0, 42})
		b.Write([]byte{0, 0, 0, 8})
		b.Write([]byte{0, 2}) // 2 entries
		// Entry 1: Make with count=0xFFFFFFFF, offset=0xFFFFFFFE
		b.Write([]byte{0x01, 0x0F, 0x00, 0x02, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE})
		// Entry 2: GPS ptr pointing out of bounds 0x7FFFFFFF
		b.Write([]byte{0x88, 0x25, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x7F, 0xFF, 0xFF, 0xFF})
		b.Write([]byte{0, 0, 0, 0})
		payload := append(append([]byte(nil), exifMagic...), b.Bytes()...)
		var out bytes.Buffer
		out.Write([]byte{0xFF, 0xD8, 0xFF, 0xE1})
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(payload)+2))
		out.Write(l[:])
		out.Write(payload)
		return out.Bytes()
	}()

	// Zero-denominator GPS rational (must not divide by zero or produce NaN/Inf).
	zeroDenGPS := buildSyntheticEXIFJPEG(t, 32, 32, syntheticEXIFSpec{
		byteOrder:  binary.LittleEndian,
		includeGPS: true,
		latRef:     "N",
		latDMS:     [3][2]uint32{{37, 1}, {46, 0}, {10, 1}},
		lonRef:     "W",
		lonDMS:     [3][2]uint32{{122, 0}, {25, 1}, {10, 1}},
	})
	metaZeroDen, err := Parse(bytes.NewReader(zeroDenGPS))
	if err != nil {
		t.Fatalf("zero-denominator GPS should still parse image cleanly, got %v", err)
	}
	if metaZeroDen.GPSLat != nil || metaZeroDen.GPSLon != nil {
		t.Fatalf("expected nil GPS for zero denominators, got lat=%v lon=%v", metaZeroDen.GPSLat, metaZeroDen.GPSLon)
	}

	malformedCases := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"random garbage", []byte("not an image at all")},
		{"SOI only", []byte{0xFF, 0xD8}},
		{"truncated marker", []byte{0xFF, 0xD8, 0xFF}},
		{"APP1 segLen < 2", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x01}},
		{"APP1 truncated payload", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0x05, 0x00, 'E', 'x', 'i', 'f', 0, 0}},
		{"bad TIFF magic", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10, 'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 0x99, 0x00, 8, 0, 0, 0}},
		{"bad TIFF endian", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10, 'E', 'x', 'i', 'f', 0, 0, 'X', 'Y', 42, 0, 8, 0, 0, 0}},
		{"out-of-bounds IFD0 offset", []byte{0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x10, 'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 42, 0, 0xFF, 0xFF, 0xFF, 0xFF}},
		{"circular IFD loop", circularTIFF},
		{"huge offsets and counts", hugeOffsets},
	}

	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Parse panicked on %s: %v", tc.name, r)
				}
			}()
			_, _ = Parse(bytes.NewReader(tc.data))
		})
	}
}

func TestParse_UTF8TruncationAndInvalidByteSanitization(t *testing.T) {
	cases := []struct {
		name      string
		makeStr   string
		modelStr  string
		wantMake  string // optional substring check
		wantModel string // optional substring check
	}{
		{
			name:      "Cyrillic >128 bytes with odd byte offset",
			makeStr:   "A" + strings.Repeat("Ж", 80), // 1 + 160 = 161 bytes; byte 128 splits a 2-byte rune
			modelStr:  strings.Repeat("Камера", 30),
			wantMake:  "AЖЖЖ",
			wantModel: "Камера",
		},
		{
			name:      "CJK >128 bytes",
			makeStr:   strings.Repeat("キヤノン", 30), // 360 bytes (3 bytes/rune)
			modelStr:  "X" + strings.Repeat("カメラ", 30),
			wantMake:  "キヤノン",
			wantModel: "Xカメラ",
		},
		{
			name:      "Emoji >128 bytes with offset",
			makeStr:   "AB" + strings.Repeat("📷", 40), // 2 + 160 = 162 bytes (4 bytes/rune)
			modelStr:  "Z" + strings.Repeat("📸", 40),
			wantMake:  "AB📷",
			wantModel: "Z📸",
		},
		{
			name:      "Raw invalid Latin-1 and broken UTF-8 bytes plus control chars",
			makeStr:   string([]byte{'C', 'a', 'n', 'o', 'n', 0xe9, ' ', 0xff, 0xfe, 0x01, 0x1f, 0x7f, 'P', 'r', 'o'}),
			modelStr:  string([]byte{'M', 'o', 'd', 'e', 'l', '-', 0xe4, 0xb8, ' ', 0xf0, 0x9f, 0x93, 'X', 0x80, '9'}),
			wantMake:  "Canon Pro",
			wantModel: "Model- X9",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			jpg := buildSyntheticEXIFJPEG(t, 32, 32, syntheticEXIFSpec{
				byteOrder: binary.LittleEndian,
				makeStr:   tc.makeStr,
				modelStr:  tc.modelStr,
			})
			meta, err := Parse(bytes.NewReader(jpg))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if len(meta.CameraMake) > maxCameraFieldLen {
				t.Fatalf("CameraMake len=%d exceeds %d", len(meta.CameraMake), maxCameraFieldLen)
			}
			if len(meta.CameraModel) > maxCameraFieldLen {
				t.Fatalf("CameraModel len=%d exceeds %d", len(meta.CameraModel), maxCameraFieldLen)
			}
			if !utf8.ValidString(meta.CameraMake) {
				t.Fatalf("CameraMake is not valid UTF-8: %x", []byte(meta.CameraMake))
			}
			if !utf8.ValidString(meta.CameraModel) {
				t.Fatalf("CameraModel is not valid UTF-8: %x", []byte(meta.CameraModel))
			}
			if tc.wantMake != "" && !strings.Contains(meta.CameraMake, tc.wantMake) {
				t.Fatalf("CameraMake = %q, want substring %q", meta.CameraMake, tc.wantMake)
			}
			if tc.wantModel != "" && !strings.Contains(meta.CameraModel, tc.wantModel) {
				t.Fatalf("CameraModel = %q, want substring %q", meta.CameraModel, tc.wantModel)
			}
		})
	}

	// Direct truncateString invariants on edge cases.
	for _, s := range []string{
		"A" + strings.Repeat("Ж", 80),
		strings.Repeat("日", 60),
		"X" + strings.Repeat("📷", 40),
		string([]byte{0xff, 'a', 0xfe, 'b', 0xc3}),
	} {
		out := truncateString(s, maxCameraFieldLen)
		if len(out) > maxCameraFieldLen || !utf8.ValidString(out) {
			t.Fatalf("truncateString(%x) produced len=%d valid=%v", []byte(s), len(out), utf8.ValidString(out))
		}
	}
	if got := truncateString("abc", 0); got != "" {
		t.Fatalf("truncateString(maxBytes=0) = %q, want empty", got)
	}
}

