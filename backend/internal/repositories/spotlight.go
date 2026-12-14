package repositories

import (
	"context"
	"math"
	"strconv"
	"strings"
	"unicode"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"gorm.io/gorm"
)

const (
	DefaultSearchLimit = 50
	MaxSearchLimit     = 200
	MaxSpotlightTerms  = 20
	MaxSpotlightTokens = 64
)

// SizeFilter represents a lower or upper file size bound parsed from a Spotlight query.
type SizeFilter struct {
	Bytes     int64
	Exclusive bool // true for > / <, false for >= / <=
}

// SpotlightQuery represents parsed Spotlight search operators and remaining name terms.
type SpotlightQuery struct {
	Type      string      // "", "pdf", "image", "video", "audio", "doc", "archive", "folder"
	MinSize   *SizeFilter // > / >=
	MaxSize   *SizeFilter // < / <=
	IsE2EE    bool
	IsStarred bool
	InFolder  string   // normalized directory prefix, e.g. "/Work/"
	Terms     []string // remaining words matched with AND against original_name
}

// IncludeFolders reports whether folder records (inode/directory) are eligible to match.
func (q SpotlightQuery) IncludeFolders() bool {
	if q.Type == "folder" {
		return true
	}
	if q.Type != "" || q.IsE2EE || q.MinSize != nil || q.MaxSize != nil {
		return false
	}
	return true
}

// HasFilters reports whether the parsed query contains at least one operator or search term.
func (q SpotlightQuery) HasFilters() bool {
	return q.Type != "" ||
		q.MinSize != nil ||
		q.MaxSize != nil ||
		q.IsE2EE ||
		q.IsStarred ||
		q.InFolder != "" ||
		len(q.Terms) > 0
}

// NormalizeSearchLimit applies the default (50) and maximum cap (200) for search limits.
func NormalizeSearchLimit(limit int) int {
	if limit <= 0 {
		return DefaultSearchLimit
	}
	if limit > MaxSearchLimit {
		return MaxSearchLimit
	}
	return limit
}

// ParseSpotlightQuery parses a Spotlight search string containing operators:
//   - type:pdf | type:image | type:video | type:audio | type:doc | type:archive | type:folder
//   - >10mb, <5mb, >500kb, >1gb (also >=, <=, optional size: prefix)
//   - is:e2ee, is:starred
//   - in:<folder>
//   - Remaining words as multi-word AND terms against original_name
func ParseSpotlightQuery(raw string) SpotlightQuery {
	var q SpotlightQuery
	tokens := tokenizeSpotlightQuery(raw)

	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		lower := strings.ToLower(tok)

		// type:<kind>
		if strings.HasPrefix(lower, "type:") {
			if canonical, ok := normalizeSpotlightType(lower[len("type:"):]); ok {
				q.Type = canonical
				continue
			}
		}

		// is:<flag>
		if strings.HasPrefix(lower, "is:") {
			flag := strings.TrimSpace(lower[len("is:"):])
			switch flag {
			case "e2ee", "encrypted", "pq":
				q.IsE2EE = true
				continue
			case "starred", "star", "favorite", "fav":
				q.IsStarred = true
				continue
			}
		}

		// in:<folder>
		if strings.HasPrefix(lower, "in:") {
			folderRaw := strings.TrimSpace(tok[len("in:"):])
			if folderRaw != "" {
				if clean, err := utils.SanitizePath(folderRaw); err == nil {
					q.InFolder = normalizeDirPath(clean)
					continue
				}
			}
		}

		// Size comparisons: >10mb, <5mb, >500kb, >1gb, >=..., <=..., size:>10mb
		if isMin, sf, ok := parseSizeToken(lower); ok {
			sfCopy := sf
			if isMin {
				q.MinSize = &sfCopy
			} else {
				q.MaxSize = &sfCopy
			}
			continue
		}

		if len(q.Terms) < MaxSpotlightTerms {
			q.Terms = append(q.Terms, tok)
		}
	}

	return q
}

func tokenizeSpotlightQuery(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	var (
		tokens  []string
		cur     strings.Builder
		inQuote bool
	)

	flush := func() {
		if cur.Len() > 0 && len(tokens) < MaxSpotlightTokens {
			tokens = append(tokens, cur.String())
			cur.Reset()
		} else {
			cur.Reset()
		}
	}

	for _, r := range raw {
		if len(tokens) >= MaxSpotlightTokens {
			break
		}
		switch {
		case r == '"':
			inQuote = !inQuote
		case !inQuote && unicode.IsSpace(r):
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}

func normalizeSpotlightType(val string) (string, bool) {
	switch strings.TrimSpace(val) {
	case "pdf":
		return "pdf", true
	case "image", "images", "img", "photo", "photos":
		return "image", true
	case "video", "videos", "vid":
		return "video", true
	case "audio", "music":
		return "audio", true
	case "doc", "docs", "document", "documents", "text":
		return "doc", true
	case "archive", "archives", "zip":
		return "archive", true
	case "folder", "folders", "dir", "directory":
		return "folder", true
	default:
		return "", false
	}
}

func parseSizeToken(lower string) (isMin bool, filter SizeFilter, ok bool) {
	s := strings.TrimPrefix(lower, "size:")
	var exclusive bool
	switch {
	case strings.HasPrefix(s, ">="):
		isMin = true
		exclusive = false
		s = s[2:]
	case strings.HasPrefix(s, "<="):
		isMin = false
		exclusive = false
		s = s[2:]
	case strings.HasPrefix(s, ">"):
		isMin = true
		exclusive = true
		s = s[1:]
	case strings.HasPrefix(s, "<"):
		isMin = false
		exclusive = true
		s = s[1:]
	default:
		return false, SizeFilter{}, false
	}

	s = strings.TrimSpace(s)
	if s == "" {
		return false, SizeFilter{}, false
	}

	// Split numeric prefix (digits + optional single decimal point) from unit suffix.
	idx := 0
	dotSeen := false
	for idx < len(s) {
		c := s[idx]
		if c >= '0' && c <= '9' {
			idx++
			continue
		}
		if c == '.' && !dotSeen {
			dotSeen = true
			idx++
			continue
		}
		break
	}

	numStr := s[:idx]
	unit := strings.TrimSpace(s[idx:])
	if numStr == "" || numStr == "." {
		return false, SizeFilter{}, false
	}

	val, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
		return false, SizeFilter{}, false
	}

	var mult float64
	switch unit {
	case "", "b", "byte", "bytes":
		mult = 1
	case "k", "kb", "kib":
		mult = 1024
	case "m", "mb", "mib":
		mult = 1024 * 1024
	case "g", "gb", "gib":
		mult = 1024 * 1024 * 1024
	case "t", "tb", "tib":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		return false, SizeFilter{}, false
	}

	scaled := math.Round(val * mult)
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled < 0 || scaled > float64(math.MaxInt64) {
		return false, SizeFilter{}, false
	}

	return isMin, SizeFilter{
		Bytes:     int64(scaled),
		Exclusive: exclusive,
	}, true
}

// ApplyToDBWithContext binds ctx to db (when non-nil) and appends SpotlightQuery WHERE conditions.
func (q SpotlightQuery) ApplyToDBWithContext(ctx context.Context, db *gorm.DB) *gorm.DB {
	if db != nil && ctx != nil {
		db = db.WithContext(ctx)
	}
	return q.ApplyToDB(db)
}

// ApplyToDB appends SpotlightQuery WHERE conditions onto db.
func (q SpotlightQuery) ApplyToDB(db *gorm.DB) *gorm.DB {
	switch q.Type {
	case "folder":
		db = db.Where("mime_type = ?", "inode/directory")
	case "pdf":
		db = db.Where("COALESCE(mime_type, '') != ? AND LOWER(COALESCE(mime_type, '')) LIKE ?", "inode/directory", "application/pdf%")
	case "image":
		db = db.Where("COALESCE(mime_type, '') != ? AND LOWER(COALESCE(mime_type, '')) LIKE ?", "inode/directory", "image/%")
	case "video":
		db = db.Where("COALESCE(mime_type, '') != ? AND LOWER(COALESCE(mime_type, '')) LIKE ?", "inode/directory", "video/%")
	case "audio":
		db = db.Where("COALESCE(mime_type, '') != ? AND LOWER(COALESCE(mime_type, '')) LIKE ?", "inode/directory", "audio/%")
	case "doc":
		db = db.Where(`COALESCE(mime_type, '') != ? AND (
			LOWER(COALESCE(mime_type, '')) LIKE 'application/pdf%' OR
			LOWER(COALESCE(mime_type, '')) LIKE 'application/msword%' OR
			LOWER(COALESCE(mime_type, '')) LIKE 'application/vnd.openxmlformats-officedocument.%' OR
			LOWER(COALESCE(mime_type, '')) LIKE 'application/vnd.ms-%' OR
			LOWER(COALESCE(mime_type, '')) LIKE 'application/vnd.oasis.opendocument.%' OR
			LOWER(COALESCE(mime_type, '')) LIKE 'text/%'
		)`, "inode/directory")
	case "archive":
		db = db.Where(`COALESCE(mime_type, '') != ? AND (
			LOWER(COALESCE(mime_type, '')) IN (
				'application/zip',
				'application/x-zip-compressed',
				'application/gzip',
				'application/x-gzip',
				'application/x-tar',
				'application/x-7z-compressed',
				'application/vnd.rar',
				'application/x-rar-compressed',
				'application/x-bzip2',
				'application/x-xz',
				'application/zstd'
			) OR
			LOWER(original_name) LIKE '%.zip' OR
			LOWER(original_name) LIKE '%.tar' OR
			LOWER(original_name) LIKE '%.gz' OR
			LOWER(original_name) LIKE '%.tgz' OR
			LOWER(original_name) LIKE '%.7z' OR
			LOWER(original_name) LIKE '%.rar' OR
			LOWER(original_name) LIKE '%.bz2' OR
			LOWER(original_name) LIKE '%.xz' OR
			LOWER(original_name) LIKE '%.zst'
		)`, "inode/directory")
	default:
		if !q.IncludeFolders() {
			db = db.Where("COALESCE(mime_type, '') != ?", "inode/directory")
		}
	}

	if q.MinSize != nil {
		if q.MinSize.Exclusive {
			db = db.Where("size > ?", q.MinSize.Bytes)
		} else {
			db = db.Where("size >= ?", q.MinSize.Bytes)
		}
	}
	if q.MaxSize != nil {
		if q.MaxSize.Exclusive {
			db = db.Where("size < ?", q.MaxSize.Bytes)
		} else {
			db = db.Where("size <= ?", q.MaxSize.Bytes)
		}
	}

	if q.IsE2EE {
		db = db.Where("is_e2ee = ?", true)
	}

	if q.IsStarred {
		db = db.Where(
			`((COALESCE(mime_type, '') != 'inode/directory' AND EXISTS (SELECT 1 FROM starred_files sf WHERE sf.user_id = files.user_id AND sf.file_id = files.id)) OR (mime_type = 'inode/directory' AND EXISTS (SELECT 1 FROM starred_folders sfo WHERE sfo.user_id = files.user_id AND sfo.folder_path = (files.virtual_path || files.original_name || '/'))))`,
		)
	}

	if q.InFolder != "" {
		db = db.Where("LOWER(virtual_path) LIKE LOWER(?) ESCAPE '\\'", escapeLikePattern(q.InFolder)+"%")
	}

	terms := q.Terms
	if len(terms) > MaxSpotlightTerms {
		terms = terms[:MaxSpotlightTerms]
	}
	for _, term := range terms {
		pattern := "%" + escapeLikePattern(term) + "%"
		db = db.Where("LOWER(original_name) LIKE LOWER(?) ESCAPE '\\'", pattern)
	}

	return db
}
