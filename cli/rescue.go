package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	RescueManifestFormat       = "0x40-manifest-v1"
	RescueManifestFormatV2     = "0x40-rescue-manifest-v2"
	RescueManifestObjectKey    = "_0x40/manifest.enc"
	RescueManifestContextLabel = "0x40-manifest-v1"

	rescueManifestV2HeaderSize   = 8 + 4             // Magic "0X40RMV2" (8B) + 4B BE uncompressed header/KEK JSON len
	maxDecompressedManifestBytes = 512 * 1024 * 1024 // 512 MiB gzip bomb guard
)

var rescueManifestV2Magic = [8]byte{'0', 'X', '4', '0', 'R', 'M', 'V', '2'}

// RescueManifest mirrors the full _0x40/manifest.enc disaster-recovery schema.
type RescueManifest struct {
	Format          string                  `json:"format"`
	GeneratedAt     time.Time               `json:"generated_at"`
	InstanceVersion string                  `json:"instance_version"`
	StorageBackend  string                  `json:"storage_backend"`
	KEKs            []RescueManifestKEK     `json:"keks"`
	Users           []RescueManifestUser    `json:"users"`
	Files           []RescueManifestFile    `json:"files"`
	Versions        []RescueManifestVersion `json:"versions"`
}

// RescueManifestHeader mirrors backend/internal/services.RescueManifestHeader:
// the uncompressed JSON prefix in v2 framed manifests (isolating KEKs from gzip
// compression over attacker-controlled filenames to prevent CRIME/BREACH leaks).
type RescueManifestHeader struct {
	Format          string              `json:"format"`
	GeneratedAt     time.Time           `json:"generated_at"`
	InstanceVersion string              `json:"instance_version"`
	StorageBackend  string              `json:"storage_backend"`
	KEKs            []RescueManifestKEK `json:"keks"`
}

// RescueManifestCatalog mirrors backend/internal/services.RescueManifestCatalog:
// the separately gzip-compressed catalog section in v2 framed manifests.
type RescueManifestCatalog struct {
	Users    []RescueManifestUser    `json:"users"`
	Files    []RescueManifestFile    `json:"files"`
	Versions []RescueManifestVersion `json:"versions"`
}

// RescueManifestKEK represents an unwrapped 32-byte KEK entry in the encrypted manifest.
type RescueManifestKEK struct {
	KEKID  uint32 `json:"kek_id"`
	KeyB64 string `json:"key_b64"`
}

// RescueManifestUser represents a user record in the encrypted manifest.
type RescueManifestUser struct {
	ID       uint   `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email"`
}

// RescueManifestFile represents an active file record in the encrypted manifest.
type RescueManifestFile struct {
	ID               string    `json:"id"`
	UserID           uint      `json:"user_id"`
	Username         string    `json:"username"`
	VirtualPath      string    `json:"virtual_path"`
	OriginalName     string    `json:"original_name"`
	ObjectKey        string    `json:"object_key"`
	SHA256           string    `json:"sha256"`
	Size             int64     `json:"size"`
	MimeType         string    `json:"mime_type"`
	IsE2EE           bool      `json:"is_e2ee"`
	PQKeyFingerprint string    `json:"pq_key_fingerprint"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// RescueManifestVersion represents a historical file version record in the encrypted manifest.
type RescueManifestVersion struct {
	ID            string    `json:"id"`
	FileID        string    `json:"file_id"`
	UserID        uint      `json:"user_id"`
	Username      string    `json:"username"`
	VersionNumber int       `json:"version_number"`
	VirtualPath   string    `json:"virtual_path"`
	OriginalName  string    `json:"original_name"`
	ObjectKey     string    `json:"object_key"`
	SHA256        string    `json:"sha256"`
	Size          int64     `json:"size"`
	CreatedAt     time.Time `json:"created_at"`
}

// SealRescueManifest encodes a RescueManifest into the v2.13.0 CRIME/BREACH-safe wire format:
// [Magic "0X40RMV2" (8B) | 4B BE uncompressed header/KEK JSON len | uncompressed RescueManifestHeader JSON | gzip(RescueManifestCatalog JSON)],
// sealed inside a hybrid X25519 + ML-KEM-768 envelope for _0x40/manifest.enc.
func SealRescueManifest(pub *HybridPublicKey, m *RescueManifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("rescue: manifest is nil")
	}
	keks := m.KEKs
	if keks == nil {
		keks = []RescueManifestKEK{}
	}
	format := m.Format
	if format == "" || format == RescueManifestFormat {
		format = RescueManifestFormatV2
	}
	hdr := RescueManifestHeader{
		Format:          format,
		GeneratedAt:     m.GeneratedAt,
		InstanceVersion: m.InstanceVersion,
		StorageBackend:  m.StorageBackend,
		KEKs:            keks,
	}
	hdrJSON, err := json.Marshal(&hdr)
	if err != nil {
		return nil, fmt.Errorf("rescue: marshal manifest header: %w", err)
	}
	defer clear(hdrJSON)

	catalog := RescueManifestCatalog{
		Users:    m.Users,
		Files:    m.Files,
		Versions: m.Versions,
	}
	catJSON, err := json.Marshal(&catalog)
	if err != nil {
		return nil, fmt.Errorf("rescue: marshal manifest catalog: %w", err)
	}
	defer clear(catJSON)

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(catJSON); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("rescue: gzip manifest catalog: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("rescue: close manifest catalog gzip: %w", err)
	}
	gzCat := gzBuf.Bytes()
	defer clear(gzCat)

	payload := make([]byte, rescueManifestV2HeaderSize+len(hdrJSON)+len(gzCat))
	defer clear(payload)
	copy(payload[0:8], rescueManifestV2Magic[:])
	binary.BigEndian.PutUint32(payload[8:12], uint32(len(hdrJSON)))
	copy(payload[12:12+len(hdrJSON)], hdrJSON)
	copy(payload[12+len(hdrJSON):], gzCat)

	return SealHybrid(pub, RescueManifestContextLabel, []byte(RescueManifestObjectKey), payload)
}

// SealRescueManifestV1 encodes a RescueManifest using the legacy v1 whole-JSON gzip format
// (retained for backward-compatibility testing).
func SealRescueManifestV1(pub *HybridPublicKey, m *RescueManifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("rescue: manifest is nil")
	}
	rawJSON, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("rescue: marshal manifest: %w", err)
	}
	defer clear(rawJSON)

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(rawJSON); err != nil {
		_ = gz.Close()
		return nil, fmt.Errorf("rescue: gzip manifest: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("rescue: close manifest gzip: %w", err)
	}
	compressed := gzBuf.Bytes()
	defer clear(compressed)

	return SealHybrid(pub, RescueManifestContextLabel, []byte(RescueManifestObjectKey), compressed)
}

func parseManifestV2Header(hdrJSON []byte) (RescueManifestHeader, error) {
	trimmed := bytes.TrimSpace(hdrJSON)
	if len(trimmed) == 0 {
		return RescueManifestHeader{KEKs: []RescueManifestKEK{}}, nil
	}
	if trimmed[0] == '[' {
		var keks []RescueManifestKEK
		if err := json.Unmarshal(trimmed, &keks); err != nil {
			return RescueManifestHeader{}, fmt.Errorf("failed to parse v2 manifest KEK JSON array: %w", err)
		}
		return RescueManifestHeader{KEKs: keks}, nil
	}
	var hdr RescueManifestHeader
	if err := json.Unmarshal(trimmed, &hdr); err != nil {
		return RescueManifestHeader{}, fmt.Errorf("failed to parse v2 manifest header JSON: %w", err)
	}
	return hdr, nil
}

func gunzipManifestBounded(compressed []byte, maxBytes int64) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("failed to decompress %s: %w", RescueManifestObjectKey, err)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, maxBytes+1)
	plainJSON, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read decompressed %s: %w", RescueManifestObjectKey, err)
	}
	if int64(len(plainJSON)) > maxBytes {
		clear(plainJSON)
		return nil, fmt.Errorf("decompressed manifest exceeds safety limit of %d bytes", maxBytes)
	}
	return plainJSON, nil
}

// OpenRescueManifest decrypts and parses an encrypted _0x40/manifest.enc blob,
// seamlessly supporting both v2.13.0 CRIME/BREACH-safe ("0X40RMV2") manifests
// and legacy v1 gzipped manifests.
func OpenRescueManifest(priv *HybridPrivateKey, raw []byte) (*RescueManifest, error) {
	payload, err := OpenHybrid(priv, RescueManifestContextLabel, []byte(RescueManifestObjectKey), raw)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt %s: %w", RescueManifestObjectKey, err)
	}
	defer clear(payload)

	var manifest RescueManifest
	if bytes.HasPrefix(payload, rescueManifestV2Magic[:]) {
		if len(payload) < rescueManifestV2HeaderSize {
			return nil, fmt.Errorf("truncated v2 manifest header (%d bytes)", len(payload))
		}
		hdrLen := binary.BigEndian.Uint32(payload[8:12])
		if hdrLen == 0 || uint64(hdrLen) > uint64(len(payload)-rescueManifestV2HeaderSize) {
			return nil, fmt.Errorf("invalid v2 manifest header length %d (payload has %d remaining bytes)", hdrLen, len(payload)-rescueManifestV2HeaderSize)
		}
		if int64(hdrLen) > maxDecompressedManifestBytes {
			return nil, fmt.Errorf("v2 manifest header section exceeds safety limit of %d bytes", maxDecompressedManifestBytes)
		}
		hdrEnd := rescueManifestV2HeaderSize + int(hdrLen)
		hdr, err := parseManifestV2Header(payload[rescueManifestV2HeaderSize:hdrEnd])
		if err != nil {
			return nil, err
		}

		plainCatalog, err := gunzipManifestBounded(payload[hdrEnd:], maxDecompressedManifestBytes-int64(hdrLen))
		if err != nil {
			return nil, err
		}
		defer clear(plainCatalog)

		if err := json.Unmarshal(plainCatalog, &manifest); err != nil {
			return nil, fmt.Errorf("failed to parse v2 manifest catalog JSON: %w", err)
		}
		if hdr.Format != "" {
			manifest.Format = hdr.Format
		}
		if !hdr.GeneratedAt.IsZero() {
			manifest.GeneratedAt = hdr.GeneratedAt
		}
		if hdr.InstanceVersion != "" {
			manifest.InstanceVersion = hdr.InstanceVersion
		}
		if hdr.StorageBackend != "" {
			manifest.StorageBackend = hdr.StorageBackend
		}
		manifest.KEKs = hdr.KEKs
	} else {
		plainJSON, err := gunzipManifestBounded(payload, maxDecompressedManifestBytes)
		if err != nil {
			return nil, err
		}
		defer clear(plainJSON)

		if err := json.Unmarshal(plainJSON, &manifest); err != nil {
			return nil, fmt.Errorf("failed to parse manifest JSON: %w", err)
		}
	}

	if manifest.Format != "" && manifest.Format != RescueManifestFormat && manifest.Format != RescueManifestFormatV2 {
		return nil, fmt.Errorf("unsupported manifest format %q (expected %q or %q)", manifest.Format, RescueManifestFormat, RescueManifestFormatV2)
	}
	return &manifest, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

type rescueSource interface {
	Kind() string
	ReadManifest(ctx context.Context) ([]byte, error)
	OpenObject(ctx context.Context, objectKey string) (io.ReadCloser, bool, error)
	Close() error
}

type localRescueSource struct {
	sourceAbs string
	root      *os.Root
}

func newLocalRescueSource(sourceAbs string) (*localRescueSource, error) {
	root, err := os.OpenRoot(sourceAbs)
	if err != nil {
		return nil, fmt.Errorf("failed to open source directory %s: %w", sourceAbs, err)
	}
	return &localRescueSource{
		sourceAbs: sourceAbs,
		root:      root,
	}, nil
}

func (s *localRescueSource) Kind() string { return "local" }

func (s *localRescueSource) Close() error {
	if s.root != nil {
		return s.root.Close()
	}
	return nil
}

func (s *localRescueSource) ReadManifest(_ context.Context) ([]byte, error) {
	manifestRel := filepath.Join("_0x40", "manifest.enc")
	f, err := s.root.Open(manifestRel)
	if err != nil {
		return nil, fmt.Errorf("failed to read encrypted manifest %s: %w", filepath.Join(s.sourceAbs, manifestRel), err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxDecompressedManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read encrypted manifest %s: %w", filepath.Join(s.sourceAbs, manifestRel), err)
	}
	if int64(len(raw)) > maxDecompressedManifestBytes {
		return nil, fmt.Errorf("encrypted manifest exceeds safety limit of %d bytes", maxDecompressedManifestBytes)
	}
	return raw, nil
}

func (s *localRescueSource) OpenObject(_ context.Context, objectKey string) (io.ReadCloser, bool, error) {
	cleanKey, err := validateRescueObjectKey(objectKey)
	if err != nil {
		return nil, false, fmt.Errorf("unsafe object key %q: %w", objectKey, err)
	}
	relOS := filepath.FromSlash(cleanKey)
	f, err := s.root.Open(relOS)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open %s: %w", cleanKey, err)
	}
	st, stErr := f.Stat()
	if stErr != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if stErr != nil {
			return nil, false, fmt.Errorf("stat %s: %w", cleanKey, stErr)
		}
		return nil, false, fmt.Errorf("source object %s is not a regular file", cleanKey)
	}
	return f, true, nil
}

type s3RescueSource struct {
	client *S3Client
}

// newS3RescueSource builds an O(1)-memory S3 rescue source that fetches _0x40/manifest.enc
// and referenced objects directly via GetObject without eagerly listing the entire bucket
// (supporting least-privilege s3:GetObject-only IAM credentials and million-object buckets).
func newS3RescueSource(_ context.Context, client *S3Client) (*s3RescueSource, error) {
	if client == nil {
		return nil, errors.New("s3 rescue source requires a non-nil S3Client")
	}
	return &s3RescueSource{client: client}, nil
}

func (s *s3RescueSource) Kind() string { return "s3" }

func (s *s3RescueSource) Close() error { return nil }

func (s *s3RescueSource) ReadManifest(ctx context.Context) ([]byte, error) {
	rc, _, err := s.client.GetObject(ctx, RescueManifestObjectKey)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch encrypted manifest %s from S3: %w", RescueManifestObjectKey, err)
	}
	defer rc.Close()

	limited := io.LimitReader(rc, maxDecompressedManifestBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("failed to read encrypted manifest %s from S3: %w", RescueManifestObjectKey, err)
	}
	if int64(len(raw)) > maxDecompressedManifestBytes {
		return nil, fmt.Errorf("encrypted manifest exceeds safety limit of %d bytes", maxDecompressedManifestBytes)
	}
	return raw, nil
}

func (s *s3RescueSource) OpenObject(ctx context.Context, objectKey string) (io.ReadCloser, bool, error) {
	cleanKey, err := validateRescueObjectKey(objectKey)
	if err != nil {
		return nil, false, fmt.Errorf("unsafe object key %q: %w", objectKey, err)
	}
	rc, _, err := s.client.GetObject(ctx, cleanKey)
	if err != nil {
		if isS3NotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("fetch S3 object %s: %w", cleanKey, err)
	}
	return rc, true, nil
}

type rescueSummary struct {
	Source              string `json:"source"`
	S3Bucket            string `json:"s3_bucket,omitempty"`
	ManifestGeneratedAt string `json:"manifest_generated_at"`
	InstanceVersion     string `json:"instance_version"`
	StorageBackend      string `json:"storage_backend"`
	VerifyOnly          bool   `json:"verify_only"`
	OutDir              string `json:"out_dir,omitempty"`
	Restored            int    `json:"restored"`
	Verified            int    `json:"verified"`
	Skipped             int    `json:"skipped"`
	Failed              int    `json:"failed"`
	TotalBytes          int64  `json:"total_bytes"`
}

func (a *App) cmdRescue(args []string) error {
	fs := flag.NewFlagSet("rescue", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	sourceFlag := fs.String("source", "", "Path to local storage directory or synced S3 dump containing _0x40/manifest.enc")
	keyFlag := fs.String("key", "", "Post-Quantum private key (0x40_pqsec_..., @/path/to/file, or key/recovery-kit file path; fallback: OX40_PQ_KEY)")
	keyStdinFlag := fs.Bool("key-stdin", false, "Read Post-Quantum private key from stdin")
	outFlag := fs.String("out", "", "Destination directory for decrypted plaintext files")
	verifyOnlyFlag := fs.Bool("verify-only", false, "Decrypt and verify all files without writing plaintext to disk")
	userFlag := fs.String("user", "", "Only restore/verify files belonging to this username")
	versionsFlag := fs.Bool("versions", false, "Also restore/verify historical file versions under <out>/_versions/")

	// Offline S3 Disaster Recovery flags (fall back to S3_* and standard AWS_* environment variables).
	s3Flag := fs.Bool("s3", false, "Rescue directly from an S3-compatible bucket without a running server or database")
	s3BucketFlag := fs.String("s3-bucket", "", "S3 bucket name (fallback: S3_BUCKET)")
	s3EndpointFlag := fs.String("s3-endpoint", "", "Custom S3 endpoint URL (fallback: S3_ENDPOINT)")
	s3RegionFlag := fs.String("s3-region", "", "S3 region (fallback: S3_REGION, AWS_REGION, default: us-east-1)")
	s3AccessKeyFlag := fs.String("s3-access-key", "", "S3 access key ID (fallback: S3_ACCESS_KEY, AWS_ACCESS_KEY_ID)")
	s3SecretKeyFlag := fs.String("s3-secret-key", "", "S3 secret access key (fallback: S3_SECRET_KEY, AWS_SECRET_ACCESS_KEY)")
	s3PrefixFlag := fs.String("s3-prefix", "", "S3 object key prefix (fallback: S3_PREFIX)")
	s3PathStyleFlag := fs.Bool("s3-path-style", false, "Use path-style S3 addressing (fallback: S3_USE_PATH_STYLE)")
	jsonFlag := a.registerJSONFlag(fs)

	if err := parseFlagsInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s\nusage: 0x40 rescue (--source <dir> | --s3 [s3-flags]) (--key <0x40_pqsec_...|file> | --key-stdin) [--out <dir>] [--verify-only] [--user <username>] [--versions] [--json]", strings.Join(fs.Args(), " "))
	}

	explicitFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	sourceDir := strings.TrimSpace(*sourceFlag)
	useS3 := *s3Flag

	if useS3 && sourceDir != "" {
		return errors.New("--source and --s3 cannot be used together")
	}
	if !useS3 && sourceDir == "" {
		return errors.New("--source or --s3 is required\nusage: 0x40 rescue (--source <dir> | --s3 [s3-flags]) (--key <0x40_pqsec_...|file> | --key-stdin) [--out <dir>] [--verify-only] [--user <username>] [--versions] [--json]")
	}
	if strings.TrimSpace(*keyFlag) == "" && !*keyStdinFlag && strings.TrimSpace(a.getenv(EnvPQKey)) == "" {
		return fmt.Errorf("--key, --key-stdin, or %s is required\nusage: 0x40 rescue (--source <dir> | --s3 [s3-flags]) (--key <0x40_pqsec_...|file> | --key-stdin) [--out <dir>] [--verify-only] [--user <username>] [--versions] [--json]", EnvPQKey)
	}
	if strings.TrimSpace(*keyFlag) != "" && *keyStdinFlag {
		return errors.New("--key and --key-stdin cannot be used together")
	}

	verifyOnly := *verifyOnlyFlag
	outDir := strings.TrimSpace(*outFlag)
	if !verifyOnly && outDir == "" {
		return errors.New("--out is required unless --verify-only is set")
	}

	baseCtx := a.WatchCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	ctx, stopSignals := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var (
		src      rescueSource
		s3Bucket string
	)

	if useS3 {
		bucket := firstNonEmpty(*s3BucketFlag, a.getenv("S3_BUCKET"))
		endpoint := firstNonEmpty(*s3EndpointFlag, a.getenv("S3_ENDPOINT"))
		region := firstNonEmpty(*s3RegionFlag, a.getenv("S3_REGION"), a.getenv("AWS_REGION"), a.getenv("AWS_DEFAULT_REGION"), s3DefaultRegion)
		accessKey := firstNonEmpty(*s3AccessKeyFlag, a.getenv("S3_ACCESS_KEY"), a.getenv("AWS_ACCESS_KEY_ID"))
		secretKey := firstNonEmpty(*s3SecretKeyFlag, a.getenv("S3_SECRET_KEY"), a.getenv("AWS_SECRET_ACCESS_KEY"))
		prefix := firstNonEmpty(*s3PrefixFlag, a.getenv("S3_PREFIX"))
		pathStyle := *s3PathStyleFlag
		if !explicitFlags["s3-path-style"] {
			if envPS := strings.TrimSpace(a.getenv("S3_USE_PATH_STYLE")); envPS != "" {
				if parsed, err := strconv.ParseBool(envPS); err == nil {
					pathStyle = parsed
				}
			}
		}

		s3Client, err := NewS3Client(S3Config{
			Bucket:       bucket,
			Endpoint:     endpoint,
			Region:       region,
			AccessKey:    accessKey,
			SecretKey:    secretKey,
			SessionToken: strings.TrimSpace(a.getenv("AWS_SESSION_TOKEN")),
			Prefix:       prefix,
			UsePathStyle: pathStyle,
		}, a.HTTPClient)
		if err != nil {
			return err
		}
		if a.Now != nil {
			s3Client.Now = a.Now
		}
		if a.Sleep != nil {
			s3Client.Sleep = a.Sleep
		}
		if a.RetryBaseDelay > 0 {
			s3Client.RetryBaseDelay = a.RetryBaseDelay
		}
		if s3Client.cfg.Endpoint != "" {
			warnInsecureS3HTTP(a.Stderr, s3Client.cfg.Endpoint)
		}

		s3Src, err := newS3RescueSource(ctx, s3Client)
		if err != nil {
			return err
		}
		src = s3Src
		s3Bucket = bucket
	} else {
		sourceAbs, err := filepath.Abs(sourceDir)
		if err != nil {
			return fmt.Errorf("failed to resolve source path %s: %w", sourceDir, err)
		}
		srcInfo, err := os.Stat(sourceAbs)
		if err != nil {
			return fmt.Errorf("failed to access source directory %s: %w", sourceDir, err)
		}
		if !srcInfo.IsDir() {
			return fmt.Errorf("source path %s is not a directory", sourceDir)
		}
		sourceAbs, err = filepath.EvalSymlinks(sourceAbs)
		if err != nil {
			return fmt.Errorf("failed to resolve source symlinks %s: %w", sourceDir, err)
		}
		localSrc, err := newLocalRescueSource(sourceAbs)
		if err != nil {
			return err
		}
		src = localSrc
	}
	defer src.Close()

	var (
		outAbs  string
		outRoot *os.Root
	)
	if !verifyOnly {
		var err error
		outAbs, err = filepath.Abs(outDir)
		if err != nil {
			return fmt.Errorf("failed to resolve output path %s: %w", outDir, err)
		}
		if err := os.MkdirAll(outAbs, 0o700); err != nil {
			return fmt.Errorf("failed to create output directory %s: %w", outDir, err)
		}
		outAbs, err = filepath.EvalSymlinks(outAbs)
		if err != nil {
			return fmt.Errorf("failed to resolve output symlinks %s: %w", outDir, err)
		}
		outRoot, err = os.OpenRoot(outAbs)
		if err != nil {
			return fmt.Errorf("failed to open output root %s: %w", outDir, err)
		}
		defer outRoot.Close()
	}

	priv, err := a.resolvePQPrivateKey("key", *keyFlag, *keyStdinFlag, false, true)
	if err != nil {
		return err
	}
	defer priv.Zeroize()

	manifestRaw, err := src.ReadManifest(ctx)
	if err != nil {
		return err
	}

	manifest, err := OpenRescueManifest(priv, manifestRaw)
	if err != nil {
		return err
	}

	keks := make(map[uint32][]byte, len(manifest.KEKs))
	defer func() {
		for _, k := range keks {
			clear(k)
		}
	}()
	for _, entry := range manifest.KEKs {
		rawKEK, decErr := decodeBase64Key(entry.KeyB64)
		if decErr != nil {
			return fmt.Errorf("invalid base64 for KEK ID %d in manifest: %w", entry.KEKID, decErr)
		}
		if len(rawKEK) != streamKeySize {
			clear(rawKEK)
			return fmt.Errorf("invalid key length for KEK ID %d in manifest: got %d bytes, want %d", entry.KEKID, len(rawKEK), streamKeySize)
		}
		keks[entry.KEKID] = rawKEK
	}

	userMapper := buildRescueUserDirMapper(manifest)

	userFilter := strings.TrimSpace(*userFlag)
	seenDest := make(map[string]string)
	seenDirs := make(map[string]string)

	var (
		restoredCount int
		verifiedCount int
		skippedCount  int
		failedCount   int
		totalBytes    int64
	)

	processEntry := func(prefixSegments []string, username, virtualPath, filename, objectKey, expectedSHA256 string, isE2EE bool, mtime time.Time) {
		if ctx.Err() != nil {
			return
		}
		relDisplay, relOS, pathErr := safeResolveRescueDestRel(prefixSegments, username, virtualPath, filename)
		if pathErr != nil {
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: unsafe destination path: %v\n", sanitizeTerminalString(objectKey), pathErr)
			return
		}

		// Prevent silent overwrites from duplicate manifest paths, case collisions,
		// or regular-file vs directory prefix conflicts (SEC-72).
		destKey := strings.ToLower(relDisplay)
		if prevObj, dup := seenDest[destKey]; dup {
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: destination path collision with object %s\n", sanitizeTerminalString(relDisplay), sanitizeTerminalString(prevObj))
			return
		}
		if prevChild, isDir := seenDirs[destKey]; isDir {
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: destination path collision with directory used by %s\n", sanitizeTerminalString(relDisplay), sanitizeTerminalString(prevChild))
			return
		}
		relParts := strings.Split(relDisplay, "/")
		for i := 1; i < len(relParts); i++ {
			ancKey := strings.ToLower(strings.Join(relParts[:i], "/"))
			if prevFileObj, isFile := seenDest[ancKey]; isFile {
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: destination path collision with regular file object %s\n", sanitizeTerminalString(relDisplay), sanitizeTerminalString(prevFileObj))
				return
			}
		}
		seenDest[destKey] = objectKey
		for i := 1; i < len(relParts); i++ {
			ancKey := strings.ToLower(strings.Join(relParts[:i], "/"))
			if _, exists := seenDirs[ancKey]; !exists {
				seenDirs[ancKey] = relDisplay
			}
		}

		objReader, exists, openErr := src.OpenObject(ctx, objectKey)
		if openErr != nil {
			if ctx.Err() != nil {
				return
			}
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: %v\n", sanitizeTerminalString(relDisplay), openErr)
			return
		}
		if !exists {
			skippedCount++
			fmt.Fprintf(a.Stderr, "Warning: skipping missing object %s (%s)\n", sanitizeTerminalString(objectKey), sanitizeTerminalString(relDisplay))
			return
		}
		defer objReader.Close()

		var (
			dst     io.Writer
			tmpFile *os.File
			tmpRel  string
		)
		cleanupTemp := func() {
			if tmpFile != nil {
				_ = tmpFile.Close()
				tmpFile = nil
			}
			if tmpRel != "" && outRoot != nil {
				_ = outRoot.Remove(tmpRel)
				tmpRel = ""
			}
		}
		defer cleanupTemp()

		if verifyOnly {
			dst = io.Discard
		} else {
			parentRel := filepath.Dir(relOS)
			if parentRel != "" && parentRel != "." {
				if err := outRoot.MkdirAll(parentRel, 0o700); err != nil {
					failedCount++
					fmt.Fprintf(a.Stderr, "FAILED  %s: create directory: %v\n", sanitizeTerminalString(relDisplay), err)
					return
				}
			}
			tmpFile, tmpRel, err = rootCreateTemp(outRoot, parentRel, ".0x40-rescue-", ".tmp", 0o600)
			if err != nil {
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: create temp file: %v\n", sanitizeTerminalString(relDisplay), err)
				return
			}
			if err := tmpFile.Chmod(0o600); err != nil {
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: secure temp file: %v\n", sanitizeTerminalString(relDisplay), err)
				return
			}
			dst = tmpFile
		}

		cw := &countingWriter{w: dst}
		actualSHA, decErr := DecryptV2Stream(keks, priv, objectKey, &ctxReader{ctx: ctx, r: objReader}, cw)
		if decErr != nil {
			cleanupTemp()
			if ctx.Err() != nil {
				return
			}
			failedCount++
			fmt.Fprintf(a.Stderr, "FAILED  %s: decryption failed: %v\n", sanitizeTerminalString(relDisplay), decErr)
			return
		}

		if expectedSHA256 != "" && !strings.EqualFold(actualSHA, expectedSHA256) {
			if isE2EE {
				// For IsE2EE Drop-Box files, f.SHA256 is an untrusted uploader-asserted value
				// because the server never sees plaintext. Since 0X40V2 AES-256-GCM AEAD
				// authentication succeeded above, emit a clear warning and still restore the file.
				fmt.Fprintf(a.Stderr, "Warning: %s: 0X40V2 AEAD decryption succeeded, but decrypted SHA-256 (%s) differs from untrusted uploader-asserted manifest SHA-256 (%s); writing authenticated decrypted file\n",
					sanitizeTerminalString(relDisplay), actualSHA, sanitizeTerminalString(expectedSHA256))
			} else {
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: SHA-256 mismatch (got %s, expected %s)\n", sanitizeTerminalString(relDisplay), actualSHA, sanitizeTerminalString(expectedSHA256))
				return
			}
		}

		if !verifyOnly {
			if err := tmpFile.Sync(); err != nil {
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: sync temp file: %v\n", sanitizeTerminalString(relDisplay), err)
				return
			}
			if err := tmpFile.Close(); err != nil {
				tmpFile = nil
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: close temp file: %v\n", sanitizeTerminalString(relDisplay), err)
				return
			}
			tmpFile = nil
			if err := outRoot.Rename(tmpRel, relOS); err != nil {
				cleanupTemp()
				failedCount++
				fmt.Fprintf(a.Stderr, "FAILED  %s: finalize file: %v\n", sanitizeTerminalString(relDisplay), err)
				return
			}
			tmpRel = ""
			if !mtime.IsZero() {
				_ = outRoot.Chtimes(relOS, mtime, mtime)
			}
			restoredCount++
		}

		verifiedCount++
		totalBytes += cw.n
	}

	e2eeFileIDs := make(map[string]bool)
	for _, f := range manifest.Files {
		if f.IsE2EE && f.ID != "" {
			e2eeFileIDs[f.ID] = true
		}
		if ctx.Err() != nil {
			break
		}
		if f.MimeType == "inode/directory" && strings.TrimSpace(f.ObjectKey) == "" {
			continue
		}
		rawName, dirName := userMapper.resolve(f.Username, f.UserID)
		if !rescueUserMatchesFilter(userFilter, rawName, dirName) {
			continue
		}
		mtime := f.UpdatedAt
		if mtime.IsZero() {
			mtime = f.CreatedAt
		}
		processEntry(nil, dirName, f.VirtualPath, f.OriginalName, f.ObjectKey, f.SHA256, f.IsE2EE, mtime)
	}

	if *versionsFlag && ctx.Err() == nil {
		for _, v := range manifest.Versions {
			if ctx.Err() != nil {
				break
			}
			rawName, dirName := userMapper.resolve(v.Username, v.UserID)
			if !rescueUserMatchesFilter(userFilter, rawName, dirName) {
				continue
			}
			targetVirtualPath := v.VirtualPath
			var versionedName string
			if strings.TrimSpace(v.OriginalName) == "" {
				// Legacy manifests omit OriginalName for versions of trashed files.
				// Fall back cleanly to "_Trash/<shortFileID>_v<VersionNumber>" so two
				// trashed files with versions never collide on ".v1".
				targetVirtualPath = "_Trash"
				shortID, fullID := rescueTrashedVersionIDs(v)
				vSuffix := "_v" + strconv.Itoa(v.VersionNumber)
				versionedName = clampFilenameWithSuffix(shortID, vSuffix, "", maxFilenameBytes)
				if relCheck, _, checkErr := safeResolveRescueDestRel([]string{"_versions"}, dirName, targetVirtualPath, versionedName); checkErr == nil {
					if _, dup := seenDest[strings.ToLower(relCheck)]; dup && fullID != shortID {
						versionedName = clampFilenameWithSuffix(fullID, vSuffix, "", maxFilenameBytes)
					}
				}
			} else {
				versionSuffix := fmt.Sprintf(".v%d", v.VersionNumber)
				versionedName = v.OriginalName + versionSuffix
				if validateSafePathSegment(v.OriginalName) == nil {
					versionedName = clampFilenameWithSuffix(v.OriginalName, versionSuffix, "", maxFilenameBytes)
				}
			}
			processEntry([]string{"_versions"}, dirName, targetVirtualPath, versionedName, v.ObjectKey, v.SHA256, e2eeFileIDs[v.FileID], v.CreatedAt)
		}
	}

	if ctx.Err() != nil {
		return fmt.Errorf("rescue interrupted: %w", ctx.Err())
	}

	genAt := "-"
	if !manifest.GeneratedAt.IsZero() {
		genAt = manifest.GeneratedAt.UTC().Format(time.RFC3339)
	}

	if *jsonFlag {
		summary := rescueSummary{
			Source:              src.Kind(),
			S3Bucket:            s3Bucket,
			ManifestGeneratedAt: genAt,
			InstanceVersion:     manifest.InstanceVersion,
			StorageBackend:      manifest.StorageBackend,
			VerifyOnly:          verifyOnly,
			OutDir:              outDir,
			Restored:            restoredCount,
			Verified:            verifiedCount,
			Skipped:             skippedCount,
			Failed:              failedCount,
			TotalBytes:          totalBytes,
		}
		if err := writeJSONOutput(a.Stdout, summary); err != nil {
			return err
		}
		if verifyOnly && (skippedCount > 0 || failedCount > 0) {
			return fmt.Errorf("rescue verification failed: %d missing (skipped) and %d failed file(s)", skippedCount, failedCount)
		}
		if failedCount > 0 {
			return fmt.Errorf("rescue finished with %d failed file(s)", failedCount)
		}
		return nil
	}

	modeDesc := "restore -> " + sanitizeTerminalString(outDir)
	if verifyOnly {
		modeDesc = "verify-only"
	}

	fmt.Fprintf(a.Stdout, "Manifest generated_at: %s (version=%s, backend=%s)\n", genAt, sanitizeTerminalString(manifest.InstanceVersion), sanitizeTerminalString(manifest.StorageBackend))
	if useS3 {
		fmt.Fprintf(a.Stdout, "Source:                s3://%s\n", sanitizeTerminalString(s3Bucket))
	}
	fmt.Fprintf(a.Stdout, "Mode:                  %s\n", modeDesc)
	fmt.Fprintf(a.Stdout, "Restored:              %d\n", restoredCount)
	fmt.Fprintf(a.Stdout, "Verified:              %d\n", verifiedCount)
	fmt.Fprintf(a.Stdout, "Skipped:               %d\n", skippedCount)
	fmt.Fprintf(a.Stdout, "Failed:                %d\n", failedCount)
	fmt.Fprintf(a.Stdout, "Total bytes:           %s (%d bytes)\n", humanBytes(totalBytes), totalBytes)

	if verifyOnly && (skippedCount > 0 || failedCount > 0) {
		return fmt.Errorf("rescue verification failed: %d missing (skipped) and %d failed file(s)", skippedCount, failedCount)
	}
	if failedCount > 0 {
		return fmt.Errorf("rescue finished with %d failed file(s)", failedCount)
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func validateRescueObjectKey(objectKey string) (string, error) {
	if strings.TrimSpace(objectKey) == "" {
		return "", errors.New("object key is empty")
	}
	if !utf8.ValidString(objectKey) || strings.ContainsRune(objectKey, '\\') {
		return "", fmt.Errorf("invalid object key %q", objectKey)
	}
	var parts []string
	for _, seg := range strings.Split(objectKey, "/") {
		if seg == "" {
			continue
		}
		if err := validateSafePathSegment(seg); err != nil {
			return "", err
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("object key %q has no path segments", objectKey)
	}
	return strings.Join(parts, "/"), nil
}

func decodeBase64Key(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return decoded, nil
	}
	return base64.RawStdEncoding.DecodeString(trimmed)
}

func safeResolveSourceObject(sourceAbs, objectKey string) (string, error) {
	cleanKey, err := validateRescueObjectKey(objectKey)
	if err != nil {
		return "", err
	}
	full := filepath.Join(sourceAbs, filepath.FromSlash(cleanKey))
	rel, err := filepath.Rel(sourceAbs, full)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("object key %q escapes source directory", objectKey)
	}
	return full, nil
}

func safeResolveRescueDestRel(prefixSegments []string, username, virtualPath, filename string) (relDisplay string, relOS string, err error) {
	if err := validateSafePathSegment(username); err != nil {
		return "", "", fmt.Errorf("invalid username %q: %w", username, err)
	}
	if err := validateSafePathSegment(filename); err != nil {
		return "", "", fmt.Errorf("invalid filename %q: %w", filename, err)
	}
	if !utf8.ValidString(virtualPath) || strings.ContainsRune(virtualPath, '\\') {
		return "", "", fmt.Errorf("invalid virtual_path %q", virtualPath)
	}

	parts := make([]string, 0, len(prefixSegments)+4)
	for _, seg := range prefixSegments {
		if err := validateSafePathSegment(seg); err != nil {
			return "", "", err
		}
		parts = append(parts, seg)
	}
	parts = append(parts, username)

	for _, seg := range strings.Split(virtualPath, "/") {
		if seg == "" {
			continue
		}
		if err := validateSafePathSegment(seg); err != nil {
			return "", "", fmt.Errorf("invalid virtual_path %q: %w", virtualPath, err)
		}
		parts = append(parts, seg)
	}
	parts = append(parts, filename)

	relDisplay = strings.Join(parts, "/")
	relOS = filepath.Join(parts...)
	if relOS == "" || relOS == "." || relOS == ".." || filepath.IsAbs(relOS) {
		return "", "", fmt.Errorf("invalid resolved path %q", relDisplay)
	}
	return relDisplay, relOS, nil
}

func safeResolveRescueDest(outAbs string, prefixSegments []string, username, virtualPath, filename string) (relDisplay string, absDest string, err error) {
	relDisplay, relOS, err := safeResolveRescueDestRel(prefixSegments, username, virtualPath, filename)
	if err != nil {
		return "", "", err
	}
	if outAbs == "" {
		return relDisplay, "", nil
	}

	absDest = filepath.Join(outAbs, relOS)
	rel, err := filepath.Rel(outAbs, absDest)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("resolved path %q escapes output directory", relDisplay)
	}
	return relDisplay, absDest, nil
}

// rescueTrashedVersionIDs derives sanitized short (8-char prefix when longer) and full
// path-safe identifiers from a RescueManifestVersion for trashed files missing OriginalName.
func rescueTrashedVersionIDs(v RescueManifestVersion) (shortID, fullID string) {
	raw := strings.TrimSpace(v.FileID)
	if raw == "" {
		raw = strings.TrimSpace(v.ID)
	}
	if raw == "" {
		raw = strings.TrimSpace(v.ObjectKey)
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	sanitized := strings.Trim(b.String(), "-_")
	if sanitized == "" {
		return "unknown", "unknown"
	}
	fullID = sanitized
	if len(sanitized) > 8 && isUUID(sanitized) {
		shortID = sanitized[:8]
	} else if len(sanitized) > 16 {
		shortID = sanitized[:8]
	} else {
		shortID = sanitized
	}
	if isWindowsReservedName(shortID) {
		shortID = "f_" + shortID
	}
	if isWindowsReservedName(fullID) {
		fullID = "f_" + fullID
	}
	return shortID, fullID
}

type rescueUserKey struct {
	userID uint
	raw    string
}

type rescueUserDirMapper struct {
	rawByKey map[rescueUserKey]string
	dirByKey map[rescueUserKey]string
}

func rescueUserKeyFor(explicit string, userID uint) rescueUserKey {
	if userID > 0 {
		return rescueUserKey{userID: userID}
	}
	return rescueUserKey{userID: 0, raw: strings.TrimSpace(explicit)}
}

func isRescueSafeUsernameDir(s string) bool {
	if strings.EqualFold(s, "_versions") {
		return false
	}
	if strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
		return false
	}
	return validateSafePathSegment(s) == nil
}

func rescueUserMatchesFilter(filter, rawName, dirName string) bool {
	if filter == "" {
		return true
	}
	return rawName == filter || dirName == filter
}

func buildRescueUserDirMapper(manifest *RescueManifest) *rescueUserDirMapper {
	rawByKey := make(map[rescueUserKey]string)
	register := func(explicit string, userID uint) {
		k := rescueUserKeyFor(explicit, userID)
		trimmed := strings.TrimSpace(explicit)
		if existing, exists := rawByKey[k]; !exists {
			rawByKey[k] = trimmed
		} else if existing == "" && trimmed != "" {
			rawByKey[k] = trimmed
		}
	}

	if manifest != nil {
		for _, u := range manifest.Users {
			register(u.Username, u.ID)
		}
		for _, f := range manifest.Files {
			register(f.Username, f.UserID)
		}
		for _, v := range manifest.Versions {
			register(v.Username, v.UserID)
		}
	}

	keys := make([]rescueUserKey, 0, len(rawByKey))
	for k, raw := range rawByKey {
		if raw == "" {
			rawByKey[k] = fmt.Sprintf("user-%d", k.userID)
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].userID != keys[j].userID {
			return keys[i].userID < keys[j].userID
		}
		return keys[i].raw < keys[j].raw
	})

	usedDirLower := map[string]bool{
		"_versions": true,
	}
	claimFallback := func(uid uint) string {
		base := fmt.Sprintf("user-%d", uid)
		if !usedDirLower[strings.ToLower(base)] {
			usedDirLower[strings.ToLower(base)] = true
			return base
		}
		for n := 2; ; n++ {
			cand := fmt.Sprintf("user-%d-%d", uid, n)
			if !usedDirLower[strings.ToLower(cand)] {
				usedDirLower[strings.ToLower(cand)] = true
				return cand
			}
		}
	}

	dirByKey := make(map[rescueUserKey]string, len(keys))
	for _, k := range keys {
		raw := rawByKey[k]
		if isRescueSafeUsernameDir(raw) {
			lower := strings.ToLower(raw)
			if !usedDirLower[lower] {
				usedDirLower[lower] = true
				dirByKey[k] = raw
				continue
			}
			suffixed := clampFilenameWithSuffix(raw, fmt.Sprintf("__uid%d", k.userID), "", maxFilenameBytes)
			if isRescueSafeUsernameDir(suffixed) && !usedDirLower[strings.ToLower(suffixed)] {
				usedDirLower[strings.ToLower(suffixed)] = true
				dirByKey[k] = suffixed
				continue
			}
		}
		dirByKey[k] = claimFallback(k.userID)
	}

	return &rescueUserDirMapper{
		rawByKey: rawByKey,
		dirByKey: dirByKey,
	}
}

func (m *rescueUserDirMapper) resolve(explicit string, userID uint) (rawName, dirName string) {
	k := rescueUserKeyFor(explicit, userID)
	rawName = m.rawByKey[k]
	if rawName == "" {
		rawName = firstNonEmpty(explicit, fmt.Sprintf("user-%d", userID))
	}
	dirName = m.dirByKey[k]
	if dirName == "" {
		dirName = fmt.Sprintf("user-%d", userID)
	}
	return rawName, dirName
}

