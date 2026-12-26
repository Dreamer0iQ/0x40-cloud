package storage

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

const (
	s3MaxDeleteBatchSize = 1000
	s3SingleShotMaxSize  = 5 << 20 // 5 MiB single-shot PutObject threshold
	maxS3ProbeBuffers    = 32
	s3MetaSHA256Key      = "ox40-sha256"
)

var (
	_ Backend          = (*S3Backend)(nil)
	_ BatchDeleter     = (*S3Backend)(nil)
	_ ChecksumProvider = (*S3Backend)(nil)
	_ StatInfoProvider = (*S3Backend)(nil)
)

// S3Backend stores objects in Amazon S3 or any S3-compatible object store (MinIO, R2, B2, etc.).
type S3Backend struct {
	client       *s3.Client
	uploader     *manager.Uploader
	bucket       string
	region       string
	endpoint     string
	prefix       string
	checksumMode string
	probeSem     chan struct{}
}

// NewS3Backend initializes an S3Backend using static credentials when configured, or the
// AWS default credential chain (IAM roles / IRSA / IMDS / shared config) when both
// AccessKey and SecretKey are empty.
func NewS3Backend(ctx context.Context, cfg config.S3Config) (*S3Backend, error) {
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" {
		return nil, errors.New("storage: S3 bucket is required")
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	prefix := strings.Trim(strings.TrimSpace(cfg.Prefix), "/")

	checksumMode, err := config.ParseS3ChecksumMode(cfg.ChecksumMode)
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}

	accessKey := strings.TrimSpace(cfg.AccessKey)
	secretKey := strings.TrimSpace(cfg.SecretKey)
	if (accessKey == "") != (secretKey == "") {
		return nil, errors.New("storage: S3_ACCESS_KEY and S3_SECRET_KEY must both be set or both be empty")
	}

	loadOpts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(region),
	}
	if accessKey != "" && secretKey != "" {
		loadOpts = append(loadOpts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(accessKey, secretKey, ""),
		))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("storage: load S3 config: %w", err)
	}

	reqChecksumCalc := aws.RequestChecksumCalculationWhenRequired
	respChecksumVal := aws.ResponseChecksumValidationWhenRequired
	if checksumMode == "required" {
		reqChecksumCalc = aws.RequestChecksumCalculationWhenSupported
		respChecksumVal = aws.ResponseChecksumValidationWhenSupported
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
		o.UsePathStyle = cfg.UsePathStyle
		o.RequestChecksumCalculation = reqChecksumCalc
		o.ResponseChecksumValidation = respChecksumVal
	})

	uploader := manager.NewUploader(client, func(u *manager.Uploader) {
		u.PartSize = 8 * 1024 * 1024 // 8 MiB multipart chunks
		u.Concurrency = 4
		u.RequestChecksumCalculation = reqChecksumCalc
	})

	return &S3Backend{
		client:       client,
		uploader:     uploader,
		bucket:       bucket,
		region:       region,
		endpoint:     endpoint,
		prefix:       prefix,
		checksumMode: checksumMode,
		probeSem:     make(chan struct{}, maxS3ProbeBuffers),
	}, nil
}

func (b *S3Backend) Name() string {
	return "s3"
}

func (b *S3Backend) Info() map[string]any {
	return map[string]any{
		"backend":       "s3",
		"bucket":        b.bucket,
		"region":        b.region,
		"endpoint":      b.endpoint,
		"checksum_mode": b.checksumMode,
	}
}

func (b *S3Backend) objectKey(key string) (string, error) {
	cleanKey, err := cleanObjectKey(key)
	if err != nil {
		return "", err
	}
	if b.prefix == "" {
		return cleanKey, nil
	}
	return b.prefix + "/" + cleanKey, nil
}

func (b *S3Backend) listPrefix(prefix string) (string, error) {
	cleanPrefix, err := cleanListPrefix(prefix)
	if err != nil {
		return "", err
	}
	if b.prefix == "" {
		return cleanPrefix, nil
	}
	if cleanPrefix == "" {
		return b.prefix + "/", nil
	}
	return b.prefix + "/" + cleanPrefix, nil
}

func (b *S3Backend) stripKeyPrefix(fullKey string) (string, bool) {
	if fullKey == "" || strings.HasSuffix(fullKey, "/") {
		return "", false
	}
	key := fullKey
	if b.prefix != "" {
		stripPrefix := b.prefix + "/"
		if !strings.HasPrefix(key, stripPrefix) {
			return "", false
		}
		key = strings.TrimPrefix(key, stripPrefix)
	}
	if key == "" || strings.HasSuffix(key, "/") {
		return "", false
	}
	return key, true
}

func s3MetadataForContext(ctx context.Context) map[string]string {
	if sha := expectedSHA256FromContext(ctx); sha != "" {
		return map[string]string{s3MetaSHA256Key: sha}
	}
	return nil
}

func (b *S3Backend) putChecksumAlgorithm() s3types.ChecksumAlgorithm {
	if b.checksumMode == "required" {
		return s3types.ChecksumAlgorithmSha256
	}
	return ""
}

func (b *S3Backend) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if r == nil {
		return errors.New("storage: reader is nil")
	}

	fullKey, err := b.objectKey(key)
	if err != nil {
		return err
	}

	metadata := s3MetadataForContext(ctx)
	checksumAlg := b.putChecksumAlgorithm()

	// Single-shot PutObject fast path for small objects (<= 5 MiB) and unknown-size
	// streams (size < 0, e.g. Zstd-compressed payloads) that fit within 5 MiB avoids
	// manager.Uploader's 8 MiB part buffer allocation and multipart orchestration overhead.
	if size <= s3SingleShotMaxSize {
		if size == 0 {
			_, err = b.client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:            aws.String(b.bucket),
				Key:               aws.String(fullKey),
				Body:              bytes.NewReader(nil),
				ContentLength:     aws.Int64(0),
				ChecksumAlgorithm: checksumAlg,
				Metadata:          metadata,
			})
			if err != nil {
				return fmt.Errorf("storage: s3 put %q: %w", key, err)
			}
			return nil
		}
		if size > 0 {
			if rs, ok := r.(io.ReadSeeker); ok {
				_, err = b.client.PutObject(ctx, &s3.PutObjectInput{
					Bucket:            aws.String(b.bucket),
					Key:               aws.String(fullKey),
					Body:              rs,
					ContentLength:     aws.Int64(size),
					ChecksumAlgorithm: checksumAlg,
					Metadata:          metadata,
				})
				if err != nil {
					return fmt.Errorf("storage: s3 put %q: %w", key, err)
				}
				return nil
			}
		}
		// Non-seekable or unknown-size stream: probe up to 5 MiB under bounded concurrency
		// so small streams use single-shot PutObject across S3/R2/MinIO/B2 while capping
		// concurrent probe memory to maxS3ProbeBuffers * 5 MiB.
		releaseProbe := func() {}
		if b.probeSem != nil {
			select {
			case b.probeSem <- struct{}{}:
				released := false
				releaseProbe = func() {
					if !released {
						released = true
						<-b.probeSem
					}
				}
				defer releaseProbe()
			case <-ctx.Done():
				return fmt.Errorf("storage: s3 put %q: %w", key, ctx.Err())
			}
		}
		buf, readErr := io.ReadAll(io.LimitReader(r, s3SingleShotMaxSize+1))
		if readErr != nil {
			return fmt.Errorf("storage: s3 read payload %q: %w", key, readErr)
		}
		if int64(len(buf)) <= s3SingleShotMaxSize {
			if size > 0 && int64(len(buf)) != size {
				return fmt.Errorf("storage: s3 put %q: payload size mismatch (read %d bytes, expected %d)", key, len(buf), size)
			}
			_, err = b.client.PutObject(ctx, &s3.PutObjectInput{
				Bucket:            aws.String(b.bucket),
				Key:               aws.String(fullKey),
				Body:              bytes.NewReader(buf),
				ContentLength:     aws.Int64(int64(len(buf))),
				ChecksumAlgorithm: checksumAlg,
				Metadata:          metadata,
			})
			if err != nil {
				return fmt.Errorf("storage: s3 put %q: %w", key, err)
			}
			return nil
		}
		if size > 0 {
			return fmt.Errorf("storage: s3 put %q: payload size mismatch (exceeds declared size %d bytes)", key, size)
		}
		// Stream exceeded 5 MiB; release probe slot BEFORE multipart upload so long-running
		// uploads never hold probeSem across b.uploader.Upload.
		releaseProbe()
		// Stitch buffered prefix back and stream via multipart uploader.
		r = io.MultiReader(bytes.NewReader(buf), r)
	}

	_, err = b.uploader.Upload(ctx, &s3.PutObjectInput{
		Bucket:            aws.String(b.bucket),
		Key:               aws.String(fullKey),
		Body:              r,
		ChecksumAlgorithm: checksumAlg,
		Metadata:          metadata,
	})
	if err != nil {
		return fmt.Errorf("storage: s3 upload %q: %w", key, err)
	}
	return nil
}

func (b *S3Backend) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	fullKey, err := b.objectKey(key)
	if err != nil {
		return nil, 0, err
	}

	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fullKey),
	})
	if err != nil {
		return nil, 0, wrapS3Error("get", key, err)
	}

	var length int64
	if out.ContentLength != nil {
		length = *out.ContentLength
	}
	return out.Body, length, nil
}

func (b *S3Backend) GetRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	if offset < 0 || length < 0 {
		return nil, fmt.Errorf("%w: negative offset or length", ErrInvalidRange)
	}

	fullKey, err := b.objectKey(key)
	if err != nil {
		return nil, err
	}

	if length == 0 {
		objSize, statErr := b.Stat(ctx, key)
		if statErr != nil {
			return nil, statErr
		}
		if offset > objSize {
			return nil, fmt.Errorf("%w: offset %d exceeds size %d", ErrInvalidRange, offset, objSize)
		}
		return io.NopCloser(bytes.NewReader(nil)), nil
	}

	rangeHeader := fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)
	out, err := b.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fullKey),
		Range:  aws.String(rangeHeader),
	})
	if err != nil {
		return nil, wrapS3Error("get range", key, err)
	}
	return out.Body, nil
}

func (b *S3Backend) Stat(ctx context.Context, key string) (int64, error) {
	info, err := b.StatInfo(ctx, key)
	if err != nil {
		return 0, err
	}
	return info.Size, nil
}

// StatInfo issues a single HeadObject call and returns full ObjectInfo metadata
// (normalized key, size, and UTC LastModified) without listing any prefix.
func (b *S3Backend) StatInfo(ctx context.Context, key string) (ObjectInfo, error) {
	cleanKey, err := cleanObjectKey(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	fullKey := cleanKey
	if b.prefix != "" {
		fullKey = b.prefix + "/" + cleanKey
	}

	out, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fullKey),
	})
	if err != nil {
		return ObjectInfo{}, wrapS3Error("stat", key, err)
	}

	var length int64
	if out.ContentLength != nil {
		length = *out.ContentLength
	}
	var lastMod time.Time
	if out.LastModified != nil {
		lastMod = out.LastModified.UTC()
	}
	return ObjectInfo{
		Key:          cleanKey,
		Size:         length,
		LastModified: lastMod,
	}, nil
}

// StatSHA256 issues a HeadObject request with ChecksumMode=ENABLED to retrieve the
// authoritative, server-computed whole-object SHA-256 digest without downloading the
// object payload. Composite multipart checksums (e.g. "<b64>-<partCount>") and
// self-asserted user metadata (x-amz-meta-ox40-sha256) are NEVER treated as verified
// digests so storage.Migrate always reads back and genuinely hashes destination bytes
// before confirming integrity or deleting source objects.
func (b *S3Backend) StatSHA256(ctx context.Context, key string) (int64, string, bool, error) {
	return b.StatVerifiedSHA256(ctx, key)
}

// StatVerifiedSHA256 returns the object's size and authoritative S3 server-computed
// whole-object SHA-256 hex digest (x-amz-checksum-sha256 when non-composite).
// Returns (length, "", false, nil) whenever S3 does not provide an authoritative
// whole-object SHA-256 (including multipart uploads with COMPOSITE checksums or
// objects carrying only self-asserted x-amz-meta-ox40-sha256 metadata).
func (b *S3Backend) StatVerifiedSHA256(ctx context.Context, key string) (int64, string, bool, error) {
	fullKey, err := b.objectKey(key)
	if err != nil {
		return 0, "", false, err
	}

	out, err := b.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket:       aws.String(b.bucket),
		Key:          aws.String(fullKey),
		ChecksumMode: s3types.ChecksumModeEnabled,
	})
	if err != nil {
		return 0, "", false, wrapS3Error("stat sha256", key, err)
	}

	var length int64
	if out.ContentLength != nil {
		length = *out.ContentLength
	}

	if out.ChecksumSHA256 != nil && out.ChecksumType != s3types.ChecksumTypeComposite {
		raw := strings.TrimSpace(*out.ChecksumSHA256)
		if raw != "" && !strings.Contains(raw, "-") {
			if decoded, decErr := base64.StdEncoding.DecodeString(raw); decErr == nil && len(decoded) == 32 {
				return length, hex.EncodeToString(decoded), true, nil
			}
		}
	}

	return length, "", false, nil
}

func (b *S3Backend) Delete(ctx context.Context, key string) error {
	fullKey, err := b.objectKey(key)
	if err != nil {
		return err
	}

	_, err = b.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(b.bucket),
		Key:    aws.String(fullKey),
	})
	if err != nil {
		return fmt.Errorf("storage: s3 delete %q: %w", key, err)
	}
	return nil
}

// DeleteBatch removes up to len(keys) objects using S3 DeleteObjects in chunks of at most
// 1000 keys with Quiet=true, mapping every key safely through b.objectKey.
func (b *S3Backend) DeleteBatch(ctx context.Context, keys []string) (int, error) {
	if len(keys) == 0 {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	seen := make(map[string]struct{}, len(keys))
	objects := make([]s3types.ObjectIdentifier, 0, len(keys))
	for _, key := range keys {
		fullKey, err := b.objectKey(key)
		if err != nil {
			return 0, err
		}
		if _, dup := seen[fullKey]; dup {
			continue
		}
		seen[fullKey] = struct{}{}
		objects = append(objects, s3types.ObjectIdentifier{
			Key: aws.String(fullKey),
		})
	}

	var (
		deleted int
		errs    []error
	)
	for start := 0; start < len(objects); start += s3MaxDeleteBatchSize {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			return deleted, errors.Join(errs...)
		}

		end := start + s3MaxDeleteBatchSize
		if end > len(objects) {
			end = len(objects)
		}
		chunk := objects[start:end]

		out, err := b.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
			Bucket: aws.String(b.bucket),
			Delete: &s3types.Delete{
				Objects: chunk,
				Quiet:   aws.Bool(true),
			},
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("storage: s3 delete batch [%d:%d]: %w", start, end, err))
			continue
		}

		failedInChunk := 0
		for _, delErr := range out.Errors {
			code := aws.ToString(delErr.Code)
			if code == "NoSuchKey" || code == "NotFound" {
				continue
			}
			failedInChunk++
			errs = append(errs, fmt.Errorf("storage: s3 delete %q: %s: %s",
				aws.ToString(delErr.Key), code, aws.ToString(delErr.Message)))
		}
		deleted += len(chunk) - failedInChunk
	}

	return deleted, errors.Join(errs...)
}

func (b *S3Backend) List(ctx context.Context, prefix string, fn func(ObjectInfo) error) error {
	if fn == nil {
		return errors.New("storage: list callback is nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	fullPrefix, err := b.listPrefix(prefix)
	if err != nil {
		return err
	}

	input := &s3.ListObjectsV2Input{
		Bucket: aws.String(b.bucket),
	}
	if fullPrefix != "" {
		input.Prefix = aws.String(fullPrefix)
	}

	paginator := s3.NewListObjectsV2Paginator(b.client, input)
	for paginator.HasMorePages() {
		if err := ctx.Err(); err != nil {
			return err
		}

		page, err := paginator.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("storage: s3 list %q: %w", prefix, err)
		}

		for _, obj := range page.Contents {
			if err := ctx.Err(); err != nil {
				return err
			}
			if obj.Key == nil {
				continue
			}

			key, ok := b.stripKeyPrefix(*obj.Key)
			if !ok {
				continue
			}

			var size int64
			if obj.Size != nil {
				size = *obj.Size
			}
			var lastMod time.Time
			if obj.LastModified != nil {
				lastMod = *obj.LastModified
			}

			if err := fn(ObjectInfo{
				Key:          key,
				Size:         size,
				LastModified: lastMod,
			}); err != nil {
				return err
			}
		}
	}

	return nil
}

func (b *S3Backend) DiskUsage(ctx context.Context) (total int64, free int64, available bool) {
	return 0, 0, false
}

func (b *S3Backend) HealthCheck(ctx context.Context) error {
	_, err := b.client.HeadBucket(ctx, &s3.HeadBucketInput{
		Bucket: aws.String(b.bucket),
	})
	if err != nil {
		return fmt.Errorf("storage: s3 health check bucket %q: %w", b.bucket, err)
	}
	return nil
}

func wrapS3Error(op, key string, err error) error {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound", "404":
			return fmt.Errorf("%w: s3 %s %q: %v", ErrNotFound, op, key, err)
		case "InvalidRange", "416":
			return fmt.Errorf("%w: s3 %s %q: %v", ErrInvalidRange, op, key, err)
		}
	}
	var respErr interface{ HTTPStatusCode() int }
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == 416 {
		return fmt.Errorf("%w: s3 %s %q: %v", ErrInvalidRange, op, key, err)
	}
	return fmt.Errorf("storage: s3 %s %q: %w", op, key, err)
}
