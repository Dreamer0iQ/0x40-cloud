package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
)

func TestS3Backend_DefaultCredentialChainAndValidation(t *testing.T) {
	ctx := context.Background()

	// Half-configured credentials must be rejected cleanly.
	if _, err := NewS3Backend(ctx, config.S3Config{
		Bucket:    "test-bucket",
		Region:    "us-east-1",
		AccessKey: "only-access-key",
	}); err == nil {
		t.Fatalf("expected error when only AccessKey is set")
	}
	if _, err := NewS3Backend(ctx, config.S3Config{
		Bucket:    "test-bucket",
		Region:    "us-east-1",
		SecretKey: "only-secret-key",
	}); err == nil {
		t.Fatalf("expected error when only SecretKey is set")
	}

	// Both empty -> uses AWS default credential chain (IAM role / IRSA / IMDS).
	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     "http://127.0.0.1:9000",
		Bucket:       "test-bucket",
		Region:       "us-east-1",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend with default credential chain (empty keys) failed: %v", err)
	}
	if b.Name() != "s3" {
		t.Fatalf("Name() = %q, want s3", b.Name())
	}
}

func TestS3Backend_SingleShotPutForSmallObjects(t *testing.T) {
	ctx := context.Background()

	var (
		mu       sync.Mutex
		requests []string
		bodies   = make(map[string][]byte)
		metaHDR  = make(map[string]string)
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.RequestURI())
		if r.Method == http.MethodPut {
			bodies[r.URL.Path] = body
			metaHDR[r.URL.Path] = r.Header.Get("X-Amz-Meta-Ox40-Sha256")
		}
		mu.Unlock()
		w.Header().Set("ETag", `"deadbeef"`)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "test-ak",
		SecretKey:    "test-sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// 1. Seekable small object (<= 5 MiB) -> single-shot PutObject (no ?uploads multipart) with ox40-sha256 metadata.
	smallSeekable := bytes.Repeat([]byte("S"), 4096)
	seekSum := sha256.Sum256(smallSeekable)
	seekHex := hex.EncodeToString(seekSum[:])
	if err := b.Put(WithExpectedSHA256(ctx, seekHex), "users/1/seekable.enc", bytes.NewReader(smallSeekable), int64(len(smallSeekable))); err != nil {
		t.Fatalf("Put(seekable): %v", err)
	}

	// 2. Non-seekable pipe reader (<= 5 MiB) -> single-shot PutObject (buffered cleanly up to 5 MiB).
	smallPipe := bytes.Repeat([]byte("P"), 8192)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(smallPipe)
		_ = pw.Close()
	}()
	if err := b.Put(ctx, "users/1/pipe.enc", pr, int64(len(smallPipe))); err != nil {
		t.Fatalf("Put(pipe): %v", err)
	}

	// 3. Zero-byte object -> single-shot PutObject.
	if err := b.Put(ctx, "users/1/empty.enc", bytes.NewReader(nil), 0); err != nil {
		t.Fatalf("Put(empty): %v", err)
	}

	// 4. Unknown-size small stream (size = -1, <= 5 MiB) -> single-shot PutObject (no multipart ?uploads).
	smallUnknown := bytes.Repeat([]byte("Z"), 6144)
	if err := b.Put(ctx, "users/1/unknown-small.enc", io.NopCloser(bytes.NewReader(smallUnknown)), -1); err != nil {
		t.Fatalf("Put(unknown-small): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 4 {
		t.Fatalf("expected exactly 4 single-shot PUT requests, got %d: %v", len(requests), requests)
	}
	for _, req := range requests {
		if !strings.HasPrefix(req, "PUT ") || strings.Contains(req, "uploads") {
			t.Fatalf("expected single-shot PutObject without multipart ?uploads, got %q", req)
		}
	}
	if metaHDR["/mybucket/users/1/seekable.enc"] != seekHex {
		t.Fatalf("expected X-Amz-Meta-Ox40-Sha256=%q on single-shot Put, got %q", seekHex, metaHDR["/mybucket/users/1/seekable.enc"])
	}
	if !bytes.Equal(bodies["/mybucket/users/1/seekable.enc"], smallSeekable) {
		t.Fatalf("seekable body mismatch")
	}
	if !bytes.Equal(bodies["/mybucket/users/1/pipe.enc"], smallPipe) {
		t.Fatalf("pipe body mismatch")
	}
	if len(bodies["/mybucket/users/1/empty.enc"]) != 0 {
		t.Fatalf("expected 0-byte empty body")
	}
	if !bytes.Equal(bodies["/mybucket/users/1/unknown-small.enc"], smallUnknown) {
		t.Fatalf("unknown-small body mismatch")
	}
}

func TestS3Backend_GetRangeZeroLengthAndStatSHA256(t *testing.T) {
	ctx := context.Background()
	payload := []byte("0x40-s3-checksum-test-payload")
	rawSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(rawSum[:])
	wantB64 := base64.StdEncoding.EncodeToString(rawSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/mybucket/users/1/whole.enc":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("x-amz-checksum-sha256", wantB64)
			w.Header().Set("x-amz-checksum-type", "FULL_OBJECT")
			w.WriteHeader(http.StatusOK)
		case "/mybucket/users/1/composite.enc":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("x-amz-checksum-sha256", wantB64+"-2")
			w.Header().Set("x-amz-checksum-type", "COMPOSITE")
			w.WriteHeader(http.StatusOK)
		case "/mybucket/users/1/meta.enc":
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("x-amz-meta-ox40-sha256", wantHex)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "test-ak",
		SecretKey:    "test-sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// 1. GetRange(length==0) checks existence and bounds.
	if _, err := b.GetRange(ctx, "users/1/missing.enc", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetRange(missing, 0, 0) = %v, want ErrNotFound", err)
	}
	if _, err := b.GetRange(ctx, "users/1/whole.enc", int64(len(payload))+1, 0); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("GetRange(offset > size, 0) = %v, want ErrInvalidRange", err)
	}
	rc, err := b.GetRange(ctx, "users/1/whole.enc", int64(len(payload)), 0)
	if err != nil {
		t.Fatalf("GetRange(offset==size, 0): %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if len(got) != 0 {
		t.Fatalf("expected 0 bytes from GetRange(length=0), got %d", len(got))
	}

	// 2. StatSHA256 decodes whole-object ChecksumSHA256 cleanly.
	sz, hexDigest, ok, err := b.StatSHA256(ctx, "users/1/whole.enc")
	if err != nil || !ok || sz != int64(len(payload)) || hexDigest != wantHex {
		t.Fatalf("StatSHA256(whole) = (%d, %q, %v, %v), want (%d, %q, true, nil)", sz, hexDigest, ok, err, len(payload), wantHex)
	}

	// 3. Composite multipart checksums must be ignored (ok=false) so Migrate falls back to full stream hash.
	sz, hexDigest, ok, err = b.StatSHA256(ctx, "users/1/composite.enc")
	if err != nil || ok || hexDigest != "" || sz != int64(len(payload)) {
		t.Fatalf("StatSHA256(composite) = (%d, %q, %v, %v), want (%d, \"\", false, nil)", sz, hexDigest, ok, err, len(payload))
	}

	// 4. Self-asserted ox40-sha256 metadata MUST NOT be trusted as a verified checksum (ok=false)
	//    so Migrate always reads back and genuinely hashes bytes when authoritative ChecksumSHA256 is absent.
	sz, hexDigest, ok, err = b.StatSHA256(ctx, "users/1/meta.enc")
	if err != nil || ok || hexDigest != "" || sz != int64(len(payload)) {
		t.Fatalf("StatSHA256(meta) = (%d, %q, %v, %v), want (%d, \"\", false, nil)", sz, hexDigest, ok, err, len(payload))
	}
	sz, hexDigest, ok, err = b.StatVerifiedSHA256(ctx, "users/1/meta.enc")
	if err != nil || ok || hexDigest != "" || sz != int64(len(payload)) {
		t.Fatalf("StatVerifiedSHA256(meta) = (%d, %q, %v, %v), want (%d, \"\", false, nil)", sz, hexDigest, ok, err, len(payload))
	}
}

type fakeS3Object struct {
	data        []byte
	metadata    map[string]string
	isMultipart bool
	partsCount  int
	lastMod     time.Time
}

type fakeS3MultipartUpload struct {
	key      string
	metadata map[string]string
	parts    map[int][]byte
}

type fakeS3WireServer struct {
	mu            sync.Mutex
	bucket        string
	pageSize      int
	objects       map[string]*fakeS3Object
	uploads       map[string]*fakeS3MultipartUpload
	nextUploadSeq int
	getCalls      atomic.Int64
	headCalls     atomic.Int64
	multipartInit atomic.Int64
	partUploads   atomic.Int64
	listPages     atomic.Int64
}

func newFakeS3WireServer(t *testing.T, bucket string, pageSize int) (*fakeS3WireServer, *httptest.Server) {
	t.Helper()
	fs := &fakeS3WireServer{
		bucket:   bucket,
		pageSize: pageSize,
		objects:  make(map[string]*fakeS3Object),
		uploads:  make(map[string]*fakeS3MultipartUpload),
	}
	srv := httptest.NewServer(http.HandlerFunc(fs.serveHTTP))
	t.Cleanup(srv.Close)
	return fs, srv
}

func extractS3Metadata(h http.Header) map[string]string {
	meta := make(map[string]string)
	for k, vals := range h {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-meta-") && len(vals) > 0 {
			meta[strings.TrimPrefix(lk, "x-amz-meta-")] = vals[0]
		}
	}
	return meta
}

func (f *fakeS3WireServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	bucketPrefix := "/" + f.bucket
	if !strings.HasPrefix(r.URL.Path, bucketPrefix) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	key := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, bucketPrefix), "/")
	q := r.URL.Query()

	// Bucket-level ListObjectsV2
	if key == "" && r.Method == http.MethodGet && q.Get("list-type") == "2" {
		f.handleListV2(w, r)
		return
	}
	// Bucket-level HeadBucket
	if key == "" && r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	// CreateMultipartUpload: POST /bucket/key?uploads
	if r.Method == http.MethodPost && q.Has("uploads") {
		f.multipartInit.Add(1)
		f.mu.Lock()
		f.nextUploadSeq++
		uploadID := fmt.Sprintf("upload-%d", f.nextUploadSeq)
		f.uploads[uploadID] = &fakeS3MultipartUpload{
			key:      key,
			metadata: extractS3Metadata(r.Header),
			parts:    make(map[int][]byte),
		}
		f.mu.Unlock()

		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>`+
			`<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`+
			`<Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId>`+
			`</InitiateMultipartUploadResult>`, f.bucket, key, uploadID)
		return
	}

	// UploadPart: PUT /bucket/key?partNumber=N&uploadId=...
	if r.Method == http.MethodPut && q.Get("uploadId") != "" && q.Get("partNumber") != "" {
		partNum, _ := strconv.Atoi(q.Get("partNumber"))
		uploadID := q.Get("uploadId")
		body, _ := io.ReadAll(r.Body)
		f.partUploads.Add(1)

		f.mu.Lock()
		up, ok := f.uploads[uploadID]
		if ok {
			up.parts[partNum] = body
		}
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("ETag", fmt.Sprintf(`"part-%d"`, partNum))
		w.WriteHeader(http.StatusOK)
		return
	}

	// CompleteMultipartUpload: POST /bucket/key?uploadId=...
	if r.Method == http.MethodPost && q.Get("uploadId") != "" {
		uploadID := q.Get("uploadId")
		_, _ = io.ReadAll(r.Body)

		f.mu.Lock()
		up, ok := f.uploads[uploadID]
		if ok {
			partNums := make([]int, 0, len(up.parts))
			for pn := range up.parts {
				partNums = append(partNums, pn)
			}
			sort.Ints(partNums)
			var assembled bytes.Buffer
			for _, pn := range partNums {
				assembled.Write(up.parts[pn])
			}
			f.objects[up.key] = &fakeS3Object{
				data:        assembled.Bytes(),
				metadata:    up.metadata,
				isMultipart: true,
				partsCount:  len(partNums),
				lastMod:     time.Now().UTC(),
			}
			delete(f.uploads, uploadID)
		}
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>`+
			`<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`+
			`<Location>/%s/%s</Location><Bucket>%s</Bucket><Key>%s</Key><ETag>"mp-etag"</ETag>`+
			`</CompleteMultipartUploadResult>`, f.bucket, key, f.bucket, key)
		return
	}

	// Single-shot PutObject
	if r.Method == http.MethodPut {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.objects[key] = &fakeS3Object{
			data:        body,
			metadata:    extractS3Metadata(r.Header),
			isMultipart: false,
			lastMod:     time.Now().UTC(),
		}
		f.mu.Unlock()
		w.Header().Set("ETag", `"single-etag"`)
		w.WriteHeader(http.StatusOK)
		return
	}

	// HeadObject
	if r.Method == http.MethodHead {
		f.headCalls.Add(1)
		f.mu.Lock()
		obj, ok := f.objects[key]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.Header().Set("ETag", `"etag"`)
		if !obj.lastMod.IsZero() {
			w.Header().Set("Last-Modified", obj.lastMod.UTC().Format(http.TimeFormat))
		}
		for mk, mv := range obj.metadata {
			w.Header().Set("x-amz-meta-"+mk, mv)
		}
		sum := sha256.Sum256(obj.data)
		b64 := base64.StdEncoding.EncodeToString(sum[:])
		if obj.isMultipart {
			// Real S3 returns COMPOSITE checksum on multipart uploads (cannot be used as whole-object SHA-256),
			// forcing StatSHA256 to rely on x-amz-meta-ox40-sha256!
			w.Header().Set("x-amz-checksum-sha256", fmt.Sprintf("%s-%d", b64, obj.partsCount))
			w.Header().Set("x-amz-checksum-type", "COMPOSITE")
		} else {
			w.Header().Set("x-amz-checksum-sha256", b64)
			w.Header().Set("x-amz-checksum-type", "FULL_OBJECT")
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	// GetObject (full + Range)
	if r.Method == http.MethodGet {
		f.getCalls.Add(1)
		f.mu.Lock()
		obj, ok := f.objects[key]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
			parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
			start, _ := strconv.Atoi(parts[0])
			end, _ := strconv.Atoi(parts[1])
			if start < 0 || start >= len(obj.data) {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			if end >= len(obj.data) {
				end = len(obj.data) - 1
			}
			slice := obj.data[start : end+1]
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(obj.data)))
			w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(slice)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.data)
		return
	}

	// DeleteObject
	if r.Method == http.MethodDelete {
		f.mu.Lock()
		delete(f.objects, key)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}

	w.WriteHeader(http.StatusMethodNotAllowed)
}

func (f *fakeS3WireServer) handleListV2(w http.ResponseWriter, r *http.Request) {
	f.listPages.Add(1)
	prefix := r.URL.Query().Get("prefix")
	token := r.URL.Query().Get("continuation-token")

	f.mu.Lock()
	var keys []string
	for k := range f.objects {
		if prefix == "" || strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	startIdx := 0
	if token != "" {
		if idx, err := strconv.Atoi(token); err == nil && idx >= 0 {
			startIdx = idx
		}
	}
	pageSize := f.pageSize
	if pageSize <= 0 {
		pageSize = 1000
	}
	endIdx := startIdx + pageSize
	isTruncated := false
	nextToken := ""
	if endIdx < len(keys) {
		isTruncated = true
		nextToken = strconv.Itoa(endIdx)
	} else {
		endIdx = len(keys)
	}

	type xmlContent struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         int64  `xml:"Size"`
	}
	type xmlListResp struct {
		XMLName               xml.Name     `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		Name                  string       `xml:"Name"`
		Prefix                string       `xml:"Prefix"`
		KeyCount              int          `xml:"KeyCount"`
		MaxKeys               int          `xml:"MaxKeys"`
		IsTruncated           bool         `xml:"IsTruncated"`
		NextContinuationToken string       `xml:"NextContinuationToken,omitempty"`
		Contents              []xmlContent `xml:"Contents"`
	}
	resp := xmlListResp{
		Name:                  f.bucket,
		Prefix:                prefix,
		KeyCount:              endIdx - startIdx,
		MaxKeys:               pageSize,
		IsTruncated:           isTruncated,
		NextContinuationToken: nextToken,
	}
	for _, k := range keys[startIdx:endIdx] {
		obj := f.objects[k]
		resp.Contents = append(resp.Contents, xmlContent{
			Key:          k,
			LastModified: obj.lastMod.Format(time.RFC3339),
			Size:         int64(len(obj.data)),
		})
	}
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(resp)
}

func TestS3Backend_WireMultipartGetRangeListPaginationAndZeroEgressMigrate(t *testing.T) {
	ctx := context.Background()
	fakeS3, srv := newFakeS3WireServer(t, "wirebucket", 2) // pageSize=2 forces multi-page List pagination

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "wirebucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
		Prefix:       "tenant1",
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// 1. > 5 MiB (9 MiB -> 2 multipart parts at 8 MiB part size) Put with WithExpectedSHA256.
	bigSize := 9 << 20
	bigData := make([]byte, bigSize)
	for i := range bigData {
		bigData[i] = byte((i * 31) % 251)
	}
	bigSum := sha256.Sum256(bigData)
	bigHex := hex.EncodeToString(bigSum[:])

	if err := b.Put(WithExpectedSHA256(ctx, bigHex), "users/1/large.enc", bytes.NewReader(bigData), int64(bigSize)); err != nil {
		t.Fatalf("multipart Put(>5MiB): %v", err)
	}
	if fakeS3.multipartInit.Load() != 1 || fakeS3.partUploads.Load() < 2 {
		t.Fatalf("expected multipart upload with >=2 parts, got init=%d parts=%d",
			fakeS3.multipartInit.Load(), fakeS3.partUploads.Load())
	}

	// 2. StatSHA256 on > 5 MiB multipart object (whose S3 checksum header is COMPOSITE) MUST
	//    return ok=false rather than trusting self-asserted x-amz-meta-ox40-sha256, with ZERO GET requests!
	sz, gotHex, ok, err := b.StatSHA256(ctx, "users/1/large.enc")
	if err != nil || ok || sz != int64(bigSize) || gotHex != "" {
		t.Fatalf("StatSHA256(>5MiB multipart) = (%d, %q, %v, %v), want (%d, \"\", false, nil)",
			sz, gotHex, ok, err, bigSize)
	}
	if fakeS3.getCalls.Load() != 0 {
		t.Fatalf("StatSHA256 must not issue GET requests, got %d", fakeS3.getCalls.Load())
	}

	// 3. Get returns exact > 5 MiB reassembled object.
	rc, getSize, err := b.Get(ctx, "users/1/large.enc")
	if err != nil {
		t.Fatalf("Get(>5MiB): %v", err)
	}
	gotData, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || getSize != int64(bigSize) || !bytes.Equal(gotData, bigData) {
		t.Fatalf("Get(>5MiB) mismatch: size=%d len=%d err=%v", getSize, len(gotData), err)
	}

	// 4. Non-zero GetRange returns exact middle slice.
	const rangeOffset = 1<<20 + 17
	const rangeLen = 4096
	rrc, err := b.GetRange(ctx, "users/1/large.enc", rangeOffset, rangeLen)
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	gotRange, err := io.ReadAll(rrc)
	_ = rrc.Close()
	if err != nil || !bytes.Equal(gotRange, bigData[rangeOffset:rangeOffset+rangeLen]) {
		t.Fatalf("GetRange mismatch: len=%d err=%v", len(gotRange), err)
	}

	// 5. List pagination across multiple pages (5 objects with pageSize=2 -> 3 pages).
	for _, k := range []string{"users/1/a.enc", "users/1/b.enc", "users/1/c.enc", "users/1/d.enc"} {
		if err := b.Put(ctx, k, bytes.NewReader([]byte(k)), int64(len(k))); err != nil {
			t.Fatalf("Put(%s): %v", k, err)
		}
	}
	var listed []string
	if err := b.List(ctx, "users/1/", func(obj ObjectInfo) error {
		listed = append(listed, obj.Key)
		return nil
	}); err != nil {
		t.Fatalf("List: %v", err)
	}
	wantListed := []string{"users/1/a.enc", "users/1/b.enc", "users/1/c.enc", "users/1/d.enc", "users/1/large.enc"}
	if len(listed) != len(wantListed) {
		t.Fatalf("List returned %v, want %v", listed, wantListed)
	}
	for i := range wantListed {
		if listed[i] != wantListed[i] {
			t.Fatalf("List[%d]=%q, want %q", i, listed[i], wantListed[i])
		}
	}
	if fakeS3.listPages.Load() < 3 {
		t.Fatalf("expected multi-page List (>=3 pages for 5 items at pageSize=2), got %d", fakeS3.listPages.Load())
	}

	// 6. Local -> S3 Migrate on a > 8 MiB (9 MiB -> 2 multipart parts) object MUST stream back (dst.Get)
	//    and genuinely hash the destination bytes instead of trusting self-asserted ox40-sha256 metadata!
	localSrc, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer localSrc.Close()

	migData := make([]byte, 9<<20)
	for i := range migData {
		migData[i] = byte((i * 17) % 253)
	}
	if err := localSrc.Put(ctx, "users/9/migrated-9m.enc", bytes.NewReader(migData), int64(len(migData))); err != nil {
		t.Fatalf("localSrc.Put: %v", err)
	}

	getsBefore := fakeS3.getCalls.Load()
	mpBefore := fakeS3.multipartInit.Load()
	report, err := Migrate(ctx, localSrc, b, MigrateOptions{Concurrency: 2})
	if err != nil {
		t.Fatalf("Migrate(Local -> S3 >8MiB multipart): %v", err)
	}
	if report.Copied != 1 || report.Failed != 0 || report.BytesCopied != int64(len(migData)) {
		t.Fatalf("unexpected Migrate report: %+v", report)
	}
	if fakeS3.multipartInit.Load() <= mpBefore {
		t.Fatalf("expected true multipart upload for 9 MiB object")
	}
	if deltaGets := fakeS3.getCalls.Load() - getsBefore; deltaGets != 1 {
		t.Fatalf("expected 1 real S3 GET read-back verification during >8MiB multipart Local->S3 migration, got %d", deltaGets)
	}
}

func TestS3Backend_ProbeSemaphoreRespectsContextCancellation(t *testing.T) {
	ctx := context.Background()
	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     "http://127.0.0.1:1",
		Bucket:       "test-bucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	if cap(b.probeSem) != maxS3ProbeBuffers {
		t.Fatalf("probeSem capacity = %d, want %d", cap(b.probeSem), maxS3ProbeBuffers)
	}
	// Saturate the probe semaphore and verify an unknown-size Put fails promptly when ctx cancels.
	for i := 0; i < cap(b.probeSem); i++ {
		b.probeSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(b.probeSem); i++ {
			<-b.probeSem
		}
	}()

	waitCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	err = b.Put(waitCtx, "users/1/blocked.enc", io.NopCloser(bytes.NewReader([]byte("abc"))), -1)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded when probeSem saturated, got %v", err)
	}
}

func TestS3Backend_InvalidRangeMappingAndNonSeekableSizeCheck(t *testing.T) {
	ctx := context.Background()

	var putCalls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			switch r.URL.Path {
			case "/mybucket/users/1/xml-invalid-range.enc":
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+
					`<Error><Code>InvalidRange</Code><Message>The requested range is not satisfiable</Message></Error>`)
			case "/mybucket/users/1/bare-416.enc":
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		case http.MethodPut:
			_, _ = io.ReadAll(r.Body)
			putCalls.Add(1)
			w.Header().Set("ETag", `"ok"`)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "test-ak",
		SecretKey:    "test-sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	// 1. S3 InvalidRange XML error code maps to storage.ErrInvalidRange.
	if _, err := b.GetRange(ctx, "users/1/xml-invalid-range.enc", 9999, 10); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("GetRange(InvalidRange XML) = %v, want ErrInvalidRange", err)
	}
	// Bare HTTP 416 also maps to storage.ErrInvalidRange.
	if _, err := b.GetRange(ctx, "users/1/bare-416.enc", 9999, 10); !errors.Is(err, ErrInvalidRange) {
		t.Fatalf("GetRange(bare 416) = %v, want ErrInvalidRange", err)
	}

	// 2. Non-seekable <= 5 MiB Put with size > 0 rejects truncated payloads without calling PutObject.
	putCalls.Store(0)
	truncated := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("A"), 60)))
	if err := b.Put(ctx, "users/1/truncated.enc", truncated, 100); err == nil {
		t.Fatalf("expected error for truncated non-seekable payload (60 != 100)")
	}
	if got := putCalls.Load(); got != 0 {
		t.Fatalf("truncated non-seekable Put must not call S3 PutObject, got %d calls", got)
	}

	// 3. Non-seekable <= 5 MiB Put with size > 0 rejects extra bytes without calling PutObject.
	extra := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("B"), 150)))
	if err := b.Put(ctx, "users/1/extra.enc", extra, 100); err == nil {
		t.Fatalf("expected error for oversized non-seekable payload (150 != 100)")
	}
	if got := putCalls.Load(); got != 0 {
		t.Fatalf("oversized non-seekable Put must not call S3 PutObject, got %d calls", got)
	}

	// 4. Non-seekable Put with declared size > 0 whose stream exceeds 5 MiB must also fail cleanly.
	huge := io.NopCloser(bytes.NewReader(make([]byte, s3SingleShotMaxSize+16)))
	if err := b.Put(ctx, "users/1/huge.enc", huge, 100); err == nil {
		t.Fatalf("expected error when non-seekable payload exceeds 5 MiB despite declared size=100")
	}
	if got := putCalls.Load(); got != 0 {
		t.Fatalf("huge oversized non-seekable Put must not call S3 PutObject, got %d calls", got)
	}

	// 5. Exact matching non-seekable payload and unknown-size (-1) payload both succeed cleanly.
	exact := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("C"), 100)))
	if err := b.Put(ctx, "users/1/exact.enc", exact, 100); err != nil {
		t.Fatalf("Put(exact non-seekable): %v", err)
	}
	unknown := io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("D"), 150)))
	if err := b.Put(ctx, "users/1/unknown.enc", unknown, -1); err != nil {
		t.Fatalf("Put(unknown-size non-seekable): %v", err)
	}
	if got := putCalls.Load(); got != 2 {
		t.Fatalf("expected 2 successful single-shot PutObject calls, got %d", got)
	}
}

func TestS3Backend_ProbeSemaphoreReleasedBeforeMultipartUpload(t *testing.T) {
	ctx := context.Background()

	inMultipartCh := make(chan struct{}, 1)
	allowContinueCh := make(chan struct{})
	var (
		mu              sync.Mutex
		multipartBytes  int64
		singleShotCalls int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.Method == http.MethodPost && q.Has("uploads"):
			// Inside b.uploader.Upload CreateMultipartUpload: pause so the test can assert
			// probeSem is already free and run a concurrent unknown-size Put while Upload runs.
			select {
			case inMultipartCh <- struct{}{}:
			default:
			}
			select {
			case <-allowContinueCh:
			case <-r.Context().Done():
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+
				`<InitiateMultipartUploadResult><Bucket>mybucket</Bucket><Key>`+strings.TrimPrefix(r.URL.Path, "/mybucket/")+`</Key><UploadId>up-probe-1</UploadId></InitiateMultipartUploadResult>`)

		case r.Method == http.MethodPut && q.Get("uploadId") != "":
			n, _ := io.Copy(io.Discard, r.Body)
			mu.Lock()
			multipartBytes += n
			mu.Unlock()
			w.Header().Set("ETag", `"etag-part-`+q.Get("partNumber")+`"`)
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPost && q.Get("uploadId") != "":
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>`+
				`<CompleteMultipartUploadResult><Bucket>mybucket</Bucket><Key>`+strings.TrimPrefix(r.URL.Path, "/mybucket/")+`</Key><ETag>"etag-final"</ETag></CompleteMultipartUploadResult>`)

		case r.Method == http.MethodPut:
			_, _ = io.Copy(io.Discard, r.Body)
			mu.Lock()
			singleShotCalls++
			mu.Unlock()
			w.Header().Set("ETag", `"etag-single"`)
			w.WriteHeader(http.StatusOK)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "test-ak",
		SecretKey:    "test-sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}
	// Restrict probeSem capacity to 1 so holding it across uploader.Upload would deadlock any concurrent probe.
	b.probeSem = make(chan struct{}, 1)

	// Use 9 MiB (> 5 MiB probe limit AND > 8 MiB uploader PartSize) so b.uploader.Upload
	// executes a true multipart upload (POST ?uploads -> UploadPart -> CompleteMultipartUpload).
	largePayload := bytes.Repeat([]byte("M"), 9<<20)
	largeErrCh := make(chan error, 1)
	go func() {
		largeErrCh <- b.Put(ctx, "users/1/large-unknown.enc", io.NopCloser(bytes.NewReader(largePayload)), -1)
	}()

	select {
	case <-inMultipartCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for multipart Upload to start")
	}

	if held := len(b.probeSem); held != 0 {
		close(allowContinueCh)
		t.Fatalf("expected probeSem to be released before b.uploader.Upload runs, got len(probeSem)=%d", held)
	}

	// Prove a concurrent unknown-size small upload acquires probeSem and completes immediately
	// while the >5 MiB multipart upload is still paused inside b.uploader.Upload!
	smallCtx, smallCancel := context.WithTimeout(ctx, 2*time.Second)
	defer smallCancel()
	if err := b.Put(smallCtx, "users/1/small-concurrent.enc", io.NopCloser(bytes.NewReader([]byte("concurrent-small"))), -1); err != nil {
		close(allowContinueCh)
		t.Fatalf("concurrent unknown-size small Put blocked or failed while multipart Upload in flight: %v", err)
	}

	close(allowContinueCh)
	if err := <-largeErrCh; err != nil {
		t.Fatalf("large unknown-size Put failed: %v", err)
	}

	mu.Lock()
	gotMultipartBytes := multipartBytes
	gotSingle := singleShotCalls
	mu.Unlock()
	if gotMultipartBytes != int64(len(largePayload)) {
		t.Fatalf("multipart uploaded bytes = %d, want %d", gotMultipartBytes, len(largePayload))
	}
	if gotSingle != 1 {
		t.Fatalf("singleShotCalls = %d, want 1", gotSingle)
	}
	if held := len(b.probeSem); held != 0 {
		t.Fatalf("probeSem leaked after Put completion: len=%d", held)
	}
}

func TestS3Backend_ChecksumModeCompatibilityAndStrictVerification(t *testing.T) {
	ctx := context.Background()

	// Invalid ChecksumMode must fail fast.
	if _, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     "http://127.0.0.1:9000",
		Bucket:       "mybucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		ChecksumMode: "bogus",
	}); err == nil {
		t.Fatalf("expected error for invalid S3 ChecksumMode")
	}

	// 1. Default ("when_required") MUST NOT send x-amz-sdk-checksum-algorithm or
	//    x-amz-checksum-sha256 headers on single-part PutObject or multipart CreateMultipartUpload/UploadPart
	//    (simulating strict R2/B2/Yandex/Selectel/Ceph endpoints that reject SDK v2 default checksums).
	var (
		mu              sync.Mutex
		observedHeaders []http.Header
	)
	fakeS3, _ := newFakeS3WireServer(t, "compatbucket", 100)
	compatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		observedHeaders = append(observedHeaders, r.Header.Clone())
		mu.Unlock()
		fakeS3.serveHTTP(w, r)
	}))
	defer compatSrv.Close()

	bDefault, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     compatSrv.URL,
		Bucket:       "compatbucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend(when_required): %v", err)
	}
	if bDefault.Info()["checksum_mode"] != "when_required" {
		t.Fatalf("Info()[checksum_mode] = %v, want when_required", bDefault.Info()["checksum_mode"])
	}

	smallPayload := []byte("r2-b2-compat-small-payload")
	if err := bDefault.Put(ctx, "users/1/small.enc", bytes.NewReader(smallPayload), int64(len(smallPayload))); err != nil {
		t.Fatalf("Put(small, when_required): %v", err)
	}
	largePayload := bytes.Repeat([]byte("R"), 9<<20)
	if err := bDefault.Put(ctx, "users/1/large.enc", bytes.NewReader(largePayload), int64(len(largePayload))); err != nil {
		t.Fatalf("Put(large, when_required): %v", err)
	}
	if fakeS3.multipartInit.Load() < 1 {
		t.Fatalf("expected true multipart upload for 9 MiB largePayload in when_required mode")
	}

	mu.Lock()
	for i, h := range observedHeaders {
		if alg := h.Get("X-Amz-Sdk-Checksum-Algorithm"); alg != "" {
			mu.Unlock()
			t.Fatalf("when_required request %d unexpectedly sent X-Amz-Sdk-Checksum-Algorithm=%q", i, alg)
		}
		if sha := h.Get("X-Amz-Checksum-Sha256"); sha != "" {
			mu.Unlock()
			t.Fatalf("when_required request %d unexpectedly sent X-Amz-Checksum-Sha256=%q", i, sha)
		}
		if crc := h.Get("X-Amz-Checksum-Crc32"); crc != "" {
			mu.Unlock()
			t.Fatalf("when_required request %d unexpectedly sent X-Amz-Checksum-Crc32=%q", i, crc)
		}
	}
	observedHeaders = nil
	mu.Unlock()

	// 2. "required" mode MUST explicitly send SHA256 checksum algorithm on single-part and multipart uploads.
	bRequired, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     compatSrv.URL,
		Bucket:       "compatbucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
		ChecksumMode: "required",
	})
	if err != nil {
		t.Fatalf("NewS3Backend(required): %v", err)
	}
	if bRequired.Info()["checksum_mode"] != "required" {
		t.Fatalf("Info()[checksum_mode] = %v, want required", bRequired.Info()["checksum_mode"])
	}
	if err := bRequired.Put(ctx, "users/1/req-small.enc", bytes.NewReader(smallPayload), int64(len(smallPayload))); err != nil {
		t.Fatalf("Put(small, required): %v", err)
	}
	if err := bRequired.Put(ctx, "users/1/req-large.enc", bytes.NewReader(largePayload), int64(len(largePayload))); err != nil {
		t.Fatalf("Put(large, required): %v", err)
	}

	mu.Lock()
	sawSHA256Header := false
	for _, h := range observedHeaders {
		if strings.EqualFold(h.Get("X-Amz-Sdk-Checksum-Algorithm"), "SHA256") ||
			strings.EqualFold(h.Get("X-Amz-Checksum-Algorithm"), "SHA256") ||
			h.Get("X-Amz-Checksum-Sha256") != "" {
			sawSHA256Header = true
			break
		}
	}
	mu.Unlock()
	if !sawSHA256Header {
		t.Fatalf("expected SHA256 checksum header when S3_CHECKSUM_MODE=required")
	}

	// 3. Silent multipart corruption on S3 (where x-amz-meta-ox40-sha256 still holds the original hash!)
	//    MUST be caught by Migrate's real read-back SHA-256 check and MUST NOT delete the source object!
	corruptFake, _ := newFakeS3WireServer(t, "corruptbucket", 100)
	corruptSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		corruptFake.serveHTTP(w, r)
		// After CompleteMultipartUpload finishes, silently flip a byte in stored object data
		// while leaving x-amz-meta-ox40-sha256 untouched!
		if r.Method == http.MethodPost && r.URL.Query().Get("uploadId") != "" {
			corruptFake.mu.Lock()
			for _, obj := range corruptFake.objects {
				if len(obj.data) > 100 {
					obj.data[50] ^= 0xFF
				}
			}
			corruptFake.mu.Unlock()
		}
	}))
	defer corruptSrv.Close()

	bCorrupt, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     corruptSrv.URL,
		Bucket:       "corruptbucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
	})
	if err != nil {
		t.Fatalf("NewS3Backend(corrupt): %v", err)
	}

	localSrc, err := NewLocalBackend(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	defer localSrc.Close()

	mpData := bytes.Repeat([]byte("Z"), 9<<20)
	if err := localSrc.Put(ctx, "users/1/mp-corrupt.enc", bytes.NewReader(mpData), int64(len(mpData))); err != nil {
		t.Fatalf("localSrc.Put: %v", err)
	}

	rep, err := Migrate(ctx, localSrc, bCorrupt, MigrateOptions{
		Concurrency:  1,
		DeleteSource: true,
	})
	if err == nil || rep.Failed != 1 {
		t.Fatalf("expected Migrate to detect corrupted multipart S3 object, got rep=%+v err=%v", rep, err)
	}
	if rep.Deleted != 0 {
		t.Fatalf("CRITICAL: Migrate deleted source object despite corrupted destination (Deleted=%d)", rep.Deleted)
	}
	if corruptFake.getCalls.Load() != 1 {
		t.Fatalf("expected 1 read-back GET call during corrupted multipart Migrate, got %d", corruptFake.getCalls.Load())
	}
	if _, statErr := localSrc.Stat(ctx, "users/1/mp-corrupt.enc"); statErr != nil {
		t.Fatalf("source object must remain intact after failed verification: %v", statErr)
	}
}

func TestS3Backend_StatInfo(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3WireServer(t, "statbucket", 100)

	b, err := NewS3Backend(ctx, config.S3Config{
		Endpoint:     srv.URL,
		Bucket:       "statbucket",
		Region:       "us-east-1",
		AccessKey:    "ak",
		SecretKey:    "sk",
		UsePathStyle: true,
		Prefix:       "tenant-x",
	})
	if err != nil {
		t.Fatalf("NewS3Backend: %v", err)
	}

	var provider StatInfoProvider = b
	key := "_0x40/manifest.enc"
	payload := []byte("sealed-s3-manifest-bytes")
	if err := b.Put(ctx, key, bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("Put: %v", err)
	}

	wantMod := time.Date(2026, 7, 1, 14, 15, 16, 0, time.UTC)
	fake.mu.Lock()
	fake.objects["tenant-x/"+key].lastMod = wantMod
	fake.mu.Unlock()

	headBefore := fake.headCalls.Load()
	listBefore := fake.listPages.Load()

	info, err := provider.StatInfo(ctx, key)
	if err != nil {
		t.Fatalf("StatInfo(%q): %v", key, err)
	}
	if info.Key != key || info.Size != int64(len(payload)) {
		t.Fatalf("StatInfo = %+v, want key=%q size=%d", info, key, len(payload))
	}
	if info.LastModified.Location() != time.UTC || !info.LastModified.Equal(wantMod) {
		t.Fatalf("StatInfo LastModified = %v (loc=%v), want %v UTC", info.LastModified, info.LastModified.Location(), wantMod)
	}
	if fake.headCalls.Load()-headBefore != 1 {
		t.Fatalf("expected exactly 1 HeadObject call, got %d", fake.headCalls.Load()-headBefore)
	}
	if fake.listPages.Load()-listBefore != 0 {
		t.Fatalf("expected 0 ListObjectsV2 calls, got %d", fake.listPages.Load()-listBefore)
	}

	if _, err := provider.StatInfo(ctx, "_0x40/missing.enc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing key, got %v", err)
	}
	if _, err := provider.StatInfo(ctx, "../escape"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for traversal key, got %v", err)
	}
}



