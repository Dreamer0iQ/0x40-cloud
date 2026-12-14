package webdav

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/gin-gonic/gin"
)

type countingStreamBackend struct {
	FileBackend
	mu     sync.Mutex
	calls  int
	ranges []*utils.ByteRange
}

func (c *countingStreamBackend) StreamFile(ctx context.Context, file *models.File, byteRange *utils.ByteRange, dst io.Writer) error {
	c.mu.Lock()
	c.calls++
	if byteRange != nil {
		cp := *byteRange
		c.ranges = append(c.ranges, &cp)
	} else {
		c.ranges = append(c.ranges, nil)
	}
	c.mu.Unlock()
	return c.FileBackend.StreamFile(ctx, file, byteRange, dst)
}

func (c *countingStreamBackend) resetCounts() {
	c.mu.Lock()
	c.calls = 0
	c.ranges = nil
	c.mu.Unlock()
}

func (c *countingStreamBackend) stats() (int, []*utils.ByteRange) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*utils.ByteRange, len(c.ranges))
	copy(out, c.ranges)
	return c.calls, out
}

func TestDavReadFile_SingleStreamSequentialAndSeek(t *testing.T) {
	ctx := context.Background()
	mem := newMemEncryptedBackend(t, 10*1024*1024, 50*1024*1024)
	counter := &countingStreamBackend{FileBackend: mem}

	// Upload a 1 MiB (16 x 64 KiB chunks) random payload.
	payload := make([]byte, 1024*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	stored, err := mem.ReplaceOrUploadStream(ctx, 1, "/", "big.bin", int64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ReplaceOrUploadStream: %v", err)
	}
	info := fileInfoFromModel(stored, false, "/big.bin", stored.UpdatedAt)

	// 1. Open + Stat + Close without Read -> 0 StreamFile calls (HEAD path).
	f0 := newDavReadFile(ctx, counter, stored, info)
	if st, err := f0.Stat(); err != nil || st.Size() != int64(len(payload)) {
		t.Fatalf("Stat failed: st=%v err=%v", st, err)
	}
	if err := f0.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if calls, _ := counter.stats(); calls != 0 {
		t.Fatalf("expected 0 StreamFile calls for Stat-only open, got %d", calls)
	}

	// 2. Classic ServeContent probe (SeekEnd -> SeekStart) + 256 small 4 KiB reads -> EXACTLY 1 StreamFile call!
	counter.resetCounts()
	f1 := newDavReadFile(ctx, counter, stored, info)
	if endPos, err := f1.Seek(0, io.SeekEnd); err != nil || endPos != int64(len(payload)) {
		t.Fatalf("SeekEnd: pos=%d err=%v", endPos, err)
	}
	if startPos, err := f1.Seek(0, io.SeekStart); err != nil || startPos != 0 {
		t.Fatalf("SeekStart: pos=%d err=%v", startPos, err)
	}
	var got bytes.Buffer
	smallBuf := make([]byte, 4096)
	for {
		n, rerr := f1.Read(smallBuf)
		if n > 0 {
			got.Write(smallBuf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			t.Fatalf("Read failed: %v", rerr)
		}
	}
	if err := f1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("sequential read content mismatch (got %d bytes, want %d bytes)", got.Len(), len(payload))
	}
	if calls, ranges := counter.stats(); calls != 1 || ranges[0] != nil {
		t.Fatalf("expected exactly 1 full-stream call (byteRange=nil) for 1 MiB sequential read, got calls=%d ranges=%+v", calls, ranges)
	}

	// 3. No-op Seek(0, SeekCurrent) and Seek(curPos, SeekStart) mid-stream must NOT reopen stream.
	counter.resetCounts()
	f2 := newDavReadFile(ctx, counter, stored, info)
	firstPart := make([]byte, 64*1024)
	if _, err := io.ReadFull(f2, firstPart); err != nil {
		t.Fatalf("ReadFull(firstPart): %v", err)
	}
	if pos, err := f2.Seek(0, io.SeekCurrent); err != nil || pos != 64*1024 {
		t.Fatalf("SeekCurrent(0): pos=%d err=%v", pos, err)
	}
	if pos, err := f2.Seek(64*1024, io.SeekStart); err != nil || pos != 64*1024 {
		t.Fatalf("SeekStart(64KiB): pos=%d err=%v", pos, err)
	}
	rest, err := io.ReadAll(f2)
	if err != nil {
		t.Fatalf("ReadAll(rest): %v", err)
	}
	if err := f2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !bytes.Equal(append(firstPart, rest...), payload) {
		t.Fatalf("no-op seek read mismatch")
	}
	if calls, _ := counter.stats(); calls != 1 {
		t.Fatalf("expected no-op Seek to keep single stream (1 call), got %d calls", calls)
	}

	// 4. Discontinuous Seeks close the active stream and reopen at the new offset cleanly.
	counter.resetCounts()
	f3 := newDavReadFile(ctx, counter, stored, info)
	head := make([]byte, 16*1024)
	if _, err := io.ReadFull(f3, head); err != nil {
		t.Fatalf("ReadFull(head): %v", err)
	}
	if !bytes.Equal(head, payload[:16*1024]) {
		t.Fatalf("head slice mismatch")
	}

	const offA = 512 * 1024
	if pos, err := f3.Seek(offA, io.SeekStart); err != nil || pos != offA {
		t.Fatalf("Seek(offA): pos=%d err=%v", pos, err)
	}
	mid := make([]byte, 32*1024)
	if _, err := io.ReadFull(f3, mid); err != nil {
		t.Fatalf("ReadFull(mid): %v", err)
	}
	if !bytes.Equal(mid, payload[offA:offA+32*1024]) {
		t.Fatalf("mid slice mismatch after forward seek")
	}

	const offB = 128 * 1024
	if pos, err := f3.Seek(offB, io.SeekStart); err != nil || pos != offB {
		t.Fatalf("Seek(offB): pos=%d err=%v", pos, err)
	}
	back := make([]byte, 16*1024)
	if _, err := io.ReadFull(f3, back); err != nil {
		t.Fatalf("ReadFull(back): %v", err)
	}
	if !bytes.Equal(back, payload[offB:offB+16*1024]) {
		t.Fatalf("back slice mismatch after backward seek")
	}
	if err := f3.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	calls, ranges := counter.stats()
	if calls != 3 {
		t.Fatalf("expected 3 StreamFile calls (initial + 2 discontinuous seeks), got %d", calls)
	}
	if ranges[0] != nil {
		t.Fatalf("expected call 0 byteRange=nil, got %+v", ranges[0])
	}
	if ranges[1] == nil || ranges[1].Start != offA || ranges[1].End != int64(len(payload))-1 {
		t.Fatalf("expected call 1 range [%d..%d], got %+v", offA, len(payload)-1, ranges[1])
	}
	if ranges[2] == nil || ranges[2].Start != offB || ranges[2].End != int64(len(payload))-1 {
		t.Fatalf("expected call 2 range [%d..%d], got %+v", offB, len(payload)-1, ranges[2])
	}
}

func TestWebDAV_RcloneHeaders_GET_HEAD_Range(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mem := newMemEncryptedBackend(t, 10*1024*1024, 50*1024*1024)
	counter := &countingStreamBackend{FileBackend: mem}

	authFn := func(_ context.Context, username, password string) (uint, bool, error) {
		if username == "alice" && password == "0x40_pat_alice_rw" {
			return 1, true, nil
		}
		return 0, false, http.ErrNoCookie
	}
	qp := &mockQuotaProvider{userLimit: 50 * 1024 * 1024, maxUploadSize: 10 * 1024 * 1024}
	h := newHandlerWithBackend(counter, authFn, qp, nil, t.TempDir())

	router := gin.New()
	h.RegisterRoutes(router)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	payload := bytes.Repeat([]byte("rclone-integrity-block-"), 15000) // ~345 KiB (> 256 KiB!)
	sum := sha256.Sum256(payload)
	wantChecksum := "SHA256:" + hex.EncodeToString(sum[:])

	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/dav/rclone.bin", bytes.NewReader(payload))
	putReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	putResp, err := srv.Client().Do(putReq)
	if err != nil {
		t.Fatalf("PUT failed: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT expected 201, got %d", putResp.StatusCode)
	}

	storedFile, isDir, err := mem.FindByFullPath(1, "/rclone.bin")
	if err != nil || isDir || storedFile == nil {
		t.Fatalf("FindByFullPath failed: file=%v isDir=%v err=%v", storedFile, isDir, err)
	}
	wantMtime := strconv.FormatInt(storedFile.UpdatedAt.Unix(), 10)

	// 1. HEAD exposes OC-Checksum and X-OC-Mtime with 0 StreamFile calls.
	counter.resetCounts()
	headReq, _ := http.NewRequest(http.MethodHead, srv.URL+"/dav/rclone.bin", nil)
	headReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	headResp, err := srv.Client().Do(headReq)
	if err != nil {
		t.Fatalf("HEAD failed: %v", err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD expected 200, got %d", headResp.StatusCode)
	}
	if got := headResp.Header.Get("OC-Checksum"); got != wantChecksum {
		t.Fatalf("HEAD OC-Checksum=%q, want %q", got, wantChecksum)
	}
	if got := headResp.Header.Get("X-OC-Mtime"); got != wantMtime {
		t.Fatalf("HEAD X-OC-Mtime=%q, want %q", got, wantMtime)
	}
	if calls, _ := counter.stats(); calls != 0 {
		t.Fatalf("HEAD must perform 0 StreamFile calls, got %d", calls)
	}

	// 2. Full GET exposes OC-Checksum and X-OC-Mtime in exactly 1 StreamFile call.
	counter.resetCounts()
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dav/rclone.bin", nil)
	getReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	getResp, err := srv.Client().Do(getReq)
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET expected 200, got %d", getResp.StatusCode)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("GET body mismatch")
	}
	if got := getResp.Header.Get("OC-Checksum"); got != wantChecksum {
		t.Fatalf("GET OC-Checksum=%q, want %q", got, wantChecksum)
	}
	if got := getResp.Header.Get("X-OC-Mtime"); got != wantMtime {
		t.Fatalf("GET X-OC-Mtime=%q, want %q", got, wantMtime)
	}
	if calls, _ := counter.stats(); calls != 1 {
		t.Fatalf("full GET of 345 KiB file must perform exactly 1 StreamFile call, got %d", calls)
	}

	// 3. Range GET (206) also exposes OC-Checksum and X-OC-Mtime.
	counter.resetCounts()
	rangeReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dav/rclone.bin", nil)
	rangeReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	rangeReq.Header.Set("Range", "bytes=100-199")
	rangeResp, err := srv.Client().Do(rangeReq)
	if err != nil {
		t.Fatalf("Range GET failed: %v", err)
	}
	rangeBody, _ := io.ReadAll(rangeResp.Body)
	rangeResp.Body.Close()
	if rangeResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("Range GET expected 206, got %d", rangeResp.StatusCode)
	}
	if !bytes.Equal(rangeBody, payload[100:200]) {
		t.Fatalf("Range GET payload mismatch")
	}
	if got := rangeResp.Header.Get("OC-Checksum"); got != wantChecksum {
		t.Fatalf("Range GET OC-Checksum=%q, want %q", got, wantChecksum)
	}
	if got := rangeResp.Header.Get("X-OC-Mtime"); got != wantMtime {
		t.Fatalf("Range GET X-OC-Mtime=%q, want %q", got, wantMtime)
	}

	// 4. 404 response must NOT emit OC-Checksum or X-OC-Mtime.
	missingReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dav/does-not-exist.bin", nil)
	missingReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	missingResp, err := srv.Client().Do(missingReq)
	if err != nil {
		t.Fatalf("missing GET failed: %v", err)
	}
	missingResp.Body.Close()
	if missingResp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing GET expected 404, got %d", missingResp.StatusCode)
	}
	if missingResp.Header.Get("OC-Checksum") != "" || missingResp.Header.Get("X-OC-Mtime") != "" {
		t.Fatalf("404 must not expose OC-Checksum or X-OC-Mtime")
	}
}

func TestWebDAV_ExtensionlessFileMIMESniffSingleStreamGet(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	mem := newMemEncryptedBackend(t, 10*1024*1024, 50*1024*1024)
	counter := &countingStreamBackend{FileBackend: mem}

	authFn := func(_ context.Context, username, password string) (uint, bool, error) {
		if username == "alice" && password == "0x40_pat_alice_rw" {
			return 1, true, nil
		}
		return 0, false, http.ErrNoCookie
	}
	qp := &mockQuotaProvider{userLimit: 50 * 1024 * 1024, maxUploadSize: 10 * 1024 * 1024}
	h := newHandlerWithBackend(counter, authFn, qp, nil, t.TempDir())

	router := gin.New()
	h.RegisterRoutes(router)
	srv := httptest.NewServer(router)
	t.Cleanup(srv.Close)

	// Upload an extensionless file and clear its stored MimeType so davFileInfo.ContentType returns
	// ErrNotImplemented, forcing http.ServeContent to read 512 bytes for MIME sniffing and Seek(0)!
	payload := append([]byte("# 0x40 Cloud Extensionless README\n"), bytes.Repeat([]byte("line of plain text content\n"), 2000)...)
	stored, err := mem.ReplaceOrUploadStream(ctx, 1, "/", "README", int64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ReplaceOrUploadStream(README): %v", err)
	}
	mem.mu.Lock()
	mem.files[stored.ID].MimeType = ""
	mem.mu.Unlock()

	counter.resetCounts()
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dav/README", nil)
	getReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	getResp, err := srv.Client().Do(getReq)
	if err != nil {
		t.Fatalf("GET /dav/README: %v", err)
	}
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()

	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /dav/README status=%d, want 200", getResp.StatusCode)
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("GET /dav/README body mismatch: got %d bytes, want %d", len(body), len(payload))
	}
	if ct := getResp.Header.Get("Content-Type"); ct == "" {
		t.Fatalf("expected http.ServeContent to sniff Content-Type on extensionless file")
	}
	if calls, _ := counter.stats(); calls != 1 {
		t.Fatalf("P2: extensionless GET with 512B MIME sniff must perform exactly 1 StreamFile call, got %d", calls)
	}

	// Small (< 512B) extensionless file: MIME sniff + Seek(0) + full body also completes in 1 StreamFile call!
	smallPayload := []byte("tiny extensionless readme body\n")
	smallStored, err := mem.ReplaceOrUploadStream(ctx, 1, "/", "LICENSE", int64(len(smallPayload)), bytes.NewReader(smallPayload))
	if err != nil {
		t.Fatalf("ReplaceOrUploadStream(LICENSE): %v", err)
	}
	mem.mu.Lock()
	mem.files[smallStored.ID].MimeType = ""
	mem.mu.Unlock()

	counter.resetCounts()
	smallReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/dav/LICENSE", nil)
	smallReq.SetBasicAuth("alice", "0x40_pat_alice_rw")
	smallResp, err := srv.Client().Do(smallReq)
	if err != nil {
		t.Fatalf("GET /dav/LICENSE: %v", err)
	}
	smallBody, _ := io.ReadAll(smallResp.Body)
	smallResp.Body.Close()
	if smallResp.StatusCode != http.StatusOK || !bytes.Equal(smallBody, smallPayload) {
		t.Fatalf("GET /dav/LICENSE status=%d body=%q", smallResp.StatusCode, string(smallBody))
	}
	if calls, _ := counter.stats(); calls != 1 {
		t.Fatalf("P2: small (<512B) extensionless GET must perform exactly 1 StreamFile call, got %d", calls)
	}

	// Direct davReadFile check: 512B sniff + Seek(0) + full ReadAll on a compressed file still uses 1 StreamFile call.
	compInfo := fileInfoFromModel(stored, false, "/README", stored.UpdatedAt)
	compCopy := *stored
	compCopy.IsCompressed = true
	compInfo.isCompressed = true
	counter.resetCounts()
	rf := newDavReadFile(ctx, counter, &compCopy, compInfo)
	sniff := make([]byte, 512)
	if _, err := io.ReadFull(rf, sniff); err != nil {
		t.Fatalf("ReadFull(512): %v", err)
	}
	if pos, err := rf.Seek(0, io.SeekStart); err != nil || pos != 0 {
		t.Fatalf("Seek(0): pos=%d err=%v", pos, err)
	}
	fullOut, err := io.ReadAll(rf)
	if closeErr := rf.Close(); closeErr != nil {
		t.Fatalf("rf.Close: %v", closeErr)
	}
	if err != nil {
		t.Fatalf("io.ReadAll after sniff Seek(0): %v", err)
	}
	if !bytes.Equal(fullOut, payload) {
		t.Fatalf("buffered-sniff ReadAll mismatch: got %d bytes, want %d", len(fullOut), len(payload))
	}
	if calls, _ := counter.stats(); calls != 1 {
		t.Fatalf("expected 1 StreamFile call after 512B sniff + Seek(0), got %d", calls)
	}
}
