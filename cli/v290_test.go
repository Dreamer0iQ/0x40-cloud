package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// --- DevOps P1-1: UploadFileDirectContext pipe-close error masking regression tests ---

type v290RoundTripFunc func(*http.Request) (*http.Response, error)

func (f v290RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestP1_1_UploadFileDirectRetriesTransientTransportReset(t *testing.T) {
	const token = "0x40_pat_direct_retry_reset"
	mock := newMockServer(token)

	// Payload large enough (256 KiB, <= 5 MiB direct threshold) so the multipart writer goroutine
	// is guaranteed to be blocked writing into io.Pipe when the transport resets mid-body.
	payload := bytes.Repeat([]byte("0x40-direct-upload-retry-payload!"), 8192)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" {
			n := attempts.Add(1)
			if n == 1 {
				// Read a small prefix so the writer goroutine is mid-stream, then abruptly drop the TCP connection.
				buf := make([]byte, 1024)
				_, _ = io.ReadFull(r.Body, buf)
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				w.WriteHeader(http.StatusBadGateway)
				return
			}
		}
		mock.handler().ServeHTTP(w, r)
	}))
	defer srv.Close()

	client, err := NewClient(srv.URL, token, srv.Client())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.RetryBaseDelay = time.Millisecond
	client.Sleep = func(time.Duration) {}

	item, err := client.UploadFileDirectContext(
		context.Background(),
		"retry-test.bin",
		"/uploads/",
		bytes.NewReader(payload),
		int64(len(payload)),
		nil,
	)
	if err != nil {
		t.Fatalf("UploadFileDirectContext should have retried transient transport reset and succeeded, got: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 upload attempts (1 reset + 1 success), got %d", attempts.Load())
	}
	if item == nil || item.OriginalName != "retry-test.bin" || item.Size != int64(len(payload)) {
		t.Fatalf("unexpected uploaded FileItem: %+v", item)
	}
	mock.mu.Lock()
	got := append([]byte(nil), mock.contents[item.ID]...)
	mock.mu.Unlock()
	if !bytes.Equal(got, payload) {
		t.Fatalf("uploaded payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
}

func TestP1_1_UploadFileDirectInFlightCancelReturnsContextCanceled(t *testing.T) {
	const token = "0x40_pat_direct_cancel"

	payload := bytes.Repeat([]byte("cancel-in-flight-stream-bytes-0123456789"), 8192)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var attempts atomic.Int32
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/files/upload" {
			attempts.Add(1)
			// Read first chunk so writer goroutine is actively blocked in io.Pipe, then cancel caller ctx.
			buf := make([]byte, 1024)
			_, _ = io.ReadFull(r.Body, buf)
			cancel()
			select {
			case <-r.Context().Done():
			case <-done:
			}
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer func() {
		close(done)
		srv.Close()
	}()

	client, err := NewClient(srv.URL, token, srv.Client())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.RetryBaseDelay = time.Millisecond
	client.Sleep = func(time.Duration) {}

	_, err = client.UploadFileDirectContext(
		ctx,
		"canceled.bin",
		"/uploads/",
		bytes.NewReader(payload),
		int64(len(payload)),
		nil,
	)
	if err == nil {
		t.Fatal("expected error on in-flight ctx cancellation, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected errors.Is(err, context.Canceled) to be true, got: %v", err)
	}
	if errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("in-flight ctx cancellation must NOT be masked as io.ErrClosedPipe, got: %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("canceled upload must NOT retry; expected 1 attempt, got %d", attempts.Load())
	}
}

func TestP1_1_UploadFileDirectDoesNotRetrySourceReadError(t *testing.T) {
	errDiskIO := errors.New("simulated local disk read error")
	var attempts atomic.Int32

	httpClient := &http.Client{
		Transport: v290RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			attempts.Add(1)
			_, err := io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
			if err != nil {
				return nil, err
			}
			return &http.Response{
				StatusCode: http.StatusCreated,
				Body:       io.NopCloser(bytes.NewBufferString(`{"id":"ok"}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	client, err := NewClient("https://cloud.example.com", "0x40_pat_disk_err", httpClient)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.RetryBaseDelay = time.Millisecond
	client.Sleep = func(time.Duration) {}

	_, err = client.UploadFileDirectContext(
		context.Background(),
		"broken.bin",
		"/",
		&failingSeekableReader{failAfter: 4096, err: errDiskIO},
		65536,
		nil,
	)
	if err == nil {
		t.Fatal("expected source read error, got nil")
	}
	if !errors.Is(err, errDiskIO) {
		t.Fatalf("expected error wrapping %v, got: %v", errDiskIO, err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("source read error must NOT retry; expected 1 attempt, got %d", attempts.Load())
	}
}

type failingSeekableReader struct {
	offset    int64
	failAfter int64
	err       error
}

func (r *failingSeekableReader) Read(p []byte) (int, error) {
	if r.offset >= r.failAfter {
		return 0, r.err
	}
	rem := int(r.failAfter - r.offset)
	if len(p) > rem {
		p = p[:rem]
	}
	for i := range p {
		p[i] = 'X'
	}
	r.offset += int64(len(p))
	return len(p), nil
}

func (r *failingSeekableReader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		r.offset = offset
	case io.SeekCurrent:
		r.offset += offset
	default:
		return 0, errors.New("unsupported whence")
	}
	return r.offset, nil
}
