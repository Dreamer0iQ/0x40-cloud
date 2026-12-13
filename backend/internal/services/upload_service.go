package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/utils"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	DefaultUploadChunkSize int64 = 5 * 1024 * 1024  // 5 MiB
	MinUploadChunkSize     int64 = 1 * 1024 * 1024  // 1 MiB
	MaxUploadChunkSize     int64 = 20 * 1024 * 1024 // 20 MiB
	UploadSessionTTL             = 24 * time.Hour
	MaxUploadChunks              = 100_000
)

var (
	ErrUploadNotFound   = errors.New("upload session not found")
	ErrUploadInProgress = errors.New("upload completion already in progress")
	ErrUploadIncomplete = errors.New("upload is missing chunks or size mismatch")
)

type InitUploadRequest struct {
	Filename    string `json:"filename" binding:"required"`
	Size        int64  `json:"size"`
	MimeType    string `json:"mime_type"`
	VirtualPath string `json:"virtual_path"`
	FolderName  string `json:"folder_name"`
	ChunkSize   int64  `json:"chunk_size"`
}

type UploadSession struct {
	UploadID    string    `json:"upload_id"`
	UserID      uint      `json:"user_id"`
	Filename    string    `json:"filename"`
	Size        int64     `json:"size"`
	MimeType    string    `json:"mime_type"`
	VirtualPath string    `json:"virtual_path"`
	FolderName  string    `json:"folder_name"`
	ChunkSize   int64     `json:"chunk_size"`
	TotalChunks int       `json:"total_chunks"`
	CreatedAt   time.Time `json:"created_at"`
}

type UploadStatusResponse struct {
	UploadID       string `json:"upload_id"`
	ChunkSize      int64  `json:"chunk_size"`
	TotalChunks    int    `json:"total_chunks"`
	UploadedChunks []int  `json:"uploaded_chunks"`
}

type ChunkUploadResponse struct {
	ChunkIndex    int `json:"chunk_index"`
	UploadedCount int `json:"uploaded_count"`
	TotalChunks   int `json:"total_chunks"`
}

type UploadService struct {
	redis         *redis.Client
	fileService   *FileService
	quotaProvider QuotaProvider
	tempUploadDir string
}

func NewUploadService(
	redisClient *redis.Client,
	fileService *FileService,
	quotaProvider QuotaProvider,
	tempUploadDir string,
) (*UploadService, error) {
	if redisClient == nil {
		return nil, errors.New("upload service: redis client is nil")
	}
	if fileService == nil {
		return nil, errors.New("upload service: file service is nil")
	}
	if tempUploadDir == "" {
		tempUploadDir = "/tmp/0x40-uploads"
	}
	if err := os.MkdirAll(tempUploadDir, 0750); err != nil {
		return nil, fmt.Errorf("upload service: failed to create temp upload dir: %w", err)
	}

	return &UploadService{
		redis:         redisClient,
		fileService:   fileService,
		quotaProvider: quotaProvider,
		tempUploadDir: tempUploadDir,
	}, nil
}

func uploadSessionKey(uploadID string) string { return "upload:session:" + uploadID }
func uploadChunksKey(uploadID string) string  { return "upload:chunks:" + uploadID }
func uploadLockKey(uploadID string) string    { return "upload:lock:" + uploadID }

func (s *UploadService) sessionDir(uploadID string) string {
	return filepath.Join(s.tempUploadDir, uploadID)
}

func (s *UploadService) validateUploadID(uploadID string) error {
	if _, err := uuid.Parse(uploadID); err != nil {
		return fmt.Errorf("%w: invalid upload_id", ErrInvalidInput)
	}
	return nil
}

func (s *UploadService) loadSession(ctx context.Context, userID uint, uploadID string) (*UploadSession, error) {
	if err := s.validateUploadID(uploadID); err != nil {
		return nil, err
	}

	raw, err := s.redis.Get(ctx, uploadSessionKey(uploadID)).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, ErrUploadNotFound
		}
		return nil, fmt.Errorf("failed to load upload session: %w", err)
	}

	var session UploadSession
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, fmt.Errorf("failed to decode upload session: %w", err)
	}

	if session.UserID != userID {
		return nil, ErrAccessDenied
	}

	return &session, nil
}

// InitUpload creates a new resumable chunked upload session in Redis and prepares its temp directory.
func (s *UploadService) InitUpload(ctx context.Context, userID uint, req InitUploadRequest) (*UploadStatusResponse, error) {
	cleanName, err := utils.SanitizeFilename(req.Filename)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	cleanPath, err := utils.SanitizePath(req.VirtualPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	cleanPath = normalizeDirPath(cleanPath)

	if err := s.fileService.CheckUploadQuota(userID, req.Size); err != nil {
		return nil, err
	}

	chunkSize := req.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultUploadChunkSize
	}
	if chunkSize < MinUploadChunkSize {
		chunkSize = MinUploadChunkSize
	}
	if chunkSize > MaxUploadChunkSize {
		chunkSize = MaxUploadChunkSize
	}

	totalChunks := 1
	if req.Size > 0 {
		totalChunks = int((req.Size + chunkSize - 1) / chunkSize)
	}
	if totalChunks > MaxUploadChunks {
		return nil, fmt.Errorf("%w: too many chunks (%d)", ErrInvalidInput, totalChunks)
	}

	uploadID := uuid.New().String()
	session := UploadSession{
		UploadID:    uploadID,
		UserID:      userID,
		Filename:    cleanName,
		Size:        req.Size,
		MimeType:    req.MimeType,
		VirtualPath: cleanPath,
		FolderName:  req.FolderName,
		ChunkSize:   chunkSize,
		TotalChunks: totalChunks,
		CreatedAt:   time.Now().UTC(),
	}

	dir := s.sessionDir(uploadID)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create upload session directory: %w", err)
	}

	payload, err := json.Marshal(session)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("failed to serialize upload session: %w", err)
	}

	if err := s.redis.Set(ctx, uploadSessionKey(uploadID), payload, UploadSessionTTL).Err(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("failed to persist upload session: %w", err)
	}

	return &UploadStatusResponse{
		UploadID:       uploadID,
		ChunkSize:      chunkSize,
		TotalChunks:    totalChunks,
		UploadedChunks: []int{},
	}, nil
}

// UploadChunk validates ownership, index bounds, and size limit, then atomically writes the chunk to disk.
func (s *UploadService) UploadChunk(ctx context.Context, userID uint, uploadID string, chunkIndex int, body io.Reader) (*ChunkUploadResponse, error) {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return nil, err
	}

	if chunkIndex < 0 || chunkIndex >= session.TotalChunks {
		return nil, fmt.Errorf("%w: chunk index %d out of range [0, %d)", ErrInvalidInput, chunkIndex, session.TotalChunks)
	}

	var maxAllowed int64
	if session.Size == 0 {
		maxAllowed = 0
	} else if chunkIndex < session.TotalChunks-1 {
		maxAllowed = session.ChunkSize
	} else {
		maxAllowed = session.Size - int64(chunkIndex)*session.ChunkSize
	}

	dir := s.sessionDir(uploadID)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("failed to ensure upload directory: %w", err)
	}

	partPath := filepath.Join(dir, fmt.Sprintf("chunk_%d.part", chunkIndex))
	finalPath := filepath.Join(dir, fmt.Sprintf("chunk_%d", chunkIndex))

	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create chunk file: %w", err)
	}

	var written int64
	if body != nil {
		written, err = io.Copy(f, io.LimitReader(body, maxAllowed+1))
	}
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("failed to write chunk %d: %w", chunkIndex, err)
	}
	if closeErr != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("failed to close chunk %d: %w", chunkIndex, closeErr)
	}

	if written > maxAllowed {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("%w: chunk %d exceeds allowed size %d bytes", ErrInvalidInput, chunkIndex, maxAllowed)
	}

	if err := os.Rename(partPath, finalPath); err != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("failed to finalize chunk %d: %w", chunkIndex, err)
	}

	chunksKey := uploadChunksKey(uploadID)
	pipe := s.redis.Pipeline()
	pipe.SAdd(ctx, chunksKey, chunkIndex)
	pipe.Expire(ctx, chunksKey, UploadSessionTTL)
	pipe.Expire(ctx, uploadSessionKey(uploadID), UploadSessionTTL)
	countCmd := pipe.SCard(ctx, chunksKey)
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, fmt.Errorf("failed to record chunk %d in redis: %w", chunkIndex, err)
	}

	return &ChunkUploadResponse{
		ChunkIndex:    chunkIndex,
		UploadedCount: int(countCmd.Val()),
		TotalChunks:   session.TotalChunks,
	}, nil
}

// GetUploadStatus returns current chunked upload progress for resumable uploads.
func (s *UploadService) GetUploadStatus(ctx context.Context, userID uint, uploadID string) (*UploadStatusResponse, error) {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return nil, err
	}

	members, err := s.redis.SMembers(ctx, uploadChunksKey(uploadID)).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("failed to get uploaded chunks: %w", err)
	}

	uploaded := make([]int, 0, len(members))
	for _, m := range members {
		if idx, parseErr := strconv.Atoi(m); parseErr == nil {
			uploaded = append(uploaded, idx)
		}
	}
	sort.Ints(uploaded)

	return &UploadStatusResponse{
		UploadID:       session.UploadID,
		ChunkSize:      session.ChunkSize,
		TotalChunks:    session.TotalChunks,
		UploadedChunks: uploaded,
	}, nil
}

// CompleteUpload verifies all chunks and total byte size, streams encryption directly
// into storage.Backend using one file descriptor at a time, persists the file record,
// triggers thumbnail generation, and cleans up temporary chunks and Redis state.
func (s *UploadService) CompleteUpload(ctx context.Context, userID uint, uploadID string) (*models.File, error) {
	session, err := s.loadSession(ctx, userID, uploadID)
	if err != nil {
		return nil, err
	}

	lockKey := uploadLockKey(uploadID)
	locked, err := s.redis.SetNX(ctx, lockKey, "1", 10*time.Minute).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to acquire upload lock: %w", err)
	}
	if !locked {
		return nil, ErrUploadInProgress
	}
	defer func() {
		_ = s.redis.Del(context.Background(), lockKey).Err()
	}()

	dir := s.sessionDir(uploadID)
	var totalBytes int64
	for i := 0; i < session.TotalChunks; i++ {
		chunkPath := filepath.Join(dir, fmt.Sprintf("chunk_%d", i))
		info, statErr := os.Stat(chunkPath)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				return nil, fmt.Errorf("%w: missing chunk %d", ErrUploadIncomplete, i)
			}
			return nil, fmt.Errorf("failed to stat chunk %d: %w", i, statErr)
		}
		totalBytes += info.Size()
	}

	if totalBytes != session.Size {
		return nil, fmt.Errorf("%w: uploaded %d bytes, expected %d bytes", ErrUploadIncomplete, totalBytes, session.Size)
	}

	chunkReader := &sequentialChunkReader{
		dir:         dir,
		totalChunks: session.TotalChunks,
	}
	defer chunkReader.Close()

	fileModel, err := s.fileService.StoreFromReader(
		ctx,
		userID,
		session.Filename,
		session.VirtualPath,
		session.FolderName,
		session.Size,
		session.MimeType,
		chunkReader,
	)
	if err != nil {
		return nil, err
	}

	s.cleanupSession(context.Background(), uploadID)
	return fileModel, nil
}

// CancelUpload removes the session's temporary chunks and Redis metadata.
func (s *UploadService) CancelUpload(ctx context.Context, userID uint, uploadID string) error {
	if _, err := s.loadSession(ctx, userID, uploadID); err != nil {
		return err
	}
	s.cleanupSession(ctx, uploadID)
	return nil
}

func (s *UploadService) cleanupSession(ctx context.Context, uploadID string) {
	if err := os.RemoveAll(s.sessionDir(uploadID)); err != nil && !os.IsNotExist(err) {
		log.Printf("Warning: failed to remove temp upload dir for %s: %v", uploadID, err)
	}
	if err := s.redis.Del(ctx, uploadSessionKey(uploadID), uploadChunksKey(uploadID), uploadLockKey(uploadID)).Err(); err != nil {
		log.Printf("Warning: failed to clean up redis keys for upload %s: %v", uploadID, err)
	}
}

// sequentialChunkReader streams chunk_0..chunk_{N-1} sequentially using at most one open FD.
type sequentialChunkReader struct {
	dir         string
	totalChunks int
	currentIdx  int
	currentFile *os.File
}

func (r *sequentialChunkReader) Read(p []byte) (int, error) {
	for {
		if r.currentFile == nil {
			if r.currentIdx >= r.totalChunks {
				return 0, io.EOF
			}
			f, err := os.Open(filepath.Join(r.dir, fmt.Sprintf("chunk_%d", r.currentIdx)))
			if err != nil {
				return 0, err
			}
			r.currentFile = f
		}

		n, err := r.currentFile.Read(p)
		if n > 0 {
			if errors.Is(err, io.EOF) {
				_ = r.currentFile.Close()
				r.currentFile = nil
				r.currentIdx++
				return n, nil
			}
			return n, err
		}
		if errors.Is(err, io.EOF) {
			_ = r.currentFile.Close()
			r.currentFile = nil
			r.currentIdx++
			continue
		}
		return 0, err
	}
}

func (r *sequentialChunkReader) Close() error {
	if r.currentFile != nil {
		err := r.currentFile.Close()
		r.currentFile = nil
		return err
	}
	return nil
}
