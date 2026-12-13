package services

import "context"

// QuotaProvider supplies per-user effective storage limits and global upload limits.
type QuotaProvider interface {
	GetUserStorageLimit(userID uint) int64
	GetMaxUploadSize() int64
}

// UserStorageUsage summarizes storage consumption for a user.
type UserStorageUsage struct {
	UsedBytes int64
	FileCount int64
}

// FileAdminProvider exposes file-layer aggregation and cleanup operations to AdminService.
type FileAdminProvider interface {
	GetGlobalFileStats() (totalFiles int64, totalUsed int64, err error)
	GetAllUsersStorageUsage() (map[uint]UserStorageUsage, error)
	DeleteAllUserFilesPermanently(ctx context.Context, userID uint) error
}
