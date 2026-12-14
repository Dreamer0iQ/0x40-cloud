package repositories

import (
	"errors"
	"strings"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type UserRepository struct {
	db *gorm.DB
}

func NewUserRepository(db *gorm.DB) *UserRepository {
	return &UserRepository{db: db}
}

func (r *UserRepository) Create(user *models.User) error {
	return r.db.Create(user).Error
}

// CreateWithFirstAdminRole atomically determines whether this is the first user
// in the database and assigns RoleAdmin iff count == 0 (else RoleUser), serialized
// via a PostgreSQL transaction-scoped advisory lock to prevent concurrent first-admin races.
func (r *UserRepository) CreateWithFirstAdminRole(user *models.User) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(40400001)").Error; err != nil {
				return err
			}
		}

		var count int64
		if err := tx.Model(&models.User{}).Count(&count).Error; err != nil {
			return err
		}

		if count == 0 {
			user.Role = models.RoleAdmin
		} else {
			user.Role = models.RoleUser
		}

		return tx.Create(user).Error
	})
}

var ErrUsersAlreadyExist = errors.New("initial setup already completed")

// CreateFirstAdminIfEmpty atomically creates the first admin user if and only if
// initial setup has never been completed and the users table is empty.
// Persists the permanent setup_completed setting in the same transaction (SEC-67).
func (r *UserRepository) CreateFirstAdminIfEmpty(user *models.User) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(40400001)").Error; err != nil {
				return err
			}
		}

		hasSettingsTable := tx.Migrator().HasTable(&models.SystemSetting{})
		if hasSettingsTable {
			var setupFlag models.SystemSetting
			err := tx.Where("key = ?", models.SettingSetupCompleted).First(&setupFlag).Error
			if err == nil && strings.EqualFold(strings.TrimSpace(setupFlag.Value), "true") {
				return ErrUsersAlreadyExist
			}
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}

		var count int64
		if err := tx.Model(&models.User{}).Count(&count).Error; err != nil {
			return err
		}
		if count > 0 {
			return ErrUsersAlreadyExist
		}

		user.Role = models.RoleAdmin
		user.IsActive = true
		if err := tx.Create(user).Error; err != nil {
			return err
		}

		if hasSettingsTable {
			flag := models.SystemSetting{
				Key:       models.SettingSetupCompleted,
				Value:     "true",
				UpdatedAt: time.Now().UTC(),
			}
			if err := tx.Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "key"}},
				DoUpdates: clause.AssignmentColumns([]string{"value", "updated_at"}),
			}).Create(&flag).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

// IsSetupCompleted reports whether the persistent setup_completed flag is recorded in system_settings (SEC-67).
func (r *UserRepository) IsSetupCompleted() (bool, error) {
	if !r.db.Migrator().HasTable(&models.SystemSetting{}) {
		return false, nil
	}
	var flag models.SystemSetting
	err := r.db.Where("key = ?", models.SettingSetupCompleted).First(&flag).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return false, nil
		}
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(flag.Value), "true"), nil
}

func (r *UserRepository) FindByEmail(email string) (*models.User, error) {
	var user models.User
	normalized := strings.ToLower(strings.TrimSpace(email))
	err := r.db.Where("LOWER(email) = ?", normalized).First(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func (r *UserRepository) FindByUsername(username string) (*models.User, error) {
	var user models.User
	err := r.db.Where("username = ?", strings.TrimSpace(username)).First(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func (r *UserRepository) FindByID(id uint) (*models.User, error) {
	var user models.User
	err := r.db.First(&user, id).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func (r *UserRepository) FindByOIDC(issuer, subject string) (*models.User, error) {
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	if issuer == "" || subject == "" {
		return nil, nil
	}
	var user models.User
	err := r.db.Where("oidc_issuer = ? AND oidc_subject = ?", issuer, subject).First(&user).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return &user, nil
}

func (r *UserRepository) FindAll() ([]models.User, error) {
	var users []models.User
	if err := r.db.Order("created_at ASC").Find(&users).Error; err != nil {
		return nil, err
	}
	return users, nil
}

func (r *UserRepository) Count() (int64, error) {
	var count int64
	if err := r.db.Model(&models.User{}).Count(&count).Error; err != nil {
		return 0, err
	}
	return count, nil
}

func (r *UserRepository) CountActiveAdmins() (int64, error) {
	var count int64
	if err := r.db.Model(&models.User{}).
		Where("role = ? AND is_active = ?", models.RoleAdmin, true).
		Count(&count).Error; err != nil {
		return 0, err
	}
	return count, nil
}

// UpdateUserGuardingLastAdmin executes an atomic user update serialized with the
// PostgreSQL admin advisory lock so concurrent admin demotions/deactivations cannot
// leave the system with zero active administrators (SEC-67).
func (r *UserRepository) UpdateUserGuardingLastAdmin(
	targetUserID uint,
	mutate func(user *models.User, activeAdmins int64) error,
) (*models.User, error) {
	var updated *models.User
	err := r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(40400001)").Error; err != nil {
				return err
			}
		}

		var user models.User
		if err := tx.First(&user, targetUserID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}

		var activeAdmins int64
		if err := tx.Model(&models.User{}).
			Where("role = ? AND is_active = ?", models.RoleAdmin, true).
			Count(&activeAdmins).Error; err != nil {
			return err
		}

		if err := mutate(&user, activeAdmins); err != nil {
			return err
		}
		if err := tx.Save(&user).Error; err != nil {
			return err
		}
		cp := user
		updated = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// CompareAndSwapBackupCodes atomically replaces a user's serialized backup_codes
// iff the current column value equals expectedCurrent (SEC-30).
func (r *UserRepository) CompareAndSwapBackupCodes(userID uint, expectedCurrent, updated string) (bool, error) {
	res := r.db.Model(&models.User{}).
		Where("id = ? AND backup_codes = ?", userID, expectedCurrent).
		Update("backup_codes", updated)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected == 1, nil
}

func (r *UserRepository) Update(user *models.User) error {
	return r.db.Save(user).Error
}

func (r *UserRepository) Delete(id uint) error {
	return r.db.Delete(&models.User{}, id).Error
}

func (r *UserRepository) DeletePermanently(id uint) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Migrator().HasTable(&models.PasskeyCredential{}) {
			if err := tx.Where("user_id = ?", id).Delete(&models.PasskeyCredential{}).Error; err != nil {
				return err
			}
		}
		return tx.Unscoped().Delete(&models.User{}, id).Error
	})
}

// DeletePermanentlyGuardingLastAdmin atomically checks active admin count under the
// admin advisory lock, removes passkey credentials, and permanently deletes the user.
func (r *UserRepository) DeletePermanentlyGuardingLastAdmin(id uint, lastAdminErr error) error {
	return r.db.Transaction(func(tx *gorm.DB) error {
		if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
			if err := tx.Exec("SELECT pg_advisory_xact_lock(40400001)").Error; err != nil {
				return err
			}
		}

		var user models.User
		if err := tx.First(&user, id).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return nil
			}
			return err
		}
		if user.Role == models.RoleAdmin && user.IsActive {
			var activeAdmins int64
			if err := tx.Model(&models.User{}).
				Where("role = ? AND is_active = ?", models.RoleAdmin, true).
				Count(&activeAdmins).Error; err != nil {
				return err
			}
			if activeAdmins <= 1 {
				return lastAdminErr
			}
		}
		if tx.Migrator().HasTable(&models.PasskeyCredential{}) {
			if err := tx.Where("user_id = ?", id).Delete(&models.PasskeyCredential{}).Error; err != nil {
				return err
			}
		}
		return tx.Unscoped().Delete(&models.User{}, id).Error
	})
}
