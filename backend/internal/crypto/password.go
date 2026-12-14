package crypto

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
)

const (
	// OWASP / RFC 9106 Argon2id profile: memory-hard (64 MiB), 3 passes, 256-bit output.
	Argon2MemoryKiB uint32 = 64 * 1024 // 64 MiB
	Argon2Time      uint32 = 3
	Argon2Threads   uint8  = 1
	Argon2SaltLen          = 16
	Argon2KeyLen    uint32 = 32

	// MaxPasswordBytes bounds password length against allocation/CPU DoS while
	// lifting bcrypt's legacy 72-byte truncation limit.
	MaxPasswordBytes = 1024

	// Safety bounds when parsing stored PHC strings to prevent malformed-hash DoS.
	minParsedArgon2Memory uint32 = 8 * 1024
	maxParsedArgon2Memory uint32 = 512 * 1024
	maxParsedArgon2Time   uint32 = 20
	maxParsedArgon2Thread uint8  = 16

	// Cap concurrent Argon2id derivations to bound peak RAM on small VPSes while isolating
	// public share/drop-box unlock traffic (2 slots) from user authentication (4 slots) (P1-4).
	maxConcurrentAuthArgon2   = 4
	maxConcurrentPublicArgon2 = 2
)

var (
	ErrPasswordTooLong = errors.New("crypto: password exceeds maximum allowed length (1024 bytes)")
	ErrInvalidHash     = errors.New("crypto: unsupported or malformed password hash")

	authArgon2Sem   = make(chan struct{}, maxConcurrentAuthArgon2)
	publicArgon2Sem = make(chan struct{}, maxConcurrentPublicArgon2)

	// Precomputed Argon2id hash used to equalize login response timing for non-existent emails.
	dummyArgon2Hash string
)

func init() {
	hash, err := HashPassword("0x40-argon2id-dummy-timing-guard")
	if err != nil {
		panic(fmt.Sprintf("crypto: failed to generate dummy argon2id hash: %v", err))
	}
	dummyArgon2Hash = hash
}

func deriveArgon2idContextWithSem(ctx context.Context, sem chan struct{}, password, salt []byte, timeCost, memoryKiB uint32, threads uint8, keyLen uint32) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey(password, salt, timeCost, memoryKiB, threads, keyLen), nil
}

// HashPassword hashes password with Argon2id (RFC 9106) and returns a standard PHC string:
// $argon2id$v=19$m=65536,t=3,p=1$<salt>$<hash>.
func HashPassword(password string) (string, error) {
	return HashPasswordContext(context.Background(), password)
}

// HashPasswordContext hashes password with Argon2id (RFC 9106) using the user-auth
// semaphore pool while honoring ctx.Done() if all concurrent slots are busy.
func HashPasswordContext(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordBytes {
		return "", ErrPasswordTooLong
	}

	salt := make([]byte, Argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("crypto: generate argon2 salt: %w", err)
	}

	dk, err := deriveArgon2idContextWithSem(ctx, authArgon2Sem, []byte(password), salt, Argon2Time, Argon2MemoryKiB, Argon2Threads, Argon2KeyLen)
	if err != nil {
		return "", err
	}
	defer clear(dk)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Key := base64.RawStdEncoding.EncodeToString(dk)

	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		Argon2MemoryKiB,
		Argon2Time,
		Argon2Threads,
		b64Salt,
		b64Key,
	), nil
}

// VerifyPassword checks password against an Argon2id PHC hash or a legacy bcrypt hash
// ($2a$/$2b$/$2y$). When valid, needsRehash is true if the stored hash uses legacy bcrypt
// or weaker Argon2id parameters so callers can transparently upgrade it in place.
func VerifyPassword(encodedHash, password string) (ok bool, needsRehash bool, err error) {
	return VerifyPasswordContext(context.Background(), encodedHash, password)
}

// VerifyPasswordContext checks password against encodedHash using the user-auth Argon2id
// semaphore pool (4 slots) while honoring ctx.Done() if all concurrent slots are busy.
func VerifyPasswordContext(ctx context.Context, encodedHash, password string) (ok bool, needsRehash bool, err error) {
	return verifyPasswordContextWithSem(ctx, authArgon2Sem, encodedHash, password)
}

// VerifyPublicPasswordContext checks password against encodedHash using the isolated
// public Argon2id semaphore pool (2 slots) so unauthenticated share/drop-box unlock
// traffic can never starve authenticated user logins (P1-4).
func VerifyPublicPasswordContext(ctx context.Context, encodedHash, password string) (ok bool, needsRehash bool, err error) {
	return verifyPasswordContextWithSem(ctx, publicArgon2Sem, encodedHash, password)
}

func verifyPasswordContextWithSem(ctx context.Context, sem chan struct{}, encodedHash, password string) (ok bool, needsRehash bool, err error) {
	if len(password) > MaxPasswordBytes {
		return false, false, nil
	}

	switch {
	case strings.HasPrefix(encodedHash, "$argon2id$"):
		return verifyArgon2idContextWithSem(ctx, sem, encodedHash, password)
	case strings.HasPrefix(encodedHash, "$2a$"),
		strings.HasPrefix(encodedHash, "$2b$"),
		strings.HasPrefix(encodedHash, "$2y$"):
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return false, false, err
			}
		}
		if cmpErr := bcrypt.CompareHashAndPassword([]byte(encodedHash), []byte(password)); cmpErr != nil {
			if errors.Is(cmpErr, bcrypt.ErrMismatchedHashAndPassword) {
				return false, false, nil
			}
			return false, false, ErrInvalidHash
		}
		return true, true, nil
	default:
		return false, false, ErrInvalidHash
	}
}

// DummyVerifyPassword runs a full Argon2id verification against a precomputed hash
// to equalize login response timing when a submitted account does not exist.
// Matches VerifyPassword by returning immediately when len(password) > MaxPasswordBytes.
func DummyVerifyPassword(password string) {
	_ = DummyVerifyPasswordContext(context.Background(), password)
}

// DummyVerifyPasswordContext is the context-aware counterpart to DummyVerifyPassword.
func DummyVerifyPasswordContext(ctx context.Context, password string) error {
	if len(password) > MaxPasswordBytes {
		return nil
	}
	_, _, err := verifyArgon2idContextWithSem(ctx, authArgon2Sem, dummyArgon2Hash, password)
	return err
}

func verifyArgon2idContextWithSem(ctx context.Context, sem chan struct{}, encodedHash, password string) (bool, bool, error) {
	parts := strings.Split(encodedHash, "$")
	// Expected: ["", "argon2id", "v=19", "m=...,t=...,p=...", "<salt>", "<hash>"]
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, false, ErrInvalidHash
	}

	if !strings.HasPrefix(parts[2], "v=") {
		return false, false, ErrInvalidHash
	}
	ver, err := strconv.Atoi(strings.TrimPrefix(parts[2], "v="))
	if err != nil || ver != argon2.Version {
		return false, false, ErrInvalidHash
	}

	var memoryKiB, timeCost uint32
	var threads uint8
	var seenM, seenT, seenP bool
	for _, kv := range strings.Split(parts[3], ",") {
		switch {
		case strings.HasPrefix(kv, "m="):
			v, parseErr := strconv.ParseUint(strings.TrimPrefix(kv, "m="), 10, 32)
			if parseErr != nil {
				return false, false, ErrInvalidHash
			}
			memoryKiB = uint32(v)
			seenM = true
		case strings.HasPrefix(kv, "t="):
			v, parseErr := strconv.ParseUint(strings.TrimPrefix(kv, "t="), 10, 32)
			if parseErr != nil {
				return false, false, ErrInvalidHash
			}
			timeCost = uint32(v)
			seenT = true
		case strings.HasPrefix(kv, "p="):
			v, parseErr := strconv.ParseUint(strings.TrimPrefix(kv, "p="), 10, 8)
			if parseErr != nil {
				return false, false, ErrInvalidHash
			}
			threads = uint8(v)
			seenP = true
		default:
			return false, false, ErrInvalidHash
		}
	}
	if !seenM || !seenT || !seenP {
		return false, false, ErrInvalidHash
	}
	if memoryKiB < minParsedArgon2Memory || memoryKiB > maxParsedArgon2Memory ||
		timeCost < 1 || timeCost > maxParsedArgon2Time ||
		threads < 1 || threads > maxParsedArgon2Thread {
		return false, false, ErrInvalidHash
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false, false, ErrInvalidHash
	}
	expectedKey, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedKey) < 16 || len(expectedKey) > 128 {
		return false, false, ErrInvalidHash
	}

	derived, err := deriveArgon2idContextWithSem(ctx, sem, []byte(password), salt, timeCost, memoryKiB, threads, uint32(len(expectedKey)))
	if err != nil {
		return false, false, err
	}
	defer clear(derived)

	if subtle.ConstantTimeCompare(derived, expectedKey) != 1 {
		return false, false, nil
	}

	needsRehash := memoryKiB < Argon2MemoryKiB ||
		timeCost < Argon2Time ||
		threads != Argon2Threads ||
		uint32(len(expectedKey)) < Argon2KeyLen
	return true, needsRehash, nil
}
