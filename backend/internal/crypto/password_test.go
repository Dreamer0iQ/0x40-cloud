package crypto

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	pw := "correct-horse-battery-staple-2026-!@#"
	hash1, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	hash2, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword second call failed: %v", err)
	}
	if !strings.HasPrefix(hash1, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", hash1)
	}
	if hash1 == hash2 {
		t.Fatalf("expected distinct random salts for identical passwords")
	}

	ok, needsRehash, err := VerifyPassword(hash1, pw)
	if err != nil || !ok || needsRehash {
		t.Fatalf("VerifyPassword valid=(%v,%v,%v), want (true,false,nil)", ok, needsRehash, err)
	}

	ok, needsRehash, err = VerifyPassword(hash1, "wrong-password")
	if err != nil || ok || needsRehash {
		t.Fatalf("VerifyPassword wrong=(%v,%v,%v), want (false,false,nil)", ok, needsRehash, err)
	}
}

func TestArgon2idLongPasswordsBeyondBcrypt72Bytes(t *testing.T) {
	prefix := strings.Repeat("a", 80)
	pwA := prefix + "-secret-A"
	pwB := prefix + "-secret-B"

	hash, err := HashPassword(pwA)
	if err != nil {
		t.Fatalf("HashPassword >72 bytes failed: %v", err)
	}

	ok, _, err := VerifyPassword(hash, pwA)
	if err != nil || !ok {
		t.Fatalf("expected full >72 byte password to verify")
	}
	ok, _, err = VerifyPassword(hash, pwB)
	if err != nil || ok {
		t.Fatalf("expected passwords differing past byte 72 NOT to collide")
	}

	if _, err := HashPassword(strings.Repeat("x", MaxPasswordBytes+1)); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("expected ErrPasswordTooLong, got %v", err)
	}
}

func TestVerifyLegacyBcryptTriggersRehash(t *testing.T) {
	pw := "legacy-user-pass"
	legacyHash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt.GenerateFromPassword failed: %v", err)
	}

	ok, needsRehash, err := VerifyPassword(string(legacyHash), pw)
	if err != nil || !ok || !needsRehash {
		t.Fatalf("legacy bcrypt valid=(%v,%v,%v), want (true,true,nil)", ok, needsRehash, err)
	}

	ok, needsRehash, err = VerifyPassword(string(legacyHash), "wrong-pass")
	if err != nil || ok || needsRehash {
		t.Fatalf("legacy bcrypt wrong=(%v,%v,%v), want (false,false,nil)", ok, needsRehash, err)
	}
}

func TestVerifyMalformedAndOutOfBoundsHashes(t *testing.T) {
	badHashes := []string{
		"",
		"plaintext",
		"$argon2i$v=19$m=65536,t=3,p=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=99$m=65536,t=3,p=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=19$m=99999999,t=3,p=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=19$m=1024,t=3,p=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"$argon2id$v=19$m=65536,t=3,p=1$bad!salt$bad!hash",
	}
	for _, h := range badHashes {
		ok, _, err := VerifyPassword(h, "password")
		if ok || !errors.Is(err, ErrInvalidHash) {
			t.Fatalf("hash %q: got ok=%v err=%v, want ok=false ErrInvalidHash", h, ok, err)
		}
	}
}

func TestDummyVerifyAndConcurrency(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			DummyVerifyPassword("nonexistent-password")
		}()
	}
	wg.Wait()
}

func TestVerifyPasswordOverMaxLengthAndContextCancel(t *testing.T) {
	// SEC-26: DummyVerifyPassword must return immediately for >MaxPasswordBytes, matching VerifyPassword.
	longPW := strings.Repeat("Z", MaxPasswordBytes+1)
	start := time.Now()
	DummyVerifyPassword(longPW)
	if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
		t.Fatalf("DummyVerifyPassword(>MaxPasswordBytes) took %v; expected immediate return without Argon2id", elapsed)
	}

	// SEC-63: VerifyPasswordContext must respect ctx.Done() while waiting on the Argon2id semaphore.
	hash, err := HashPassword("valid-secret")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	for i := 0; i < maxConcurrentArgon2; i++ {
		argon2Sem <- struct{}{}
	}
	defer func() {
		for i := 0; i < maxConcurrentArgon2; i++ {
			<-argon2Sem
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()

	ok, _, err := VerifyPasswordContext(ctx, hash, "valid-secret")
	if ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("VerifyPasswordContext with saturated semaphore: ok=%v err=%v, want false/context.DeadlineExceeded", ok, err)
	}
}
