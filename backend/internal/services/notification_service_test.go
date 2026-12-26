package services

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/config"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/repositories"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
)

type staticNotificationConfigProvider struct {
	mu  sync.RWMutex
	cfg NotificationConfig
}

func (p *staticNotificationConfigProvider) GetNotificationConfig() NotificationConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg
}

func TestNotificationService_WebhookHMACAndNtfyAndTelegram(t *testing.T) {
	const secret = "whsec_super_secret_0x40"

	var (
		mu             sync.Mutex
		gotWebhookBody []byte
		gotWebhookSig  string
		gotWebhookEvt  string

		gotNtfyPath  string
		gotNtfyTitle string
		gotNtfyBody  string

		gotTgPath string
		gotTgBody map[string]any
	)

	webhookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotWebhookBody = body
		gotWebhookSig = r.Header.Get("X-0x40-Signature")
		gotWebhookEvt = r.Header.Get("X-0x40-Event")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotNtfyPath = r.URL.Path
		gotNtfyTitle = r.Header.Get("Title")
		gotNtfyBody = string(body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)
		mu.Lock()
		gotTgPath = r.URL.Path
		gotTgBody = decoded
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	provider := &staticNotificationConfigProvider{
		cfg: NotificationConfig{
			InstanceName:     "Studio Vault",
			WebhookURL:       webhookSrv.URL + "/hook",
			WebhookSecret:    secret,
			NtfyURL:          ntfySrv.URL,
			NtfyTopic:        "vault-alerts",
			TelegramBotToken: "123456:ABC-DEF",
			TelegramChatID:   "-100999888",
		},
	}

	svc := NewNotificationService(provider)
	defer svc.Close()
	svc.AllowPrivateTargets = true
	svc.telegramAPIBaseURL = tgSrv.URL

	// Verify shared HTTP client is reused across calls (SEC-29).
	if svc.getSafeHTTPClient() == nil || svc.getSafeHTTPClient() != svc.httpClient {
		t.Fatalf("expected shared SSRF-safe HTTP client to be initialized and reused")
	}

	if err := svc.SendTest(context.Background()); err != nil {
		t.Fatalf("SendTest failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	// Verify Webhook HMAC-SHA256 signature
	if gotWebhookEvt != "test.ping" {
		t.Fatalf("X-0x40-Event = %q, want test.ping", gotWebhookEvt)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotWebhookBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotWebhookSig != wantSig {
		t.Fatalf("X-0x40-Signature = %q, want %q", gotWebhookSig, wantSig)
	}
	var payload NotificationPayload
	if err := json.Unmarshal(gotWebhookBody, &payload); err != nil {
		t.Fatalf("unmarshal webhook body: %v", err)
	}
	if payload.InstanceName != "Studio Vault" || payload.Event != "test.ping" {
		t.Fatalf("unexpected webhook payload: %+v", payload)
	}

	// Verify ntfy delivery
	if gotNtfyPath != "/vault-alerts" {
		t.Fatalf("ntfy path = %q, want /vault-alerts", gotNtfyPath)
	}
	if !strings.Contains(gotNtfyTitle, "Studio Vault") {
		t.Fatalf("ntfy Title = %q, want Studio Vault", gotNtfyTitle)
	}
	if !strings.Contains(gotNtfyBody, "delivering alerts") {
		t.Fatalf("ntfy body = %q, want test message", gotNtfyBody)
	}

	// Verify Telegram delivery
	if gotTgPath != "/bot123456:ABC-DEF/sendMessage" {
		t.Fatalf("telegram path = %q, want /bot123456:ABC-DEF/sendMessage", gotTgPath)
	}
	if gotTgBody["chat_id"] != "-100999888" {
		t.Fatalf("telegram chat_id = %v, want -100999888", gotTgBody["chat_id"])
	}
}

func TestNotificationService_SSRFBlocking(t *testing.T) {
	blockedTargets := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/hook",
		"http://[::1]:8080/hook",
		"http://localhost/hook",
		"http://10.0.0.1/hook",
		"http://172.16.0.1/hook",
		"http://192.168.1.1/hook",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		// SEC-29 expanded IPv6/IPv4 special-purpose & translation ranges:
		"http://[::1.1.1.1]/hook",
		"http://[::ffff:1.1.1.1]/hook",
		"http://[::ffff:0:1.1.1.1]/hook",
		"http://[64:ff9b::169.254.169.254]/latest/meta-data/",
		"http://[64:ff9b:1::1]/hook",
		"http://[2002:a00:1::1]/hook",
		"http://[2001:0:4136:e378::1]/hook",
		"http://[100::1]/hook",
		"http://[2001:db8::1]/hook",
		"http://198.18.0.1/hook",
		"http://240.0.0.1/hook",
		"http://192.0.0.1/hook",
		"http://192.0.2.1/hook",
		"http://198.51.100.1/hook",
		"http://203.0.113.1/hook",
	}

	for _, target := range blockedTargets {
		provider := &staticNotificationConfigProvider{
			cfg: NotificationConfig{
				InstanceName: "0x40 Cloud",
				WebhookURL:   target,
			},
		}
		svc := NewNotificationService(provider)
		// AllowPrivateTargets defaults to false
		err := svc.SendTest(context.Background())
		svc.Close()
		if err == nil {
			t.Fatalf("expected SSRF error for %q, got nil", target)
		}
		if !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for %q, got: %v", target, err)
		}
	}
}

func TestSettingsService_NotificationSecretsEncryptedAtRestAndSSRFValidated(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open(sqlite): %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	settingsRepo := repositories.NewSettingsRepository(db)
	userRepo := repositories.NewUserRepository(db)
	keyRepo := repositories.NewEncryptionKeyRepository(db)

	key1 := makeTestMasterKey(0x55)
	key2 := makeTestMasterKey(0x66)
	cfg1 := &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: key1},
	}
	settingsSvc1 := NewSettingsService(settingsRepo, userRepo, cfg1)

	// 1. SSRF URLs must be rejected on save (not only at dispatch time).
	ssrfWebhook := "http://169.254.169.254/latest/meta-data/"
	if _, err := settingsSvc1.UpdateSettings(&models.UpdateSystemSettingsRequest{
		WebhookURL: &ssrfWebhook,
	}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked when saving metadata webhook URL, got %v", err)
	}
	ssrfNtfy := "http://[64:ff9b::169.254.169.254]/topic"
	if _, err := settingsSvc1.UpdateSettings(&models.UpdateSystemSettingsRequest{
		NtfyURL: &ssrfNtfy,
	}); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked when saving NAT64 ntfy URL, got %v", err)
	}

	// 2. Notification secrets are encrypted at rest with enc:v1: prefix and decrypted transparently.
	whURL := "https://hooks.example.com/0x40"
	whSecret := "whsec_live_super_secret_value"
	tgToken := "123456:telegram_bot_secret_token"
	dto, err := settingsSvc1.UpdateSettings(&models.UpdateSystemSettingsRequest{
		WebhookURL:       &whURL,
		WebhookSecret:    &whSecret,
		TelegramBotToken: &tgToken,
	})
	if err != nil {
		t.Fatalf("UpdateSettings(valid): %v", err)
	}
	if !dto.WebhookSecretConfigured || !dto.TelegramBotConfigured {
		t.Fatalf("expected secret configured flags true, got %+v", dto)
	}

	rawWH, _ := settingsRepo.Get(models.SettingWebhookSecret)
	rawTG, _ := settingsRepo.Get(models.SettingTelegramBotToken)
	if rawWH == nil || !strings.HasPrefix(rawWH.Value, encryptedSettingPrefix) || strings.Contains(rawWH.Value, whSecret) {
		t.Fatalf("webhook secret must be encrypted at rest with %q prefix, got %+v", encryptedSettingPrefix, rawWH)
	}
	if rawTG == nil || !strings.HasPrefix(rawTG.Value, encryptedSettingPrefix) || strings.Contains(rawTG.Value, tgToken) {
		t.Fatalf("telegram bot token must be encrypted at rest with %q prefix, got %+v", encryptedSettingPrefix, rawTG)
	}

	resolved := settingsSvc1.GetNotificationConfig()
	if resolved.WebhookSecret != whSecret || resolved.TelegramBotToken != tgToken {
		t.Fatalf("decrypted notification secrets mismatch: got wh=%q tg=%q", resolved.WebhookSecret, resolved.TelegramBotToken)
	}

	// 3. Key rotation via CryptoService.BootstrapKeyRing re-encrypts notification secrets under key2.
	crypto1 := NewCryptoService(keyRepo, settingsRepo, userRepo, nil, nil, nil)
	if _, _, err := crypto1.BootstrapKeyRing(ctx, key1, nil); err != nil {
		t.Fatalf("BootstrapKeyRing(key1): %v", err)
	}
	crypto2 := NewCryptoService(keyRepo, settingsRepo, userRepo, nil, nil, nil)
	if _, rewrapped, err := crypto2.BootstrapKeyRing(ctx, key2, key1); err != nil || !rewrapped {
		t.Fatalf("BootstrapKeyRing(key1->key2): rewrapped=%v err=%v", rewrapped, err)
	}

	// After removing ENCRYPTION_KEY_PREVIOUS, SettingsService with ONLY key2 still decrypts cleanly.
	settingsSvc2 := NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: key2},
	})
	resolvedAfterRotate := settingsSvc2.GetNotificationConfig()
	if resolvedAfterRotate.WebhookSecret != whSecret || resolvedAfterRotate.TelegramBotToken != tgToken {
		t.Fatalf("notification secrets after rotation mismatch: got wh=%q tg=%q", resolvedAfterRotate.WebhookSecret, resolvedAfterRotate.TelegramBotToken)
	}

	// 4. Legacy plaintext values stored before v2.6.2 remain transparently readable.
	if err := settingsRepo.Set(models.SettingWebhookSecret, "legacy_plaintext_secret"); err != nil {
		t.Fatalf("seed legacy plaintext: %v", err)
	}
	settingsSvc2.invalidateCache()
	if got := settingsSvc2.GetNotificationConfig().WebhookSecret; got != "legacy_plaintext_secret" {
		t.Fatalf("legacy plaintext webhook secret = %q, want legacy_plaintext_secret", got)
	}
}

func TestNotificationService_AsyncDispatch(t *testing.T) {
	received := make(chan NotificationPayload, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p NotificationPayload
		if err := json.Unmarshal(body, &p); err == nil {
			select {
			case received <- p:
			default:
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	provider := &staticNotificationConfigProvider{
		cfg: NotificationConfig{
			InstanceName: "Async Cloud",
			WebhookURL:   srv.URL,
		},
	}

	svc := NewNotificationService(provider)
	defer svc.Close()
	svc.AllowPrivateTargets = true

	svc.Notify("dropbox.upload", "Drop-Box upload", "report.pdf uploaded", map[string]any{
		"size": 4096,
	})

	select {
	case got := <-received:
		if got.Event != "dropbox.upload" || got.Title != "Drop-Box upload" || got.InstanceName != "Async Cloud" {
			t.Fatalf("unexpected async payload: %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async notification delivery")
	}
}

func TestNotificationService_SendTestRequiresChannel(t *testing.T) {
	provider := &staticNotificationConfigProvider{
		cfg: NotificationConfig{InstanceName: "Empty Cloud"},
	}
	svc := NewNotificationService(provider)
	defer svc.Close()

	err := svc.SendTest(context.Background())
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput when no channels configured, got %v", err)
	}
}

type blockingNotificationConfigProvider struct {
	mu        sync.Mutex
	calls     int
	enteredCh chan struct{}
	releaseCh chan struct{}
	cfg       NotificationConfig
}

func (p *blockingNotificationConfigProvider) GetNotificationConfig() NotificationConfig {
	p.mu.Lock()
	p.calls++
	callNum := p.calls
	p.mu.Unlock()

	// Call #1 comes from Notify(); let it pass so the payload is queued.
	// Call #2 comes from the background worker's dispatch() and hangs simulating a stalled DB lookup.
	if callNum >= 2 {
		select {
		case p.enteredCh <- struct{}{}:
		default:
		}
		<-p.releaseCh
	}
	return p.cfg
}

func TestNotificationService_DrainAndCloseWithContextBoundedOnHungConfigProvider(t *testing.T) {
	provider := &blockingNotificationConfigProvider{
		enteredCh: make(chan struct{}, 1),
		releaseCh: make(chan struct{}),
		cfg: NotificationConfig{
			InstanceName: "Hung Config Cloud",
			WebhookURL:   "http://127.0.0.1:1/never-reached",
		},
	}

	svc := NewNotificationService(provider)
	svc.AllowPrivateTargets = true
	t.Cleanup(func() {
		select {
		case <-provider.releaseCh:
		default:
			close(provider.releaseCh)
		}
		select {
		case <-svc.doneCh:
		case <-time.After(2 * time.Second):
		}
	})

	svc.Notify("share.download", "Title", "Message", nil)

	select {
	case <-provider.enteredCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for worker to enter blocked GetNotificationConfig")
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := svc.DrainAndCloseWithContext(drainCtx)
	elapsed := time.Since(start)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DrainAndCloseWithContext = %v, want context.DeadlineExceeded", err)
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("DrainAndCloseWithContext blocked for %v despite expired ctx (want bounded ~150ms)", elapsed)
	}

	// Unblock the simulated hung DB call and ensure worker terminates cleanly without leaking.
	close(provider.releaseCh)
	select {
	case <-svc.doneCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("worker did not exit cleanly after config provider unblocked")
	}
}

func TestNotificationService_RejectsEmbeddedURLCredentials(t *testing.T) {
	credentialedURLs := []string{
		"https://admin:secret@hooks.example.com/notify",
		"https://u:p@ntfy.sh",
		"https://onlyuser@hooks.example.com/notify",
		"https://:onlypass@hooks.example.com/notify",
	}

	for _, raw := range credentialedURLs {
		for _, allowPrivate := range []bool{false, true} {
			if _, err := validateOutboundURL(raw, allowPrivate); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("validateOutboundURL(%q, allowPrivate=%v) = %v, want ErrInvalidInput", raw, allowPrivate, err)
			}
		}
	}

	// SendTest must reject embedded credentials for both Webhook and ntfy even when AllowPrivateTargets is true.
	for _, cfg := range []NotificationConfig{
		{InstanceName: "Test", WebhookURL: "https://admin:secret@hooks.example.com/notify"},
		{InstanceName: "Test", NtfyURL: "https://u:p@ntfy.sh", NtfyTopic: "alerts"},
	} {
		svc := NewNotificationService(&staticNotificationConfigProvider{cfg: cfg})
		svc.AllowPrivateTargets = true
		err := svc.SendTest(context.Background())
		svc.Close()
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SendTest(%+v) = %v, want ErrInvalidInput", cfg, err)
		}
	}

	// SettingsService must reject embedded credentials on save AND scrub legacy DB rows on GetSettings.
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("gorm.Open: %v", err)
	}
	sqlDB, _ := db.DB()
	sqlDB.SetMaxOpenConns(1)
	if err := config.RunMigrations(db); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	settingsRepo := repositories.NewSettingsRepository(db)
	userRepo := repositories.NewUserRepository(db)
	settingsSvc := NewSettingsService(settingsRepo, userRepo, &config.Config{
		Storage: config.StorageConfig{EncryptionKeyBytes: makeTestMasterKey(0x77)},
	})

	whCred := "https://admin:secret@hooks.example.com/notify"
	if _, err := settingsSvc.UpdateSettings(&models.UpdateSystemSettingsRequest{WebhookURL: &whCred}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateSettings(webhook with creds) = %v, want ErrInvalidInput", err)
	}
	ntfyCred := "https://u:p@ntfy.sh"
	if _, err := settingsSvc.UpdateSettings(&models.UpdateSystemSettingsRequest{NtfyURL: &ntfyCred}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateSettings(ntfy with creds) = %v, want ErrInvalidInput", err)
	}

	// Simulate legacy DB rows containing embedded userinfo: GetSettings must redact userinfo.
	if err := settingsRepo.Set(models.SettingWebhookURL, whCred); err != nil {
		t.Fatalf("seed legacy webhook: %v", err)
	}
	if err := settingsRepo.Set(models.SettingNtfyURL, ntfyCred); err != nil {
		t.Fatalf("seed legacy ntfy: %v", err)
	}
	settingsSvc.invalidateCache()

	dto, err := settingsSvc.GetSettings()
	if err != nil {
		t.Fatalf("GetSettings: %v", err)
	}
	if dto.WebhookURL != "https://hooks.example.com/notify" {
		t.Fatalf("GetSettings WebhookURL = %q, want redacted https://hooks.example.com/notify", dto.WebhookURL)
	}
	if dto.NtfyURL != "https://ntfy.sh" {
		t.Fatalf("GetSettings NtfyURL = %q, want redacted https://ntfy.sh", dto.NtfyURL)
	}
	if strings.Contains(dto.WebhookURL, "secret") || strings.Contains(dto.NtfyURL, "u:p") {
		t.Fatalf("legacy embedded credentials leaked in GetSettings DTO: %+v", dto)
	}

	// Outbound delivery against legacy DB rows with embedded credentials must still fail closed.
	notifSvc := NewNotificationService(settingsSvc)
	defer notifSvc.Close()
	if err := notifSvc.SendTest(context.Background()); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("SendTest against legacy credentialed DB row = %v, want ErrInvalidInput", err)
	}
}


