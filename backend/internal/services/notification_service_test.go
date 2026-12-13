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
