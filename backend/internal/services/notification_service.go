package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/models"
)

const (
	notificationQueueCapacity = 128
	notificationHTTPTimeout   = 10 * time.Second
	defaultTelegramAPIBaseURL = "https://api.telegram.org"
)

var (
	// ErrSSRFBlocked indicates an outbound notification URL resolved to a loopback,
	// link-local, metadata, or private network address.
	ErrSSRFBlocked = errors.New("outbound target blocked by SSRF protection")

	restrictedIPPrefixes = []netip.Prefix{
		// IPv4 special-purpose ranges (IANA IPv4 Special-Purpose Address Registry)
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 Shared Address Space (CGNAT)
		netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 Reserved / Broadcast

		// IPv6 special-purpose / translation / tunneling ranges (SEC-29)
		netip.MustParsePrefix("::/96"),           // RFC 4291 deprecated IPv4-compatible IPv6
		netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known prefix
		netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use prefix
		netip.MustParsePrefix("100::/64"),        // RFC 6666 Discard-Only
		netip.MustParsePrefix("2001::/32"),       // RFC 4380 Teredo
		netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 Documentation
		netip.MustParsePrefix("2002::/16"),       // RFC 3056 6to4
		netip.MustParsePrefix("::ffff:0:0/96"),   // RFC 4291 IPv4-mapped IPv6
		netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated IPv6
	}
)

// NotificationConfig holds resolved branding and outbound alert channel settings.
type NotificationConfig struct {
	InstanceName     string
	WebhookURL       string
	WebhookSecret    string
	TelegramBotToken string
	TelegramChatID   string
	NtfyURL          string
	NtfyTopic        string
}

// HasAnyChannel reports whether at least one alert destination is configured.
func (c NotificationConfig) HasAnyChannel() bool {
	return c.HasWebhook() || c.HasNtfy() || c.HasTelegram()
}

func (c NotificationConfig) HasWebhook() bool {
	return strings.TrimSpace(c.WebhookURL) != ""
}

func (c NotificationConfig) HasNtfy() bool {
	return strings.TrimSpace(c.NtfyURL) != "" && strings.TrimSpace(c.NtfyTopic) != ""
}

func (c NotificationConfig) HasTelegram() bool {
	return strings.TrimSpace(c.TelegramBotToken) != "" && strings.TrimSpace(c.TelegramChatID) != ""
}

// Notifier dispatches non-blocking operational notifications (share downloads, burns, drop-box uploads).
type Notifier interface {
	Notify(event, title, message string, details map[string]any)
}

// NotificationConfigProvider supplies dynamic notification settings.
type NotificationConfigProvider interface {
	GetNotificationConfig() NotificationConfig
}

// NotificationPayload is the canonical JSON envelope emitted to webhooks and mapped to ntfy/Telegram.
type NotificationPayload struct {
	Event        string         `json:"event"`
	InstanceName string         `json:"instance_name"`
	Title        string         `json:"title"`
	Message      string         `json:"message"`
	Details      map[string]any `json:"details,omitempty"`
	Timestamp    time.Time      `json:"timestamp"`
}

// NotificationService delivers async bounded and synchronous test alerts over Webhook, ntfy, and Telegram
// using a single shared SSRF-hardened HTTP client.
type NotificationService struct {
	configProvider NotificationConfigProvider
	queue          chan NotificationPayload

	// AllowPrivateTargets permits loopback/private targets exclusively for unit tests.
	AllowPrivateTargets bool
	telegramAPIBaseURL  string

	httpTransport *http.Transport
	httpClient    *http.Client

	baseCtx    context.Context
	baseCancel context.CancelFunc
	stopCh     chan struct{}
	doneCh     chan struct{}
	closeOnce  sync.Once
}

var _ Notifier = (*NotificationService)(nil)

func NewNotificationService(configProvider NotificationConfigProvider) *NotificationService {
	return NewNotificationServiceWithContext(context.Background(), configProvider)
}

// NewNotificationServiceWithContext constructs a NotificationService whose background worker
// derives per-delivery HTTP/DB contexts from parentCtx so server shutdown cancels in-flight
// outbound calls immediately before database and storage backends are closed (P1-3).
func NewNotificationServiceWithContext(parentCtx context.Context, configProvider NotificationConfigProvider) *NotificationService {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	baseCtx, baseCancel := context.WithCancel(parentCtx)
	s := &NotificationService{
		configProvider:     configProvider,
		queue:              make(chan NotificationPayload, notificationQueueCapacity),
		telegramAPIBaseURL: defaultTelegramAPIBaseURL,
		baseCtx:            baseCtx,
		baseCancel:         baseCancel,
		stopCh:             make(chan struct{}),
		doneCh:             make(chan struct{}),
	}
	s.httpTransport, s.httpClient = s.buildSafeHTTPClient()
	go s.worker()
	return s
}

// Close cancels in-flight notification deliveries, stops the background dispatcher goroutine,
// waits for the worker to exit cleanly, and closes idle outbound HTTP connections.
func (s *NotificationService) Close() {
	_ = s.CloseWithContext(context.Background())
}

// CloseWithContext cancels in-flight notification deliveries immediately and waits for the
// background worker to exit until ctx expires.
func (s *NotificationService) CloseWithContext(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.baseCancel != nil {
			s.baseCancel()
		}
		close(s.stopCh)
	})
	var waitErr error
	if ctx == nil {
		<-s.doneCh
	} else {
		select {
		case <-s.doneCh:
		case <-ctx.Done():
			waitErr = ctx.Err()
		}
	}
	if s.httpTransport != nil {
		s.httpTransport.CloseIdleConnections()
	}
	return waitErr
}

// DrainAndCloseWithContext stops accepting new notifications, drains already-queued deliveries
// until ctx expires (canceling in-flight outbound HTTP requests immediately if ctx times out
// and bounding the post-cancel wait so a hung config lookup cannot stall shutdown), and closes
// idle outbound HTTP connections.
func (s *NotificationService) DrainAndCloseWithContext(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	var waitErr error
	if ctx == nil {
		<-s.doneCh
	} else {
		select {
		case <-s.doneCh:
		case <-ctx.Done():
			waitErr = ctx.Err()
			if s.baseCancel != nil {
				s.baseCancel()
			}
			graceTimer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-s.doneCh:
			case <-graceTimer.C:
			}
			graceTimer.Stop()
		}
	}
	if s.baseCancel != nil {
		s.baseCancel()
	}
	if s.httpTransport != nil {
		s.httpTransport.CloseIdleConnections()
	}
	return waitErr
}

func (s *NotificationService) worker() {
	defer close(s.doneCh)
	baseCtx := s.baseCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	dispatchOne := func(payload NotificationPayload) bool {
		if baseCtx.Err() != nil {
			return false
		}
		ctx, cancel := context.WithTimeout(baseCtx, notificationHTTPTimeout)
		if err := s.dispatch(ctx, payload); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("Warning: notification delivery failed (%s): %v", payload.Event, err)
		}
		cancel()
		return baseCtx.Err() == nil
	}
	for {
		select {
		case <-baseCtx.Done():
			return
		case <-s.stopCh:
			for {
				select {
				case payload := <-s.queue:
					if !dispatchOne(payload) {
						return
					}
				default:
					return
				}
			}
		case payload := <-s.queue:
			if !dispatchOne(payload) {
				return
			}
		}
	}
}

// Notify enqueues a notification without ever blocking the caller.
// If the bounded queue (128) is full, the notification is dropped with a warning log.
func (s *NotificationService) Notify(event, title, message string, details map[string]any) {
	if s == nil || s.configProvider == nil {
		return
	}
	if s.baseCtx != nil && s.baseCtx.Err() != nil {
		return
	}
	cfg := s.configProvider.GetNotificationConfig()
	if !cfg.HasAnyChannel() {
		return
	}

	instanceName := strings.TrimSpace(cfg.InstanceName)
	if instanceName == "" {
		instanceName = models.DefaultInstanceName
	}

	var detailsCopy map[string]any
	if len(details) > 0 {
		detailsCopy = make(map[string]any, len(details))
		for k, v := range details {
			detailsCopy[k] = v
		}
	}

	payload := NotificationPayload{
		Event:        strings.TrimSpace(event),
		InstanceName: instanceName,
		Title:        strings.TrimSpace(title),
		Message:      strings.TrimSpace(message),
		Details:      detailsCopy,
		Timestamp:    time.Now().UTC(),
	}

	select {
	case <-s.stopCh:
		return
	case s.queue <- payload:
	default:
		log.Printf("Warning: notification queue full (%d), dropping event %q", notificationQueueCapacity, payload.Event)
	}
}

// SendTest synchronously sends a test alert to all configured notification channels.
func (s *NotificationService) SendTest(ctx context.Context) error {
	if s == nil || s.configProvider == nil {
		return fmt.Errorf("%w: notification settings are not available", ErrInvalidInput)
	}
	cfg := s.configProvider.GetNotificationConfig()
	if !cfg.HasAnyChannel() {
		return fmt.Errorf("%w: no notification channel is configured", ErrInvalidInput)
	}

	instanceName := strings.TrimSpace(cfg.InstanceName)
	if instanceName == "" {
		instanceName = models.DefaultInstanceName
	}

	payload := NotificationPayload{
		Event:        "test.ping",
		InstanceName: instanceName,
		Title:        fmt.Sprintf("%s — Test Alert", instanceName),
		Message:      "Notifications are configured and delivering alerts properly.",
		Details: map[string]any{
			"source": "admin_panel",
		},
		Timestamp: time.Now().UTC(),
	}

	if ctx == nil {
		ctx = context.Background()
	}
	return s.dispatchWithConfig(ctx, cfg, payload)
}

func (s *NotificationService) dispatch(ctx context.Context, payload NotificationPayload) error {
	if s.configProvider == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	cfg := s.configProvider.GetNotificationConfig()
	if !cfg.HasAnyChannel() {
		return nil
	}
	if payload.InstanceName == "" {
		if name := strings.TrimSpace(cfg.InstanceName); name != "" {
			payload.InstanceName = name
		} else {
			payload.InstanceName = models.DefaultInstanceName
		}
	}
	return s.dispatchWithConfig(ctx, cfg, payload)
}

func (s *NotificationService) dispatchWithConfig(ctx context.Context, cfg NotificationConfig, payload NotificationPayload) error {
	var errs []error

	if cfg.HasWebhook() {
		if err := s.sendWebhook(ctx, cfg.WebhookURL, cfg.WebhookSecret, payload); err != nil {
			errs = append(errs, fmt.Errorf("webhook: %w", err))
		}
	}
	if cfg.HasNtfy() {
		if err := s.sendNtfy(ctx, cfg.NtfyURL, cfg.NtfyTopic, payload); err != nil {
			errs = append(errs, fmt.Errorf("ntfy: %w", err))
		}
	}
	if cfg.HasTelegram() {
		if err := s.sendTelegram(ctx, cfg.TelegramBotToken, cfg.TelegramChatID, payload); err != nil {
			errs = append(errs, fmt.Errorf("telegram: %w", err))
		}
	}

	return errors.Join(errs...)
}

func (s *NotificationService) buildSafeHTTPClient() (*http.Transport, *http.Client) {
	baseDialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy: nil, // Never route SSRF-sensitive webhook calls through arbitrary proxy overrides
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			allowPrivate := s.AllowPrivateTargets

			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid address %q: %w", addr, err)
			}

			if !allowPrivate && isBlockedHostname(host) {
				return nil, fmt.Errorf("%w: host %q is not allowed", ErrSSRFBlocked, host)
			}

			if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
				if !allowPrivate && isPrivateOrRestrictedAddr(ip) {
					return nil, fmt.Errorf("%w: IP %s is not allowed", ErrSSRFBlocked, ip.String())
				}
				return baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}

			resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(resolved) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for host %q", host)
			}

			var safeIPs []netip.Addr
			for _, ipAddr := range resolved {
				addrVal, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok {
					continue
				}
				// Unmap Go's 16-byte IPv4-in-IPv6 DNS A-record representation before checking.
				addrVal = addrVal.Unmap()
				if !allowPrivate && isPrivateOrRestrictedAddr(addrVal) {
					return nil, fmt.Errorf("%w: host %q resolved to disallowed IP %s", ErrSSRFBlocked, host, addrVal.String())
				}
				safeIPs = append(safeIPs, addrVal)
			}
			if len(safeIPs) == 0 {
				return nil, fmt.Errorf("no valid IP addresses resolved for host %q", host)
			}

			var lastErr error
			for _, ip := range safeIPs {
				conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   notificationHTTPTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("HTTP redirects are not permitted for outbound notifications")
		},
	}
	return transport, client
}

func (s *NotificationService) getSafeHTTPClient() *http.Client {
	if s.httpClient != nil {
		return s.httpClient
	}
	_, client := s.buildSafeHTTPClient()
	return client
}

func validateOutboundURL(rawURL string, allowPrivate bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: URL is empty", ErrInvalidInput)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid URL: %v", ErrInvalidInput, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: URL scheme must be http or https", ErrInvalidInput)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL must not contain embedded credentials", ErrInvalidInput)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: URL host is required", ErrInvalidInput)
	}

	if !allowPrivate {
		if isBlockedHostname(host) {
			return nil, fmt.Errorf("%w: host %q is not allowed", ErrSSRFBlocked, host)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil && isPrivateOrRestrictedAddr(ip) {
			return nil, fmt.Errorf("%w: IP %s is not allowed", ErrSSRFBlocked, ip.String())
		}
	}
	return u, nil
}

// redactURLCredentials strips any embedded userinfo (user:pass@) from a URL
// before writing audit logs or returning legacy stored URLs in settings responses.
func redactURLCredentials(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if u, err := url.Parse(trimmed); err == nil {
		if u.User == nil {
			return trimmed
		}
		u.User = nil
		return u.String()
	}
	if schemeSep := strings.Index(trimmed, "://"); schemeSep >= 0 {
		rest := trimmed[schemeSep+3:]
		authEnd := strings.IndexAny(rest, "/?#")
		auth := rest
		suffix := ""
		if authEnd >= 0 {
			auth = rest[:authEnd]
			suffix = rest[authEnd:]
		}
		if at := strings.LastIndexByte(auth, '@'); at >= 0 {
			return trimmed[:schemeSep+3] + auth[at+1:] + suffix
		}
	}
	return trimmed
}

func isBlockedHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

func isPrivateOrRestrictedAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, prefix := range restrictedIPPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func sanitizeHTTPHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func (s *NotificationService) sendWebhook(ctx context.Context, targetURL, secret string, payload NotificationPayload) error {
	u, err := validateOutboundURL(targetURL, s.AllowPrivateTargets)
	if err != nil {
		return err
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal webhook payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "0x40-Cloud-Notifier/2.6")
	if payload.Event != "" {
		req.Header.Set("X-0x40-Event", sanitizeHTTPHeaderValue(payload.Event))
	}
	if trimmedSecret := strings.TrimSpace(secret); trimmedSecret != "" {
		mac := hmac.New(sha256.New, []byte(trimmedSecret))
		mac.Write(bodyBytes)
		req.Header.Set("X-0x40-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	client := s.getSafeHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

func (s *NotificationService) sendNtfy(ctx context.Context, baseURL, topic string, payload NotificationPayload) error {
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	cleanTopic := strings.Trim(strings.TrimSpace(topic), "/")
	if cleanTopic == "" {
		return fmt.Errorf("%w: ntfy topic is required", ErrInvalidInput)
	}
	fullURL := cleanBase + "/" + url.PathEscape(cleanTopic)
	u, err := validateOutboundURL(fullURL, s.AllowPrivateTargets)
	if err != nil {
		return err
	}

	body := payload.Message
	if body == "" {
		body = payload.Title
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("User-Agent", "0x40-Cloud-Notifier/2.6")
	title := payload.Title
	if title == "" {
		title = payload.InstanceName
	}
	req.Header.Set("Title", sanitizeHTTPHeaderValue(title))

	client := s.getSafeHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}

func (s *NotificationService) sendTelegram(ctx context.Context, botToken, chatID string, payload NotificationPayload) error {
	token := strings.TrimSpace(botToken)
	chat := strings.TrimSpace(chatID)
	if token == "" || chat == "" {
		return fmt.Errorf("%w: telegram bot token and chat_id are required", ErrInvalidInput)
	}

	apiBase := strings.TrimRight(strings.TrimSpace(s.telegramAPIBaseURL), "/")
	if apiBase == "" {
		apiBase = defaultTelegramAPIBaseURL
	}
	endpoint := fmt.Sprintf("%s/bot%s/sendMessage", apiBase, url.PathEscape(token))
	u, err := validateOutboundURL(endpoint, s.AllowPrivateTargets)
	if err != nil {
		return err
	}

	var textBuilder strings.Builder
	if payload.Title != "" {
		textBuilder.WriteString(payload.Title)
	} else if payload.InstanceName != "" {
		textBuilder.WriteString(payload.InstanceName)
	}
	if payload.Message != "" {
		if textBuilder.Len() > 0 {
			textBuilder.WriteString("\n")
		}
		textBuilder.WriteString(payload.Message)
	}

	reqBody, err := json.Marshal(map[string]any{
		"chat_id":                  chat,
		"text":                     textBuilder.String(),
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "0x40-Cloud-Notifier/2.6")

	client := s.getSafeHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	return nil
}
