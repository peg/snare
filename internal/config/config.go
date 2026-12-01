// Package config manages the snare device configuration (config.json in the state directory).
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/state"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

const configFile = "config.json"

// DefaultAPIBase is the hosted receiver. It assigns a neutral callback base
// at enrollment, so the planted host is not part of this source.
const DefaultAPIBase = "https://snare.sh"

// Config holds device-level snare configuration.
type Config struct {
	DeviceID     string `json:"device_id"`               // unique ID for this machine
	DeviceSecret string `json:"device_secret,omitempty"` // secret for API auth (only its hash leaves this machine)
	CallbackBase string `json:"callback_base"`           // base of planted callback URLs
	APIBaseURL   string `json:"api_base,omitempty"`      // receiver API; derived from CallbackBase when empty
	WebhookURL   string `json:"webhook_url,omitempty"`   // optional local override
	TestPending  bool   `json:"test_pending,omitempty"`  // last arm test alert failed; retry on next arm
}

// Load reads config.json. Returns (nil, nil) if not initialized.
func Load() (*Config, error) {
	path, err := configPath(false)
	if err != nil || path == "" {
		return nil, err
	}

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}

	// Migrate: generate device secret if missing (pre-auth configs)
	if c.DeviceSecret == "" {
		secret, err := newDeviceSecret()
		if err != nil {
			return &c, nil // non-fatal: work without auth
		}
		c.DeviceSecret = secret
		_ = c.Save() // best-effort save
	}

	return &c, nil
}

// RegisterURL returns the URL for registering a token webhook with snare.sh.
func (c *Config) RegisterURL() string {
	return c.APIBase() + "/api/register"
}

// RevokeURL returns the URL for revoking a token webhook registration.
func (c *Config) RevokeURL() string {
	return c.APIBase() + "/api/revoke"
}

// DevicesURL returns the URL for creating a server-assigned device.
func (c *Config) DevicesURL() string {
	return c.APIBase() + "/api/devices"
}

// RotateURL returns the URL for rotating the device secret on snare.sh.
func (c *Config) RotateURL() string {
	return c.APIBase() + "/api/rotate"
}

// Init creates a new device config with a fresh device ID.
// Errors if config already exists (use --force to overwrite).
func Init(callbackBase, webhookURL string, force bool) (*Config, error) {
	path, err := configPath(false)
	if err != nil {
		return nil, err
	}

	if !force && path != "" {
		if _, err := os.Stat(path); err == nil {
			return nil, fmt.Errorf("already initialized — run `snare status` or use --force to reinitialize")
		}
	}

	callbackBase, apiBase, err := resolveBases(callbackBase)
	if err != nil {
		return nil, err
	}

	deviceSecret, err := newDeviceSecret()
	if err != nil {
		return nil, err
	}

	// The receiver mints the device ID (prevents squatting). Fail closed: a
	// locally invented ID is unknown to the receiver, so every later
	// registration would be rejected and no canary could ever alert.
	deviceID, assigned, err := registerDeviceWithServer(apiBase, deviceSecret)
	if err != nil {
		return nil, fmt.Errorf("enrolling this device with %s: %w — nothing was written; try again when the receiver is reachable", apiBase, err)
	}
	if callbackBase == "" {
		// The hosted API host only routes /c/ to the receiver, so the fallback
		// keeps it. An assigned callback host serves any path.
		callbackBase = apiBase + "/c"
		if strings.HasPrefix(assigned, "https://") && strings.HasSuffix(assigned, "/c") && bait.CheckCallbackURL(assigned) == nil {
			callbackBase = strings.TrimSuffix(assigned, "/c")
		}
	}
	if withPath, err := WithRandomPath(callbackBase); err != nil {
		return nil, err
	} else if withPath != callbackBase {
		if err := ProbeCallbackBase(withPath); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the receiver does not answer on a per-install path (%v); using %s/c. Update the receiver for per-install paths.\n", err, callbackBase)
			callbackBase += "/c"
		} else {
			callbackBase = withPath
		}
	}

	c := &Config{
		DeviceID:     deviceID,
		DeviceSecret: deviceSecret,
		CallbackBase: callbackBase,
		APIBaseURL:   apiBase,
		WebhookURL:   webhookURL,
	}

	if err := c.Save(); err != nil {
		return nil, err
	}
	return c, nil
}

// Save writes config.json atomically.
func (c *Config) Save() error {
	path, err := configPath(true)
	if err != nil {
		return err
	}

	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}

	return state.WriteFile(path, data)
}

// CallbackURL returns the full callback URL for a given token ID.
func (c *Config) CallbackURL(tokenID string) string {
	return c.CallbackBase + "/" + tokenID
}

func newDeviceSecret() (string, error) {
	return NewDeviceSecret()
}

// NewDeviceSecret generates a new 256-bit random device secret. Exported for rotation.
func NewDeviceSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating device secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// APIBase returns the base URL for API calls (e.g. https://snare.sh).
func (c *Config) APIBase() string {
	if c.APIBaseURL != "" {
		return c.APIBaseURL
	}
	return strings.TrimSuffix(c.CallbackBase, "/c")
}

// ParentBase drops the last path segment of a callback base: the per-install
// path, or /c on older installs.
func ParentBase(base string) string {
	if p, err := url.Parse(base); err == nil && p.Path != "" {
		return strings.TrimSuffix(base[:len(base)-len(p.Path)]+path.Dir(p.Path), "/")
	}
	return base
}

// NewCallbackPath returns a random path segment of 8 to 11 lowercase base32
// characters. Receivers accept any segment before the token, so the path only
// keeps installs from sharing a fixed, filterable URL shape.
func NewCallbackPath() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generating callback path: %w", err)
	}
	out := make([]byte, 8+int(b[0]&3))
	for i := range out {
		out[i] = alphabet[b[i+1]&31]
	}
	return string(out), nil
}

// ProbeCallbackBase checks that the callback host routes base like /c by
// sending one unregistered token to both. Receivers answer unknown tokens
// alike on any path; a proxy that forwards only /c, or an older receiver,
// answers the two differently. Unregistered tokens raise no alert.
func ProbeCallbackBase(base string) error {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	token := hex.EncodeToString(b)
	code, body, err := probeAnswer(base + "/" + token)
	if err != nil {
		return err
	}
	cCode, cBody, err := probeAnswer(ParentBase(base) + "/c/" + token)
	if err != nil {
		return err
	}
	if code != cCode || body != cBody {
		return fmt.Errorf("HTTP %d, but /c answered HTTP %d", code, cCode)
	}
	return nil
}

func probeAnswer(u string) (int, string, error) {
	client := *httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Get(u)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return resp.StatusCode, string(body), nil
}

// WithRandomPath appends a new random path to a callback base that has none.
// A base with a path is the operator's choice and is kept.
func WithRandomPath(base string) (string, error) {
	if p, err := url.Parse(base); err != nil || p.Path != "" {
		return base, nil
	}
	seg, err := NewCallbackPath()
	if err != nil {
		return "", err
	}
	return base + "/" + seg, nil
}

// resolveBases picks the callback and API bases from the argument,
// SNARE_CALLBACK_BASE and SNARE_API_BASE. An empty callback base means the
// hosted receiver assigns one. A custom callback base without an API base is
// a self-hosted receiver that serves both on one host.
func resolveBases(callbackBase string) (string, string, error) {
	if callbackBase == "" {
		callbackBase = os.Getenv("SNARE_CALLBACK_BASE")
	}
	callbackBase = strings.TrimSuffix(strings.TrimSpace(callbackBase), "/")
	apiBase := strings.TrimSuffix(strings.TrimSpace(os.Getenv("SNARE_API_BASE")), "/")
	switch {
	case callbackBase == "" && apiBase != "":
		return "", "", fmt.Errorf("SNARE_API_BASE needs SNARE_CALLBACK_BASE: canaries must call back to the receiver that registers them")
	case callbackBase == "":
		return "", DefaultAPIBase, nil
	case apiBase == DefaultAPIBase:
		return "", "", fmt.Errorf("custom callback domains need your own receiver; see docs/custom-domain.md")
	case apiBase == "":
		apiBase = ParentBase(callbackBase)
	}
	for _, u := range []string{callbackBase, apiBase} {
		if !validBase(u) {
			return "", "", fmt.Errorf("invalid receiver URL %q: use http(s)://host[/path]", u)
		}
	}
	if err := CheckCallbackPath(callbackBase); err != nil {
		return "", "", err
	}
	return callbackBase, apiBase, nil
}

var callbackPathPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// CheckCallbackPath rejects a callback base whose last path segment
// receivers would not route: they accept letters and digits, except api.
func CheckCallbackPath(base string) error {
	p, err := url.Parse(base)
	if err != nil || p.Path == "" {
		return err
	}
	if seg := path.Base(p.Path); seg == "api" || !callbackPathPattern.MatchString(seg) {
		return fmt.Errorf("callback base %q must end in a path segment of letters and digits other than api, or have no path", base)
	}
	return nil
}

func validBase(u string) bool {
	p, err := url.Parse(u)
	return err == nil && (p.Scheme == "https" || p.Scheme == "http") && p.Host != "" && p.User == nil && p.RawQuery == "" && p.Fragment == ""
}

// Reenroll replaces the device identity with a fresh server-minted one. It is
// the recovery path for configs whose device ID the receiver does not know
// (for example one created by an older CLI's offline fallback).
func (c *Config) Reenroll() error {
	secret, err := newDeviceSecret()
	if err != nil {
		return err
	}
	id, _, err := registerDeviceWithServer(c.APIBase(), secret)
	if err != nil {
		return fmt.Errorf("enrolling this device with %s: %w", c.APIBase(), err)
	}
	c.DeviceID, c.DeviceSecret = id, secret
	return c.Save()
}

// enrollRetryDelay is the wait before retry n (1-based); tests shorten it.
var enrollRetryDelay = func(n int) time.Duration { return time.Duration(n) * 2 * time.Second }

const enrollAttempts = 3

// registerDeviceWithServer calls POST /api/devices to get a server-minted
// device ID, retrying network errors, 429 and 5xx responses.
func registerDeviceWithServer(apiBase, deviceSecret string) (id, callbackBase string, err error) {
	var lastErr error
	for attempt := 1; attempt <= enrollAttempts; attempt++ {
		id, callbackBase, retry, err := enrollOnce(apiBase, deviceSecret)
		if err == nil {
			return id, callbackBase, nil
		}
		lastErr = err
		if !retry || attempt == enrollAttempts {
			break
		}
		time.Sleep(enrollRetryDelay(attempt))
	}
	return "", "", lastErr
}

// enrollOnce makes one enrollment request. SNARE_ENROLLMENT_TOKEN is sent only
// for this request and is never persisted.
func enrollOnce(apiBase, deviceSecret string) (id, callbackBase string, retry bool, err error) {
	payload, _ := json.Marshal(map[string]string{"device_secret": deviceSecret})
	req, err := http.NewRequest(http.MethodPost, apiBase+"/api/devices", bytes.NewReader(payload))
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("Content-Type", "application/json")
	if enrollmentToken := strings.TrimSpace(os.Getenv("SNARE_ENROLLMENT_TOKEN")); enrollmentToken != "" {
		req.Header.Set("Authorization", "Bearer "+enrollmentToken)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return "", "", retry, fmt.Errorf("device enrollment returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	var result struct {
		DeviceID     string `json:"device_id"`
		CallbackBase string `json:"callback_base"`
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err := json.Unmarshal(data, &result); err != nil {
		return "", "", false, fmt.Errorf("decoding device enrollment response: %w", err)
	}
	if result.DeviceID == "" {
		return "", "", false, fmt.Errorf("device enrollment response omitted device_id")
	}
	return result.DeviceID, result.CallbackBase, false, nil
}

func configPath(create bool) (string, error) {
	resolve := state.Dir
	if create {
		resolve = state.Ensure
	}
	dir, err := resolve()
	if err != nil || dir == "" {
		return "", err
	}
	return filepath.Join(dir, configFile), nil
}
