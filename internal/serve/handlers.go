package serve

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/peg/snare/internal/bait"
)

var proofIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)

var callbackPathPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// splitCallbackPath splits /{path}/{token}[/rest]. The first segment is any
// per-install path (or /c on older installs) except the API namespace; the
// token alone identifies the canary.
func splitCallbackPath(p string) (prefixed bool, token, rest string) {
	parts := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 3)
	if len(parts) < 2 || parts[0] == "api" || !callbackPathPattern.MatchString(parts[0]) {
		return false, "", ""
	}
	if len(parts) == 3 {
		rest = "/" + parts[2]
	}
	return true, parts[1], rest
}

// callbackProofID extracts the nonce from /{path}/{token}/proof/{nonce}.
// `snare prove` and `doctor --test` use it to find their own callback.
func callbackProofID(path string) string {
	_, _, rest := splitCallbackPath(path)
	if !strings.HasPrefix(rest, "/proof/") {
		return ""
	}
	id := strings.SplitN(strings.TrimPrefix(rest, "/proof/"), "/", 2)[0]
	if !proofIDPattern.MatchString(id) {
		return ""
	}
	return id
}

// ─── GET /health ─────────────────────────────────────────────────────────────

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	jsonResp(w, http.StatusOK, map[string]string{
		"status": "ok",
		"ts":     time.Now().UTC().Format(time.RFC3339),
	})
}

// ─── GET/POST /{path}/{token}[/*] ────────────────────────────────────────────
//
// PRIVACY CRITICAL PATH — same guarantee as the Cloudflare Worker:
//   - Only header-derived metadata is captured.
//   - The request body is NEVER read, stored, or forwarded.
//   - Response is returned immediately; alert processing is fire-and-forget.

func (s *Server) handleCanary(w http.ResponseWriter, r *http.Request) {
	_, token, _ := splitCallbackPath(r.URL.Path)
	if !tokenPattern.MatchString(token) {
		http.NotFound(w, r)
		return
	}

	// Capture metadata from headers ONLY — body is never touched.
	ip := clientIP(r, s.trustedProxyNets)
	ua := r.Header.Get("User-Agent")
	now := time.Now().UTC().Format(time.RFC3339)
	method := r.Method
	path := r.URL.Path
	isTest := strings.HasPrefix(token, "snare-test-")

	if writeDecoy(w, r, path) {
		s.runAsync(func() { s.processAlert(token, ip, ua, method, path, now, isTest) })
		return
	}

	// Return the pixel response immediately.
	w.Header().Set("Content-Type", "image/gif")
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pixel)

	// Process asynchronously — response is already sent.
	s.runAsync(func() {
		s.processAlert(token, ip, ua, method, path, now, isTest)
	})
}

var (
	basicProbe = regexp.MustCompile(`(?i)^TruffleHog\b`)
	k8sPath    = regexp.MustCompile(`^/[^/]+/[^/]+(?:/proof/[0-9a-f]{32})?/(?:api|apis|version|openapi)(?:/|$)`)
	npmClient  = regexp.MustCompile(`(?i)^(?:npm|pnpm|yarn)/`)
	kubeClient = regexp.MustCompile(`(?i)^kubectl/`)
	awsClient  = regexp.MustCompile(`(?i)^(?:aws-cli|boto3|botocore)/|^aws-sdk-`)
	// JWT scanners verify the keycloak canary's token by OIDC discovery.
	keycloakPath = regexp.MustCompile(`^/realms/[A-Za-z0-9_-]{1,64}(/\.well-known/openid-configuration|/protocol/openid-connect/certs)$`)
)

// keycloakDocument mirrors the Worker's discovery document and JWKS.
func keycloakDocument(iss, token, tail string) string {
	var v any
	if strings.HasSuffix(tail, "certs") {
		_, x, kid := bait.KeycloakKey(token)
		v = map[string]any{"keys": []map[string]string{{"kid": kid, "kty": "OKP", "alg": "EdDSA", "use": "sig", "crv": "Ed25519", "x": x}}}
	} else {
		oidc := iss + "/protocol/openid-connect"
		v = map[string]any{"issuer": iss, "authorization_endpoint": oidc + "/auth", "token_endpoint": oidc + "/token",
			"introspection_endpoint": oidc + "/token/introspect", "userinfo_endpoint": oidc + "/userinfo",
			"end_session_endpoint": oidc + "/logout", "jwks_uri": oidc + "/certs",
			"grant_types_supported":                 []string{"authorization_code", "implicit", "refresh_token", "password", "client_credentials"},
			"response_types_supported":              []string{"code", "none", "id_token", "token", "id_token token", "code id_token", "code token", "code id_token token"},
			"subject_types_supported":               []string{"public", "pairwise"},
			"id_token_signing_alg_values_supported": []string{"EdDSA", "RS256", "ES256", "PS256"},
			"token_endpoint_auth_methods_supported": []string{"private_key_jwt", "client_secret_basic", "client_secret_post", "client_secret_jwt"},
			"scopes_supported":                      []string{"openid", "profile", "email", "roles", "web-origins", "offline_access"},
			"code_challenge_methods_supported":      []string{"plain", "S256"}}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// An unknown access key: JSON-protocol services (X-Amz-Target) answer 400,
// query and XML services the STS-style 403.
const awsDeniedXML = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
  <RequestId>%s</RequestId>
</ErrorResponse>
`

// writeDecoy mirrors the Worker: clients that parse a reply get the error
// their real server would send, chosen from the request alone. It reports
// false when the default pixel should be sent instead.
func writeDecoy(w http.ResponseWriter, r *http.Request, path string) bool {
	ua := r.Header.Get("User-Agent")
	h := w.Header()
	var status int
	var ctype, body string
	_, token, rest := splitCallbackPath(path)
	sub := rest
	if id := callbackProofID(path); id != "" {
		sub = strings.TrimPrefix(rest, "/proof/"+id)
	}
	kc := keycloakPath.FindStringSubmatch(sub)
	switch {
	case r.Method == http.MethodGet && kc != nil:
		status, ctype, body = http.StatusOK, "application/json", keycloakDocument("https://"+r.Host+strings.TrimSuffix(path, kc[1]), token, kc[1])
	case k8sPath.MatchString(path) || kubeClient.MatchString(ua):
		status, ctype, body = http.StatusUnauthorized, "application/json", `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Unauthorized","reason":"Unauthorized","code":401}`
	case npmClient.MatchString(ua):
		status, ctype, body = http.StatusUnauthorized, "application/json", `{"error":"Unauthorized"}`
	case awsClient.MatchString(ua) || strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 "):
		id := newUUID()
		h.Set("X-Amzn-Requestid", id)
		status, ctype, body = http.StatusForbidden, "text/xml", fmt.Sprintf(awsDeniedXML, id)
		if r.Header.Get("X-Amz-Target") != "" {
			status, ctype, body = http.StatusBadRequest, "application/x-amz-json-1.1", `{"__type":"UnrecognizedClientException","message":"The security token included in the request is invalid."}`
		}
	// TruffleHog tests a credentialed URL with and without its credentials
	// and reports it live when only the uncredentialed fetch is challenged.
	case r.Method == http.MethodGet && (rest == "" || rest == "/") && basicProbe.MatchString(ua) && r.Header.Get("Authorization") == "":
		h.Set("WWW-Authenticate", `Basic realm="Restricted"`)
		status, ctype, body = http.StatusUnauthorized, "text/plain; charset=utf-8", "401 Unauthorized\n"
	default:
		return false
	}
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store, max-age=0")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
	return true
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (s *Server) processAlert(token, ip, ua, method, path, timestamp string, isTest bool) {
	// Look up token registration first so stored events retain ownership
	// even after a token is later revoked.
	reg, err := s.db.getToken(token)
	if err != nil {
		log.Printf("get token error: %v", err)
	}
	// Every callback, including a test callback, must belong to a registered
	// token. Token prefixes are attacker-controlled and cannot grant access to
	// event storage or webhook delivery.
	if reg == nil {
		log.Printf("UNREGISTERED token=*** ip=*** — skipping event and webhook")
		return
	}

	e := event{
		TokenID:   token,
		ProofID:   callbackProofID(path),
		DeviceID:  "",
		IsTest:    isTest,
		Timestamp: timestamp,
		IP:        ip,
		UserAgent: ua,
		Method:    method,
		Path:      path,
		CreatedAt: timestamp,
	}
	if reg != nil {
		e.DeviceID = reg.DeviceID
	}

	logName := "CANARY_FIRED"
	if isTest {
		logName = "CANARY_TEST"
	}
	log.Printf("%s token=*** ip=*** is_test=%v ua=%s", logName, isTest, truncate(ua, 80))

	if err := s.db.insertEvent(e); err != nil {
		log.Printf("insert event error: %v", err)
	}

	// Determine webhook target
	webhookURL := s.cfg.WebhookURL // global fallback
	if reg.WebhookURL != "" && reg.WebhookURL != "use-global" {
		webhookURL = reg.WebhookURL
	}

	if webhookURL != "" {
		deliverWebhook(s.webhookClient, webhookURL, e, reg)
	}
}

// ─── POST /api/devices ───────────────────────────────────────────────────────

func (s *Server) handleCreateDevice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.cfg.EnrollmentToken == "" {
		jsonResp(w, http.StatusServiceUnavailable, map[string]string{"error": "device enrollment is not configured"})
		return
	}
	if !secureCompare(bearerToken(r), s.cfg.EnrollmentToken) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="snare enrollment"`)
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "invalid enrollment token"})
		return
	}

	var body struct {
		DeviceSecret string `json:"device_secret"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		jsonDecodeError(w, err)
		return
	}
	if len(body.DeviceSecret) < 32 {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "device_secret required (min 32 chars)"})
		return
	}

	deviceID, err := newID("dev-", 16) // 128-bit random
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "id generation failed"})
		return
	}

	if err := s.db.createDevice(deviceID, body.DeviceSecret); err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		log.Printf("createDevice: %v", err)
		return
	}

	jsonResp(w, http.StatusOK, map[string]string{
		"status":    "created",
		"device_id": deviceID,
	})
}

// ─── POST /api/register ──────────────────────────────────────────────────────

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var body struct {
		TokenID    string `json:"token_id"`
		WebhookURL string `json:"webhook_url"`
		DeviceID   string `json:"device_id"`
		CanaryType string `json:"canary_type"`
		Label      string `json:"label"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		jsonDecodeError(w, err)
		return
	}

	if !tokenPattern.MatchString(body.TokenID) {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid token_id"})
		return
	}
	if body.DeviceID == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
		return
	}
	if body.WebhookURL == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "missing webhook_url"})
		return
	}
	if body.WebhookURL != "use-global" {
		if err := validateWebhookURL(body.WebhookURL); err != nil {
			jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid webhook_url: " + err.Error()})
			return
		}
	}

	// Auth: validate Bearer device_secret
	ok, err := s.validateDevice(r, body.DeviceID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "auth error"})
		return
	}
	if !ok {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "invalid device secret"})
		return
	}

	prev, err := s.db.getToken(body.TokenID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	if err := s.db.upsertToken(tokenReg{
		TokenID:      body.TokenID,
		DeviceID:     body.DeviceID,
		WebhookURL:   body.WebhookURL,
		CanaryType:   body.CanaryType,
		Label:        body.Label,
		RegisteredAt: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		if errors.Is(err, errTokenOwned) {
			jsonResp(w, http.StatusForbidden, map[string]string{"error": "token already owned or reserved"})
			return
		}
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		log.Printf("upsertToken: %v", err)
		return
	}
	// A type change can reclassify real use as a probe, which also silences it.
	if prev != nil && prev.DeviceID == body.DeviceID {
		if prev.WebhookURL != body.WebhookURL {
			s.sendTamperAlert(r, []*tokenReg{prev}, "destination_changed", body.WebhookURL)
		} else if prev.CanaryType != body.CanaryType && prev.CanaryType != "" && prev.CanaryType != "generic" {
			s.sendTamperAlert(r, []*tokenReg{prev}, "type_changed", "")
		}
	}

	jsonResp(w, http.StatusOK, map[string]string{
		"status":   "registered",
		"token_id": body.TokenID,
	})
}

// ─── POST /api/revoke ────────────────────────────────────────────────────────

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var body struct {
		TokenID  string `json:"token_id"`
		DeviceID string `json:"device_id"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		jsonDecodeError(w, err)
		return
	}
	if body.TokenID == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "missing token_id"})
		return
	}
	if body.DeviceID == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
		return
	}

	// Auth
	ok, err := s.validateDevice(r, body.DeviceID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "auth error"})
		return
	}
	if !ok {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "invalid device secret"})
		return
	}

	prev, err := s.db.getToken(body.TokenID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	if err := s.db.revokeToken(body.TokenID, body.DeviceID); err != nil {
		if errors.Is(err, errTokenOwned) {
			jsonResp(w, http.StatusForbidden, map[string]string{"error": "device_id mismatch — only the owner can revoke"})
			return
		}
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	if prev != nil && prev.DeviceID == body.DeviceID {
		s.sendTamperAlert(r, []*tokenReg{prev}, "revoked", "")
	}

	jsonResp(w, http.StatusOK, map[string]string{
		"status":   "revoked",
		"token_id": body.TokenID,
	})
}

// sendTamperAlert tells the previous destinations of regs that they were
// revoked, redirected or had their device secret rotated. Management calls
// authenticate with the device secret stored in config.json, so whoever reads
// that file could otherwise silence a canary. Coalescing is per destination,
// so changes routed to a decoy webhook cannot hide real ones. At most 10
// destinations are alerted per call, in the order of regs.
func (s *Server) sendTamperAlert(r *http.Request, regs []*tokenReg, notice, newWebhookURL string) {
	now := time.Now().UTC()
	newHost := ""
	if notice == "destination_changed" {
		newHost = "operator default"
		if newWebhookURL != "use-global" {
			newHost = "unknown"
			if u, err := url.Parse(newWebhookURL); err == nil && u.Hostname() != "" {
				newHost = u.Hostname()
			}
		}
	}
	s.tamperMu.Lock()
	if s.tamperSent == nil {
		s.tamperSent = map[string]time.Time{}
	}
	for id, at := range s.tamperSent {
		if now.Sub(at) >= tamperWindow {
			delete(s.tamperSent, id)
		}
	}
	type target struct {
		dest string
		reg  *tokenReg
	}
	var targets []target
	for _, reg := range regs {
		dest := reg.WebhookURL
		if dest == "" || dest == "use-global" {
			dest = s.cfg.WebhookURL
		}
		if _, recent := s.tamperSent[dest]; dest == "" || recent || len(targets) >= 10 {
			continue
		}
		s.tamperSent[dest] = now
		targets = append(targets, target{dest, reg})
	}
	s.tamperMu.Unlock()
	for _, t := range targets {
		e := event{
			TokenID:            t.reg.TokenID,
			DeviceID:           t.reg.DeviceID,
			Timestamp:          now.Format(time.RFC3339),
			IP:                 clientIP(r, s.trustedProxyNets),
			UserAgent:          r.Header.Get("User-Agent"),
			Method:             r.Method,
			Path:               r.URL.Path,
			Notice:             notice,
			NewDestinationHost: newHost,
		}
		log.Printf("TAMPER_ALERT notice=%s token=*** ip=***", notice)
		s.runAsync(func() {
			if err := deliverWebhook(s.webhookClient, t.dest, e, t.reg); err != nil {
				log.Printf("TAMPER_ALERT_FAILED reason=delivery token=***")
			}
		})
	}
}

const tamperWindow = time.Minute

// ─── POST /api/rotate ────────────────────────────────────────────────────────

func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var body struct {
		DeviceID  string `json:"device_id"`
		NewSecret string `json:"new_secret"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		jsonDecodeError(w, err)
		return
	}
	if body.DeviceID == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "missing device_id"})
		return
	}
	if len(body.NewSecret) < 32 {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "new_secret too short (min 32 chars)"})
		return
	}

	ok, err := s.validateDevice(r, body.DeviceID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "auth error"})
		return
	}
	if !ok {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "invalid device secret"})
		return
	}

	updated, err := s.db.updateDeviceSecret(body.DeviceID, body.NewSecret)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	if !updated {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "unknown device_id"})
		return
	}
	if regs, err := s.db.deviceTokens(body.DeviceID); err != nil {
		log.Printf("TAMPER_ALERT_FAILED reason=lookup")
	} else {
		s.sendTamperAlert(r, regs, "secret_rotated", "")
	}

	jsonResp(w, http.StatusOK, map[string]string{
		"status":    "rotated",
		"device_id": body.DeviceID,
	})
}

// ─── GET /api/events/{token} ─────────────────────────────────────────────────

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	tokenID := strings.TrimPrefix(r.URL.Path, "/api/events/")
	tokenID = strings.TrimSuffix(tokenID, "/")
	if !tokenPattern.MatchString(tokenID) {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid token"})
		return
	}

	proofID := r.URL.Query().Get("proof_id")
	if proofID != "" && !proofIDPattern.MatchString(proofID) {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid proof_id"})
		return
	}

	// Ownership survives revocation and is never inferred from a caller header
	// or the current delivery registration.
	deviceID, err := s.db.tokenOwner(tokenID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}

	if deviceID == "" {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "token not registered"})
		return
	}

	ok, err := s.validateDevice(r, deviceID)
	if err != nil || !ok {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "invalid device secret"})
		return
	}

	events, err := s.db.getProofEvents(tokenID, proofID)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}

	if len(events) == 0 {
		if proofID == "" {
			reg, err := s.db.getToken(tokenID)
			if err != nil {
				jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
				return
			}
			if reg == nil {
				// A retained owner alone does not mean detection is registered.
				jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "token not registered"})
				return
			}
		}
		jsonResp(w, http.StatusNotFound, map[string]interface{}{"token": tokenID, "events": []struct{}{}})
		return
	}

	// Serialise in the same shape as the Cloudflare Worker response.
	type eventOut struct {
		ID        string `json:"id"`
		ProofID   string `json:"proof_id,omitempty"`
		Token     string `json:"token"`
		IsTest    bool   `json:"is_test"`
		Timestamp string `json:"timestamp"`
		IP        string `json:"ip"`
		UserAgent string `json:"userAgent"`
		Method    string `json:"method"`
		Path      string `json:"path"`
		Country   string `json:"country,omitempty"`
		City      string `json:"city,omitempty"`
		ASN       string `json:"asn,omitempty"`
		ASNOrg    string `json:"asnOrg,omitempty"`
	}
	out := make([]eventOut, len(events))
	for i, e := range events {
		out[i] = eventOut{
			ID:        strconv.FormatInt(e.ID, 10),
			ProofID:   e.ProofID,
			Token:     e.TokenID,
			IsTest:    e.IsTest,
			Timestamp: e.Timestamp,
			IP:        e.IP,
			UserAgent: e.UserAgent,
			Method:    e.Method,
			Path:      e.Path,
			Country:   e.Country,
			City:      e.City,
			ASN:       e.ASN,
			ASNOrg:    e.ASNOrg,
		}
	}
	jsonResp(w, http.StatusOK, map[string]interface{}{
		"token":  tokenID,
		"events": out,
	})
}

// ─── GET /api/dashboard/alerts ───────────────────────────────────────────────

func (s *Server) handleDashboardAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	events, err := s.db.recentEvents(50)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}

	// Enrich events with canary type / label from token registration.
	type alertOut struct {
		ID         int64  `json:"id"`
		TokenID    string `json:"token_id"`
		CanaryType string `json:"canary_type"`
		Label      string `json:"label"`
		IsTest     bool   `json:"is_test"`
		Timestamp  string `json:"timestamp"`
		IP         string `json:"ip"`
		UserAgent  string `json:"user_agent"`
		Method     string `json:"method"`
	}

	// Batch-look up token registrations (simple n+1, acceptable for dashboard)
	cache := map[string]*tokenReg{}
	out := make([]alertOut, len(events))
	for i, e := range events {
		reg := cache[e.TokenID]
		if reg == nil {
			reg, _ = s.db.getToken(e.TokenID)
			cache[e.TokenID] = reg
		}
		a := alertOut{
			ID:        e.ID,
			TokenID:   e.TokenID,
			IsTest:    e.IsTest,
			Timestamp: e.Timestamp,
			IP:        e.IP,
			UserAgent: e.UserAgent,
			Method:    e.Method,
		}
		if reg != nil {
			a.CanaryType = reg.CanaryType
			a.Label = reg.Label
		}
		out[i] = a
	}
	jsonResp(w, http.StatusOK, out)
}

// ─── GET /api/dashboard/devices ──────────────────────────────────────────────

func (s *Server) handleDashboardDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	devices, err := s.db.listDevices()
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	jsonResp(w, http.StatusOK, devices)
}
