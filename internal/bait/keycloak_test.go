package bait_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/manifest"
)

func TestKeycloakTokenVerifiesAgainstPublishedKey(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	server := "https://edge.example.net/k3j9x2/" + id
	planted := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	p := bait.Params{TokenID: id, CallbackURL: server, PlantedAt: planted}
	path := filepath.Join(t.TempDir(), ".keycloak", "kcadm.config")
	placed, err := bait.Plant(bait.TypeKeycloak, p, path, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if placed.Content != bait.KeycloakConfig(server, id, planted) {
		t.Fatal("render is not reproducible")
	}

	var cfg struct {
		ServerURL string `json:"serverUrl"`
		Realm     string `json:"realm"`
		Endpoints map[string]map[string]struct {
			ClientID     string `json:"clientId"`
			Token        string `json:"token"`
			RefreshToken string `json:"refreshToken"`
			ExpiresAt    int64  `json:"expiresAt"`
		} `json:"endpoints"`
	}
	disk, _ := os.ReadFile(path)
	if err := json.Unmarshal(disk, &cfg); err != nil {
		t.Fatal(err)
	}
	session := cfg.Endpoints[server]["master"]
	if cfg.ServerURL != server || cfg.Realm != "master" || session.ClientID != "admin-cli" {
		t.Fatalf("config = %+v", cfg)
	}

	parts := strings.Split(session.Token, ".")
	var header struct{ Alg, Kid string }
	var claims struct {
		Iss      string
		Exp, Iat int64
	}
	decode := func(s string, v any) {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || json.Unmarshal(b, v) != nil {
			t.Fatalf("bad segment %q", s)
		}
	}
	decode(parts[0], &header)
	decode(parts[1], &claims)
	_, x, kid := bait.KeycloakKey(id)
	pub, _ := base64.RawURLEncoding.DecodeString(x)
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if header.Alg != "EdDSA" || header.Kid != kid || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatalf("token does not verify with the published key: %+v", header)
	}
	now := time.Now().Unix()
	if claims.Iss != server+"/realms/master" || claims.Iat > now || claims.Exp < now+300*24*3600 || session.ExpiresAt != claims.Exp*1000 {
		t.Fatalf("claims = %+v, expiresAt %d", claims, session.ExpiresAt)
	}
	if strings.HasPrefix(session.RefreshToken, "eyJhbGciOiJFZERTQSI") {
		t.Fatal("refresh token would be a second scanner hit")
	}
	for _, word := range []string{"snare", "canary"} {
		if strings.Contains(strings.ToLower(string(disk)), word) {
			t.Fatalf("planted file mentions %q", word)
		}
	}

	if _, err := bait.Plant(bait.TypeKeycloak, p, path, true, true); err == nil {
		t.Fatal("planted over an existing kcadm.config")
	}
	c := manifest.Canary{ID: id, Type: string(bait.TypeKeycloak), Path: path, Mode: placed.Mode, Content: placed.Content, ContentHash: manifest.HashContent(placed.Content), Active: true}
	if err := bait.Remove(c, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("teardown left kcadm.config behind")
	}
}
