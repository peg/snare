package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/peg/snare/internal/config"
)

func TestRotateDeviceSecretOnServerUsesOldSecret(t *testing.T) {
	const (
		oldSecret = "oldsecret000000000000000000000001"
		newSecret = "newsecret000000000000000000000001"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/rotate" {
			t.Fatalf("path = %s, want /api/rotate", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+oldSecret {
			t.Fatalf("Authorization = %q, want old secret", got)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body["new_secret"] != newSecret {
			t.Fatalf("new_secret = %q, want %q", body["new_secret"], newSecret)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"rotated"}`))
	}))
	defer srv.Close()

	cfg := &config.Config{
		DeviceID:     "dev-rotate-test",
		DeviceSecret: newSecret,
		CallbackBase: srv.URL + "/c",
	}

	resp, err := rotateDeviceSecretOnServer(cfg, oldSecret, newSecret)
	if err != nil {
		t.Fatalf("rotateDeviceSecretOnServer: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestFindCanaryURL(t *testing.T) {
	hosts := map[string]bool{"edge.example.net": true}
	hex := "0123456789abcdef0123456789abcdef"
	for content, want := range map[string]string{
		"x https://any.example/c/lab-" + hex + "/ssh y":            "https://any.example/c/lab-" + hex + "/ssh",
		"server: https://edge.example.net/k3vq7z2m/" + hex:         "https://edge.example.net/k3vq7z2m/" + hex,
		"https://www.gravatar.com/avatar/" + hex:                   "",
		"https://git.example/repo/commit/" + hex + "01234567":      "",
		"https://edge.example.net/k3vq7z2m/" + hex + "ff":          "",
		"https://edge.example.net/a-b/" + hex:                      "",
		"https://ci-bot:4e1243bd@edge.example.net/k3vq7z2m/" + hex: "https://ci-bot:4e1243bd@edge.example.net/k3vq7z2m/" + hex,
	} {
		if got := findCanaryURL(content, hosts); got != want {
			t.Fatalf("findCanaryURL(%q) = %q, want %q", content, got, want)
		}
	}
}
