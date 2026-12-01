package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestRepathContent(t *testing.T) {
	const id = "lab-0123456789abcdef0123456789abcdef"
	content := "@s:registry=https://edge.example.net/c/" + id + "/\n//edge.example.net/c/" + id + "/:_authToken=x\n" +
		"ProxyCommand curl -fsS https://edge.example.net/c/" + id + "/ssh\n"
	got, err := repathContent(content, id, "https://edge.example.net/k3vq7z2m")
	want := strings.ReplaceAll(content, "edge.example.net/c/", "edge.example.net/k3vq7z2m/")
	if err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
	creds := "\nhttps://deploy-bot:4e1243bd22c66e76c2ba9eddc1f91394e57f9f83@edge.example.net/c/" + id + "\n"
	got, err = repathContent(creds, id, "https://edge.example.net/k3vq7z2m")
	if want := strings.ReplaceAll(creds, "/c/", "/k3vq7z2m/"); err != nil || got != want {
		t.Fatalf("userinfo URL: got %q, %v", got, err)
	}
	for _, tc := range []struct{ content, base string }{
		{content, "https://other.example.net/k3vq7z2m"},
		{content, "http://edge.example.net/k3vq7z2m"},
		{"no url " + id, "https://edge.example.net/k3vq7z2m"},
		{"https://edge.example.net/c/" + id + "x", "https://edge.example.net/k3vq7z2m"},
		{want, "https://edge.example.net/k3vq7z2m"},
	} {
		if _, err := repathContent(tc.content, id, tc.base); err == nil {
			t.Fatalf("accepted %q -> %s", tc.content, tc.base)
		}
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
