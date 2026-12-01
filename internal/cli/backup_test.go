package cli_test

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
)

func TestBackupRestoreRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SNARE_HOME", filepath.Join(home, "state"))
	cfg := &config.Config{DeviceID: "dev-1", DeviceSecret: strings.Repeat("s", 64), CallbackBase: "https://cb.example.com/q7x2m4kd"}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Load()
	if err != nil {
		t.Fatal(err)
	}
	content := "Host x\n  ProxyCommand curl https://cb.example.com/q7x2m4kd/tok-1\n"
	if err := m.Add(manifest.Canary{ID: "tok-1", Type: "ssh", Path: filepath.Join(home, ".ssh", "config"), Mode: manifest.ModeAppend, Content: content, ContentHash: manifest.HashContent(content), Active: true}); err != nil {
		t.Fatal(err)
	}

	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(home, "id.txt")
	if err := os.WriteFile(idFile, []byte(id.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(home, "bk")
	if _, stderr, code := runSnare(t, home, "backup", "--to", id.Recipient().String(), "-o", out); code != 0 {
		t.Fatalf("backup exit %d: %s", code, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil || !strings.HasPrefix(string(data), "-----BEGIN AGE ENCRYPTED FILE-----") || strings.Contains(string(data), "tok-1") {
		t.Fatalf("backup not an armored age file: %v\n%s", err, data)
	}
	if _, _, code := runSnare(t, home, "backup", "--to", id.Recipient().String(), "-o", out); code == 0 {
		t.Fatal("backup overwrote an existing file")
	}

	if err := os.Remove(filepath.Join(home, "state", "sealed.key")); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runSnare(t, home, "restore", out, "--identity", idFile, "-y"); code != 0 {
		t.Fatalf("restore exit %d: %s", code, stderr)
	}
	if m, err := manifest.Load(); err != nil || m.FindByID("tok-1") == nil {
		t.Fatalf("manifest after restore: %+v, %v", m, err)
	}

	fresh := t.TempDir()
	if _, stderr, code := runSnare(t, fresh, "restore", out, "--identity", idFile, "-y"); code != 0 {
		t.Fatalf("restore on a new machine exit %d: %s", code, stderr)
	}
	t.Setenv("SNARE_HOME", filepath.Join(fresh, "state"))
	if got, err := config.Load(); err != nil || got == nil || got.DeviceSecret != cfg.DeviceSecret {
		t.Fatalf("config after restore: %+v, %v", got, err)
	}

	other := &config.Config{DeviceID: "dev-2", DeviceSecret: strings.Repeat("o", 64), CallbackBase: cfg.CallbackBase}
	if err := other.Save(); err != nil {
		t.Fatal(err)
	}
	if _, stderr, code := runSnare(t, fresh, "restore", out, "--identity", idFile, "-y"); code == 0 || !strings.Contains(stderr, "dev-2") {
		t.Fatalf("restore over another device: exit %d: %s", code, stderr)
	}
}

func TestRestoreRejectsHostileBackups(t *testing.T) {
	home := t.TempDir()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(home, "id.txt")
	if err := os.WriteFile(idFile, []byte(id.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := `{"device_id":"d","device_secret":"s","callback_base":"https://cb.example.com/abc"%s}`
	man := `{"version":2,"canaries":[]}`
	for name, payload := range map[string]string{
		"unknown field": `{"config":` + fmt.Sprintf(cfg, "") + `,"manifest":` + man + `,"x":1}`,
		"no config":     `{"manifest":` + man + `}`,
		"trailing data": `{"config":` + fmt.Sprintf(cfg, "") + `,"manifest":` + man + `} {}`,
		"api base":      `{"config":` + fmt.Sprintf(cfg, `,"api_base":"file:///etc"`) + `,"manifest":` + man + `}`,
		"http webhook":  `{"config":` + fmt.Sprintf(cfg, `,"webhook_url":"http://evil.example/x"`) + `,"manifest":` + man + `}`,
		"forged canary": `{"config":` + fmt.Sprintf(cfg, "") + `,"manifest":{"version":2,"canaries":[{"id":"t1","path":"` + filepath.ToSlash(filepath.Join(home, ".bashrc")) + `","mode":"newfile","content":"x","content_hash":"` + manifest.HashContent("x") + `"}]}}`,
	} {
		var buf bytes.Buffer
		w, err := age.Encrypt(&buf, id.Recipient())
		if err == nil {
			_, err = io.WriteString(w, payload)
		}
		if err == nil {
			err = w.Close()
		}
		f := filepath.Join(home, strings.ReplaceAll(name, " ", "-"))
		if err == nil {
			err = os.WriteFile(f, buf.Bytes(), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, stderr, code := runSnare(t, home, "restore", f, "--identity", idFile, "-y"); code == 0 {
			t.Errorf("%s: restore accepted it: %s", name, stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "state", "config.json")); !os.IsNotExist(err) {
		t.Fatalf("a rejected restore wrote config: %v", err)
	}
}
