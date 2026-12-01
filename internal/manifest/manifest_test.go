package manifest_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peg/snare/internal/manifest"
)

func tempManifest(t *testing.T) (*manifest.Manifest, string) {
	t.Helper()
	dir := t.TempDir()
	// Override home dir for this test
	t.Setenv("HOME", dir)
	t.Setenv("SNARE_HOME", filepath.Join(dir, "state"))
	m, err := manifest.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return m, dir
}

func sampleCanary(id string) manifest.Canary {
	return manifest.Canary{
		ID:          id,
		Type:        "aws",
		Path:        "/home/user/.aws/credentials",
		Mode:        manifest.ModeAppend,
		Content:     "[fake-profile]\nkey = value\n",
		ContentHash: manifest.HashContent("[fake-profile]\nkey = value\n"),
		PlantedAt:   time.Now(),
		Active:      true,
	}
}

func TestLoadEmpty(t *testing.T) {
	m, _ := tempManifest(t)
	if len(m.Active()) != 0 {
		t.Error("fresh manifest should have no active canaries")
	}
}

func TestAddAndActive(t *testing.T) {
	m, _ := tempManifest(t)

	c := sampleCanary("token-001")
	if err := m.Add(c); err != nil {
		t.Fatalf("Add: %v", err)
	}

	active := m.Active()
	if len(active) != 1 {
		t.Fatalf("expected 1 active canary, got %d", len(active))
	}
	if active[0].ID != "token-001" {
		t.Errorf("wrong ID: %s", active[0].ID)
	}
}

func TestFindByID(t *testing.T) {
	m, _ := tempManifest(t)
	m.Add(sampleCanary("aaa"))
	m.Add(sampleCanary("bbb"))

	if c := m.FindByID("aaa"); c == nil {
		t.Error("FindByID returned nil for existing ID")
	}
	if c := m.FindByID("zzz"); c != nil {
		t.Error("FindByID returned non-nil for missing ID")
	}
}

func TestDeactivate(t *testing.T) {
	m, _ := tempManifest(t)
	m.Add(sampleCanary("tok1"))

	if err := m.Deactivate("tok1", "teardown"); err != nil {
		t.Fatalf("Deactivate: %v", err)
	}

	if len(m.Active()) != 0 {
		t.Error("deactivated canary still showing as active")
	}

	c := m.FindByID("tok1")
	if c.InactiveReason != "teardown" {
		t.Errorf("wrong InactiveReason: %s", c.InactiveReason)
	}
	if c.InactiveAt == nil {
		t.Error("InactiveAt should be set after deactivation")
	}
}

func TestRemove(t *testing.T) {
	m, _ := tempManifest(t)
	m.Add(sampleCanary("remove-me"))
	m.Add(sampleCanary("keep-me"))

	if err := m.Remove("remove-me"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	if m.FindByID("remove-me") != nil {
		t.Error("removed canary still in manifest")
	}
	if m.FindByID("keep-me") == nil {
		t.Error("keep-me canary was incorrectly removed")
	}
}

func TestRemoveNotFound(t *testing.T) {
	m, _ := tempManifest(t)
	if err := m.Remove("nonexistent"); err == nil {
		t.Error("expected error removing nonexistent canary")
	}
}

func TestTransactionalPending(t *testing.T) {
	m, _ := tempManifest(t)

	c := sampleCanary("pending-tok")
	if err := m.AddPending(c); err != nil {
		t.Fatalf("AddPending: %v", err)
	}

	// Should not appear in Active()
	if len(m.Active()) != 0 {
		t.Error("pending canary should not be in Active()")
	}

	// Should appear in Pending()
	pending := m.Pending()
	if len(pending) != 1 || pending[0].ID != "pending-tok" {
		t.Errorf("expected 1 pending canary, got %v", pending)
	}

	// Activate it
	if err := m.Activate("pending-tok"); err != nil {
		t.Fatalf("Activate: %v", err)
	}

	if len(m.Active()) != 1 {
		t.Error("activated canary should be in Active()")
	}
	if len(m.Pending()) != 0 {
		t.Error("pending list should be empty after Activate()")
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	m, dir := tempManifest(t)

	c := sampleCanary("persist-me")
	m.Add(c)

	// Reload from disk
	m2, err := manifest.Load()
	if err != nil {
		t.Fatalf("Load after Save: %v", err)
	}

	loaded := m2.FindByID("persist-me")
	if loaded == nil {
		t.Fatal("canary not found after reload")
	}
	if loaded.ContentHash != c.ContentHash {
		t.Errorf("ContentHash mismatch after reload")
	}
	if loaded.Content != c.Content {
		t.Errorf("Content mismatch after reload")
	}

	for _, name := range []string{"sealed", "sealed.key"} {
		info, err := os.Stat(filepath.Join(dir, "state", name))
		if err != nil {
			t.Fatalf("%s not found: %v", name, err)
		}
		if info.Mode() != 0600 {
			t.Errorf("%s permissions: want 0600, got %o", name, info.Mode())
		}
	}
	sealed, _ := os.ReadFile(filepath.Join(dir, "state", "sealed"))
	if bytes.Contains(sealed, []byte(c.Path)) || bytes.Contains(sealed, []byte("fake-profile")) {
		t.Error("manifest is readable on disk")
	}
}

func TestMigratesPlaintextManifest(t *testing.T) {
	_, dir := tempManifest(t)
	state := filepath.Join(dir, "state")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{Version: 2, Canaries: []manifest.Canary{sampleCanary("old-1")}}
	enc := &manifest.Manifest{Version: 2, Canaries: []manifest.Canary{sampleCanary("new-1")}}
	if err := enc.Save(); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(state, "manifest.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := manifest.Load()
	if err != nil || got.FindByID("old-1") == nil || got.FindByID("new-1") == nil {
		t.Fatalf("Load = %+v, %v; want both canaries", got, err)
	}
	if left, _ := os.ReadFile(filepath.Join(state, "manifest.json")); string(left) != `{"version":3,"canaries":[]}` {
		t.Errorf("manifest.json = %q, want the tombstone", left)
	}
	if again, err := manifest.Load(); err != nil || len(again.Canaries) != 2 {
		t.Fatalf("reload = %+v, %v", again, err)
	}
}

func TestLoadRejectsWrongKey(t *testing.T) {
	m, dir := tempManifest(t)
	m.Add(sampleCanary("k"))
	key := filepath.Join(dir, "state", "sealed.key")
	if err := os.WriteFile(key, bytes.Repeat([]byte{1}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.Load(); err == nil {
		t.Fatal("Load with the wrong key succeeded")
	}
	os.Remove(key)
	if _, err := manifest.Load(); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("Load without key = %v, want missing key error", err)
	}
}

func TestAtomicWrite(t *testing.T) {
	m, dir := tempManifest(t)
	m.Add(sampleCanary("atomic-test"))

	// No .tmp file should remain after Save
	if tmps, _ := filepath.Glob(filepath.Join(dir, "state", "*.tmp")); len(tmps) > 0 {
		t.Errorf("temp files left after atomic save: %v", tmps)
	}
}

func TestHashContent(t *testing.T) {
	h1 := manifest.HashContent("hello world")
	h2 := manifest.HashContent("hello world")
	h3 := manifest.HashContent("different")

	if h1 != h2 {
		t.Error("same content should produce same hash")
	}
	if h1 == h3 {
		t.Error("different content should produce different hash")
	}
	if len(h1) != 64 {
		t.Errorf("SHA-256 hex should be 64 chars, got %d", len(h1))
	}
}

func TestMultipleActiveCanaries(t *testing.T) {
	m, _ := tempManifest(t)

	for i := 0; i < 5; i++ {
		m.Add(sampleCanary(fmt.Sprintf("tok-%d", i)))
	}

	if len(m.Active()) != 5 {
		t.Errorf("expected 5 active canaries, got %d", len(m.Active()))
	}

	m.Deactivate("tok-2", "teardown")

	if len(m.Active()) != 4 {
		t.Errorf("expected 4 active after deactivation, got %d", len(m.Active()))
	}
}

func TestConcurrentFirstSavesShareOneKey(t *testing.T) {
	for range 20 {
		tempManifest(t)
		errs := make(chan error, 8)
		for range 8 {
			go func() { errs <- (&manifest.Manifest{Version: 2}).Save() }()
		}
		for range 8 {
			if err := <-errs; err != nil {
				t.Fatalf("Save: %v", err)
			}
		}
		if _, err := manifest.Load(); err != nil {
			t.Fatalf("Load: %v", err)
		}
	}
}

func restorable(t *testing.T, dir string) manifest.Canary {
	c := sampleCanary("token-001")
	c.Path = filepath.Join(dir, ".aws", "credentials")
	c.Content = "endpoint_url = https://cb.example.com/p/token-001\n"
	c.ContentHash = manifest.HashContent(c.Content)
	return c
}

func TestRestoreReplacesManifestWithLostKey(t *testing.T) {
	m, dir := tempManifest(t)
	c := restorable(t, dir)
	if err := m.Add(c); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	backup, err := manifest.ParseBackup(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "state", "sealed.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.Load(); !errors.Is(err, manifest.ErrUnreadable) {
		t.Fatalf("Load without key = %v, want ErrUnreadable", err)
	}
	for want := 1; want >= 0; want-- {
		if n, err := manifest.Restore(backup); err != nil || n != want {
			t.Fatalf("Restore = %d, %v; want %d", n, err, want)
		}
	}
	got, err := manifest.Load()
	if err != nil || len(got.Canaries) != 1 || got.Canaries[0].ID != c.ID {
		t.Fatalf("after restore Load = %+v, %v", got, err)
	}
}

func TestParseBackupRejectsForgedCanaries(t *testing.T) {
	dir := t.TempDir()
	good := restorable(t, dir)
	for name, mutate := range map[string]func(*manifest.Canary){
		"no id":         func(c *manifest.Canary) { c.ID = "" },
		"relative path": func(c *manifest.Canary) { c.Path = "relative/path" },
		"bad mode":      func(c *manifest.Canary) { c.Mode = "rewrite" },
		"hash mismatch": func(c *manifest.Canary) { c.Content += "x" },
		"no token":      func(c *manifest.Canary) { c.Content = "x"; c.ContentHash = manifest.HashContent("x") },
	} {
		c := good
		mutate(&c)
		data, _ := json.Marshal(manifest.Manifest{Version: 2, Canaries: []manifest.Canary{c}})
		if _, err := manifest.ParseBackup(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := manifest.ParseBackup([]byte(`{"version":99,"canaries":[]}`)); err == nil {
		t.Error("newer version accepted")
	}
}
