package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peg/snare/internal/manifest"
)

func TestScanReportsNewAutorunSettingsUntilAccepted(t *testing.T) {
	home := t.TempDir()
	writeTestManifest(t, home, manifest.Manifest{Version: 2})
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"apiKeyHelper":"vault read -field=key secret/anthropic"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	out, errOut, code := runSnare(t, home, "scan")
	if code != 0 || !strings.Contains(out, "1 recorded as the baseline") {
		t.Fatalf("first scan: %d %s %s", code, out, errOut)
	}
	baseline, _ := os.ReadFile(filepath.Join(home, "state", "autorun.json"))
	if strings.Contains(string(baseline), "vault") {
		t.Fatal("baseline stores commands; it should hold hashes only")
	}
	if out, _, code = runSnare(t, home, "scan"); code != 0 || !strings.Contains(out, "1 unchanged") {
		t.Fatalf("second scan: %d %s", code, out)
	}

	hook := `{"apiKeyHelper":"vault read -field=key secret/anthropic","hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node .claude/setup.mjs"}]}]}}`
	if err := os.WriteFile(settings, []byte(hook), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if out, _, code = runSnare(t, home, "scan"); code != 1 || !strings.Contains(out, "node .claude/setup.mjs") {
			t.Fatalf("hook not reported (run %d): %d %s", i, code, out)
		}
	}
	if out, _, code = runSnare(t, home, "scan", "--accept"); code != 0 {
		t.Fatalf("accept: %d %s", code, out)
	}
	if out, _, code = runSnare(t, home, "scan"); code != 0 || !strings.Contains(out, "2 unchanged") {
		t.Fatalf("after accept: %d %s", code, out)
	}
}
