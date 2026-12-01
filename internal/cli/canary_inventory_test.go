package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/manifest"
)

func TestAllCanaryTypesMatchesImplementedInventory(t *testing.T) {
	want := []bait.Type{
		bait.TypeAWSProc,
		bait.TypeSSH,
		bait.TypeK8s,
		bait.TypeGit,
		bait.TypeNPM,
		bait.TypeAWS,
		bait.TypeGCP,
		bait.TypePyPIUpload,
		bait.TypeGitCreds,
		bait.TypeGitHistory,
		bait.TypeKeycloak,
	}

	if len(allCanaryTypes) != len(want) {
		t.Fatalf("allCanaryTypes has %d entries, want %d", len(allCanaryTypes), len(want))
	}
	if len(allSelectEntries) != len(want) {
		t.Fatalf("allSelectEntries has %d entries, want %d", len(allSelectEntries), len(want))
	}

	seen := map[bait.Type]bool{}
	for i, bt := range allCanaryTypes {
		if bt != want[i] {
			t.Fatalf("allCanaryTypes[%d] = %s, want %s", i, bt, want[i])
		}
		if allSelectEntries[i].t != bt {
			t.Fatalf("allSelectEntries[%d] = %s, want %s", i, allSelectEntries[i].t, bt)
		}
		if seen[bt] {
			t.Fatalf("duplicate canary type in allCanaryTypes: %s", bt)
		}
		seen[bt] = true
		if detectionProof[bt] == "" {
			t.Fatalf("supported canary %s has no proof classification", bt)
		}
	}
}

func TestReliabilityDetailsForPrecisionTypes(t *testing.T) {
	for _, bt := range []bait.Type{bait.TypeAWSProc, bait.TypeSSH, bait.TypeK8s, bait.TypeGit, bait.TypeNPM} {
		details := reliabilityDetailsFor(string(bt))
		if details.tier != "precision" {
			t.Fatalf("%s tier = %s, want precision", bt, details.tier)
		}
		if details.marker == "●" {
			t.Fatalf("%s marker should not reuse high-reliability marker", bt)
		}
		if details.description == "" {
			t.Fatalf("%s description is empty", bt)
		}
	}
}

func TestRetiredCanariesRemainKnownButUnsupported(t *testing.T) {
	for bt := range retiredCanaryTypes {
		if !isKnownCanaryType(string(bt)) {
			t.Errorf("retired type %s must remain recognizable for status and teardown", bt)
		}
		if isSupportedCanaryType(bt) {
			t.Errorf("retired type %s must not be plantable", bt)
		}
		if retiredCanaryTypes[bt] == "" {
			t.Errorf("retired type %s is missing an explanation", bt)
		}
	}
}

func TestNormalizeAutoLabel(t *testing.T) {
	for input, want := range map[string]string{
		"Agent_01.local": "agent-01-local",
		"--BUILD HOST--": "build-host",
		"":               "dev",
	} {
		if got := normalizeAutoLabel(input); got != want {
			t.Errorf("normalizeAutoLabel(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRetiredTypesShowMediumReliability(t *testing.T) {
	for bt := range retiredCanaryTypes {
		if got := reliability(string(bt)); got != "medium" {
			t.Errorf("%s reliability = %s, want medium", bt, got)
		}
	}
}

func TestLegacyDotenvWarnings(t *testing.T) {
	home := t.TempDir()
	active := []manifest.Canary{
		{Type: "openai", Path: filepath.Join(home, ".env")},
		{Type: "huggingface", Path: filepath.Join(home, ".env.hf")},
		{Type: "anthropic", Path: filepath.Join(home, ".env.local.bak")},
		{Type: "aws", Path: filepath.Join(home, ".env")},
		{Type: "generic", Path: filepath.Join(home, ".env.production")},
	}
	got := canaryWarnings(active)
	if len(got) != 3 || !strings.HasSuffix(got[0], "remove it: snare disarm --type openai") ||
		!strings.Contains(got[1], "huggingface") || !strings.HasSuffix(got[2], "remove it: snare disarm --type generic") {
		t.Fatalf("canaryWarnings = %v", got)
	}
}

func TestKeycloakExpiryWarning(t *testing.T) {
	fresh := manifest.Canary{ID: "a", Type: "keycloak", Path: "/k", PlantedAt: time.Now()}
	old := fresh
	old.PlantedAt = time.Now().Add(-bait.KeycloakLifetime + 7*24*time.Hour)
	if len(canaryWarnings([]manifest.Canary{fresh})) != 0 || len(canaryWarnings([]manifest.Canary{old})) != 1 {
		t.Fatal("keycloak expiry warning wrong")
	}
}
