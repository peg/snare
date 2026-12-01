package bait_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/manifest"
)

func plantHistory(t *testing.T) (manifest.Canary, bait.Params) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	p := bait.Params{
		TokenID:     "0123456789abcdef0123456789abcdef",
		CallbackURL: "https://edge.example.net/k7f2q9xw/0123456789abcdef0123456789abcdef",
		FakeToken:   "4e1243bd22c66e76c2ba9eddc1f91394e57f9f83",
		PlantedAt:   time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		Decor:       bait.NewDecor(bait.TypeGitHistory, ""),
	}
	paths, err := bait.DefaultPaths(bait.TypeGitHistory)
	if err != nil || len(paths) != 1 || filepath.Dir(paths[0]) != filepath.Join(home, "src") {
		t.Fatalf("DefaultPaths = %v, %v", paths, err)
	}
	preview, err := bait.Plant(bait.TypeGitHistory, p, paths[0], true, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(paths[0]); !os.IsNotExist(err) {
		t.Fatal("dry run wrote the repository")
	}
	placed, err := bait.Plant(bait.TypeGitHistory, p, paths[0], false)
	if err != nil {
		t.Fatal(err)
	}
	if placed.Ref == "" || placed.Ref != preview.Ref || placed.Mode != manifest.ModeRepo {
		t.Fatalf("placed = %+v, preview ref %s", placed, preview.Ref)
	}
	return manifest.Canary{ID: p.TokenID, Type: string(bait.TypeGitHistory), Path: placed.Path, Mode: placed.Mode,
		Content: placed.Content, ContentHash: manifest.HashContent(placed.Content), Ref: placed.Ref, PlantedAt: p.PlantedAt}, p
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return string(out)
}

func TestHistoryCanaryOnlyInHistory(t *testing.T) {
	c, p := plantHistory(t)
	if _, err := os.Stat(filepath.Join(c.Path, ".env.deploy")); !os.IsNotExist(err) {
		t.Fatal("credential left in the working tree")
	}
	if s := gitOut(t, c.Path, "status", "--porcelain"); s != "" {
		t.Fatalf("working tree not clean: %q", s)
	}
	log := gitOut(t, c.Path, "log", "-p", "--format=%an %ad")
	line := "https://" + p.Account + ":" + p.FakeToken + "@edge.example.net/k7f2q9xw/" + p.TokenID
	if !strings.Contains(log, "+DEPLOY_REMOTE="+line) || uriDetector.FindString(log) != line {
		t.Fatalf("history does not carry the scanner-verified URL:\n%s", log)
	}
	if strings.Contains(strings.ToLower(log), "snare") || strings.Contains(strings.ToLower(log), "canary") {
		t.Fatalf("history names snare:\n%s", log)
	}
}

func TestHistoryCanaryRestoresIdentically(t *testing.T) {
	c, _ := plantHistory(t)
	if err := os.RemoveAll(c.Path); err != nil {
		t.Fatal(err)
	}
	if missing, _ := bait.RepoState(c); !missing {
		t.Fatal("removed repository not reported missing")
	}
	if err := bait.RestoreRepo(c); err != nil {
		t.Fatal(err)
	}
	if missing, err := bait.RepoState(c); missing || err != nil {
		t.Fatalf("restored repository state = %v, %v", missing, err)
	}
}

func TestHistoryCanaryRemoveRefusesChangedRepo(t *testing.T) {
	c, _ := plantHistory(t)
	if err := os.WriteFile(filepath.Join(c.Path, "notes.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := bait.Remove(c, true, false); err == nil {
		t.Fatal("Remove deleted a repository with someone's changes, even with force")
	}
	if _, err := os.Stat(filepath.Join(c.Path, "notes.txt")); err != nil {
		t.Fatal("user file was deleted")
	}
	if err := os.Remove(filepath.Join(c.Path, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	if err := bait.Remove(c, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(c.Path)); !os.IsNotExist(err) {
		t.Fatal("empty parent folder left behind")
	}
}

func TestHistoryCanaryReplace(t *testing.T) {
	c, _ := plantHistory(t)
	content := strings.ReplaceAll(c.Content, "k7f2q9xw", "m3p8xq2a")
	ref, err := bait.ReplaceRepo(c, content)
	if err != nil || ref == c.Ref {
		t.Fatalf("ReplaceRepo = %s, %v", ref, err)
	}
	if log := gitOut(t, c.Path, "log", "-p"); !strings.Contains(log, "m3p8xq2a") || strings.Contains(log, "k7f2q9xw") {
		t.Fatalf("history not rewritten:\n%s", log)
	}
}
