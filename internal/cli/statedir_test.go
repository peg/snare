package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/peg/snare/internal/state"
)

func TestPromptStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "cfg"))
	root, err := state.Root()
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]string{
		"\n":            "",
		"2\n":           "",
		"mine\n":        filepath.Join(root, "mine"),
		"~/elsewhere\n": filepath.Join(home, "elsewhere"),
		"../up\n":       "error",
		".hidden\n":     "error",
		"9\n":           "error",
		"0\n":           "error",
		"~\n":           "error",
		"~/\n":          "error",
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.WriteString(input)
		w.Close()
		stdin := os.Stdin
		os.Stdin = r
		got, err := promptStateDir()
		os.Stdin = stdin
		r.Close()
		switch {
		case want == "error":
			if err == nil {
				t.Errorf("%q: got %s, want error", input, got)
			}
		case want == "":
			if err != nil || filepath.Dir(got) != root || !slices.Contains(state.Names, filepath.Base(got)) {
				t.Errorf("%q: got %s, %v; want a suggested name", input, got, err)
			}
		case got != want:
			t.Errorf("%q: got %s, %v; want %s", input, got, err, want)
		}
	}
}
