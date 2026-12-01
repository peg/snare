package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/peg/snare/internal/autorun"
	"github.com/peg/snare/internal/state"
)

const autorunFile = "autorun.json"

type autorunBaseline struct {
	Version int               `json:"version"`
	Entries map[string]string `json:"entries"` // file + NUL + setting -> sha256 of its JSON
}

// scanAutorun compares agent and editor auto-run settings with the baseline
// saved by the first scan (or by --accept) and reports whether any are new or
// changed. Only hashes are stored, never the commands.
func scanAutorun(accept bool) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	configDir, _ := os.UserConfigDir()
	// scan creates no state; the baseline lives beside an existing manifest.
	dir, err := state.Dir()
	if err == nil {
		_, err = os.Stat(dir)
	}
	if err != nil {
		fmt.Println("Auto-run settings: not checked until `snare init` creates the state folder.")
		return false
	}
	current := autorun.Collect(home, configDir)
	path := filepath.Join(dir, autorunFile)

	var base autorunBaseline
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &base)
	}
	if accept || os.IsNotExist(err) {
		base = autorunBaseline{Version: 1, Entries: map[string]string{}}
		for _, e := range current {
			base.Entries[e.Key] = e.Hash
		}
		out, _ := json.MarshalIndent(base, "", "  ")
		if err := state.WriteFile(path, out); err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠  saving auto-run baseline: %v\n", err)
			return true
		}
		fmt.Printf("Auto-run settings: %d recorded as the baseline for later scans.\n", len(current))
		for i, e := range current {
			if i == 20 {
				fmt.Printf("  ... and %d more\n", len(current)-i)
				break
			}
			fmt.Printf("  %s: %s\n", e.File, e.Name)
		}
		return false
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "  ⚠  auto-run baseline unreadable (%v); run `snare scan --accept` to record a new one\n", err)
		return true
	}

	added, changed := autorun.Diff(base.Entries, current)
	if len(added)+len(changed) == 0 {
		fmt.Printf("Auto-run settings: %d unchanged since the baseline.\n", len(current))
		return false
	}
	fmt.Printf("Auto-run settings changed (%d new, %d changed):\n\n", len(added), len(changed))
	for _, group := range []struct {
		icon    string
		entries []autorun.Entry
	}{{"+", added}, {"~", changed}} {
		for _, e := range group.entries {
			fmt.Printf("  %s  %s\n     %s: %s\n\n", group.icon, e.File, e.Name, e.Summary)
		}
	}
	fmt.Println("  Agents and editors run these commands on their own. Malware that persists")
	fmt.Println("  through developer tools adds them. Check each one; if all are yours, run")
	fmt.Println("  `snare scan --accept` to record them.")
	return true
}
