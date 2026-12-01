package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/peg/snare/internal/autorun"
	"github.com/peg/snare/internal/state"
)

const autorunFile = "scan.json"

type autorunBaseline struct {
	Version int                 `json:"version"`
	Entries map[string][]string `json:"entries"` // file + NUL + setting -> accepted sha256 of its JSON
}

// scanAutorun compares agent and editor auto-run settings with the baseline
// saved by the first scan (or extended by --accept) and reports whether any
// are new or changed. Only hashes are stored, never the commands.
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
		return accept
	}
	current := autorun.Collect(home, configDir)
	path := filepath.Join(dir, autorunFile)

	base, err := loadAutorunBaseline(path)
	first := os.IsNotExist(err)
	if err != nil && !first {
		fmt.Fprintf(os.Stderr, "  ⚠  auto-run baseline unreadable (%v); run `snare scan --accept` to record a new one\n", err)
		if !accept {
			return true
		}
	}
	if accept || first {
		if base.Entries == nil {
			base = autorunBaseline{Version: 1, Entries: map[string][]string{}}
		}
		for _, e := range current {
			if !slices.Contains(base.Entries[e.Key], e.Hash) {
				base.Entries[e.Key] = append(base.Entries[e.Key], e.Hash)
			}
		}
		out, _ := json.MarshalIndent(base, "", "  ")
		if err := state.WriteFile(path, out); err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠  saving auto-run baseline: %v\n", err)
			return true
		}
		fmt.Printf("Auto-run settings: %d recorded as trusted.\n", len(current))
		if first {
			printAutorun(current, "")
		}
		return false
	}

	added, changed := autorun.Diff(base.Entries, current)
	if len(added)+len(changed) == 0 {
		fmt.Printf("Auto-run settings: %d unchanged since the baseline.\n", len(current))
		return false
	}
	fmt.Printf("Auto-run settings changed (%d new, %d changed):\n\n", len(added), len(changed))
	printAutorun(added, "+")
	printAutorun(changed, "~")
	fmt.Println("  Agents and editors run these commands on their own, and malware that")
	fmt.Println("  persists through developer tools commonly adds entries like these. Check")
	fmt.Println("  each one; if all are yours, run `snare scan --accept` to trust them.")
	return true
}

const maxListed = 50

func printAutorun(entries []autorun.Entry, icon string) {
	for i, e := range entries {
		if i == maxListed {
			fmt.Printf("  ... and %d more\n", len(entries)-i)
			return
		}
		if icon == "" {
			fmt.Printf("  %s: %s\n", autorun.Printable(e.File), autorun.Printable(e.Name))
			continue
		}
		fmt.Printf("  %s  %s\n     %s: %s\n\n", icon, autorun.Printable(e.File), autorun.Printable(e.Name), autorun.Printable(e.Summary))
	}
}

func loadAutorunBaseline(path string) (autorunBaseline, error) {
	var base autorunBaseline
	fi, err := os.Lstat(path)
	if err != nil {
		return base, err
	}
	if !fi.Mode().IsRegular() {
		return base, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return base, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<20))
	if err == nil {
		err = json.Unmarshal(data, &base)
	}
	if err == nil && base.Version != 1 {
		err = fmt.Errorf("unknown baseline version %d", base.Version)
	}
	if err != nil {
		return autorunBaseline{}, err
	}
	return base, nil
}
