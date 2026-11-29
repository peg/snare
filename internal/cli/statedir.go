package cli

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peg/snare/internal/state"
)

// prepareStateDir picks where a first init keeps its state: --state-dir, a
// prompt on a terminal, or otherwise a random free name on first write.
func prepareStateDir(args []string) {
	want := flagValue(args, "--state-dir")
	cur, err := state.Dir()
	if err != nil {
		fatal(err)
	}
	if cur != "" {
		abs, _ := filepath.Abs(want)
		if curAbs, _ := filepath.Abs(cur); want != "" && abs != curAbs {
			fatal(fmt.Errorf("state already lives in %s", cur))
		}
		return
	}
	if want == "" {
		if fi, err := os.Stdin.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
			return
		}
		if want, err = promptStateDir(); err != nil {
			fatal(err)
		}
	}
	d, err := state.Select(want)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("  State folder: %s\n", d)
	if !state.Discoverable(d) {
		fmt.Printf("  Set SNARE_HOME=%s for every later snare command; snare finds only folders directly in its config directory.\n", d)
	}
}

func promptStateDir() (string, error) {
	root, names, def, err := state.Free()
	if err != nil {
		return "", err
	}
	fmt.Printf("\n  Choose a folder in %s for snare's local state:\n\n", root)
	for i, n := range names {
		mark := ""
		if i == def {
			mark = "  (default)"
		}
		fmt.Printf("    %d. %s%s\n", i+1, n, mark)
	}
	fmt.Printf("\n  Enter a number, another folder name, or a full path [%d]: ", def+1)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.TrimSpace(line)
	if n, err := strconv.Atoi(line); err == nil {
		if n < 1 || n > len(names) {
			return "", fmt.Errorf("choose a number from 1 to %d", len(names))
		}
		return filepath.Join(root, names[n-1]), nil
	}
	switch {
	case line == "":
		return filepath.Join(root, names[def]), nil
	case strings.HasPrefix(line, "~/") && len(line) > 2:
		home, err := os.UserHomeDir()
		return filepath.Join(home, line[2:]), err
	case filepath.IsAbs(line):
		return line, nil
	case strings.HasPrefix(line, ".") || strings.HasPrefix(line, "~") || strings.ContainsAny(line, `/\:`):
		return "", fmt.Errorf("invalid folder name %q", line)
	}
	return filepath.Join(root, line), nil
}
