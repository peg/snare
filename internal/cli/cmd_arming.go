package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
)

// cmdArm is the one-command setup: init + plant all + test.
// This is the happy path for new machines.
// precisionTypes are the highest-signal canaries: near-zero false positives,
// fire only on active credential use or resolution. For environments where
// you want maximum signal-to-noise ratio.
var precisionTypes = []bait.Type{
	bait.TypeAWSProc, // fires at credential resolution — before any API call
	bait.TypeSSH,     // fires on SSH connection attempt via ProxyCommand
	bait.TypeK8s,     // fires on any kubectl/SDK call to fake cluster
	bait.TypeGit,     // fires on fake-host clone/ls-remote via URL rewrite
	bait.TypeNPM,     // fires only for packages under the planted fake scope
}

// selectEntry describes one row in the --select TUI.
type selectEntry struct {
	t    bait.Type
	tier string // "precision", "high", "high-noisy", "medium", "low"
	path string // short description of where it plants
}

// allSelectEntries is the canonical ordered list for --select mode.
var allSelectEntries = []selectEntry{
	// Precision: real-client tested, narrowly scoped, near-zero false positives.
	{bait.TypeAWSProc, "precision", "~/.aws/config (credential_process)"},
	{bait.TypeSSH, "precision", "~/.ssh/config (ProxyCommand)"},
	{bait.TypeK8s, "precision", "~/.kube/<name>.yaml (API server URL)"},
	{bait.TypeGit, "precision", "~/.gitconfig (scoped URL rewrite)"},
	{bait.TypeNPM, "precision", "~/.npmrc (scoped registry)"},
	// High: fires on active use, agent must find+use the credential
	{bait.TypeAWS, "high", "~/.aws/config (endpoint_url)"},
	{bait.TypeGCP, "high", "~/.config/gcloud/sa-*.json (token_uri)"},
	{bait.TypePyPIUpload, "high", "~/.pypirc (named upload repository)"},
	// High-noisy: strong trigger, but global package config may fire during normal work
	{bait.TypePyPI, "high-noisy", "~/.config/pip/pip.conf (extra-index-url) ⚠ side effect, deprecated"},
	// Medium: dotenv-dependent, DNS-dependent, or needs explicit credential scanning
	{bait.TypeMCP, "medium", "~/.cursor/mcp.json.bak (inert config)"},
	{bait.TypeTerraform, "medium", "~/.terraformrc (network_mirror), deprecated"},
	// Low: inert dotenv backups that fire only if something loads them explicitly
	{bait.TypeOpenAI, "low", "~/.env.bak (inert backup, OPENAI_BASE_URL), deprecated"},
	{bait.TypeAnthropic, "low", "~/.env.local.bak (inert backup, ANTHROPIC_BASE_URL), deprecated"},
	{bait.TypeHuggingFace, "low", "~/.env.hf.bak (inert backup, HF_INFERENCE_ENDPOINT), deprecated"},
}

// runSelectTUI shows an interactive checklist and returns the chosen types.
// Precision types are pre-checked. Space toggles, Enter confirms, q/Ctrl-C aborts.
func runSelectTUI() ([]bait.Type, error) {
	// Check for TTY — can't run interactive mode without one
	fi, err := os.Stdin.Stat()
	if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
		return nil, fmt.Errorf("--select requires an interactive terminal")
	}

	// Build checked state: precision = on by default
	checked := make([]bool, len(allSelectEntries))
	for i, e := range allSelectEntries {
		checked[i] = e.tier == "precision"
	}

	cursor := 0
	tierColors := map[string]string{
		"precision":  "\033[33m", // amber
		"high":       "\033[32m", // green
		"high-noisy": "\033[35m", // magenta
		"medium":     "\033[36m", // cyan
		"low":        "\033[90m", // grey
	}
	reset := "\033[0m"
	bold := "\033[1m"
	dim := "\033[2m"

	// Put terminal in raw mode
	oldState, err := makeRaw(int(os.Stdin.Fd()))
	if err != nil {
		return nil, fmt.Errorf("setting raw mode: %w", err)
	}
	defer restoreTerminal(int(os.Stdin.Fd()), oldState)

	clearLines := func(n int) {
		for i := 0; i < n; i++ {
			fmt.Print("\033[A\033[2K") // up one line, clear it
		}
	}

	render := func() {
		fmt.Println()
		fmt.Printf("  %sSelect canaries to arm%s  %sSpace toggle · Enter confirm · q abort%s\n\n",
			bold, reset, dim, reset)
		lastTier := ""
		for i, e := range allSelectEntries {
			if e.tier != lastTier {
				lastTier = e.tier
				color := tierColors[e.tier]
				fmt.Printf("  %s%s%s\n", color, strings.ToUpper(e.tier), reset)
			}
			check := "○"
			if checked[i] {
				check = "✓"
			}
			pointer := "  "
			if i == cursor {
				pointer = "\033[7m→\033[27m "
			}
			fmt.Printf("  %s %s %-12s  %s%s%s\n",
				pointer, check, e.t, dim, e.path, reset)
		}
		fmt.Println()
	}

	// Count lines rendered so we can redraw in-place
	// header(3) + tier headers + entries + footer(1)
	countLines := func() int {
		tiers := map[string]bool{}
		for _, e := range allSelectEntries {
			tiers[e.tier] = true
		}
		return 3 + len(tiers) + len(allSelectEntries) + 1
	}

	render()
	buf := make([]byte, 4)

	for {
		n, err := os.Stdin.Read(buf)
		if err != nil {
			break
		}
		b := buf[:n]

		clearLines(countLines())

		switch {
		case n == 1 && b[0] == ' ':
			checked[cursor] = !checked[cursor]
		case n == 1 && (b[0] == '\r' || b[0] == '\n'):
			// confirm
			restoreTerminal(int(os.Stdin.Fd()), oldState)
			fmt.Println()
			var selected []bait.Type
			for i, e := range allSelectEntries {
				if checked[i] {
					selected = append(selected, e.t)
				}
			}
			if len(selected) == 0 {
				return nil, fmt.Errorf("no canaries selected")
			}
			return selected, nil
		case n == 1 && (b[0] == 'q' || b[0] == 3): // q or Ctrl-C
			restoreTerminal(int(os.Stdin.Fd()), oldState)
			fmt.Println()
			return nil, fmt.Errorf("aborted")
		case n == 3 && b[0] == 27 && b[1] == '[' && b[2] == 'A': // up arrow
			if cursor > 0 {
				cursor--
			}
		case n == 3 && b[0] == 27 && b[1] == '[' && b[2] == 'B': // down arrow
			if cursor < len(allSelectEntries)-1 {
				cursor++
			}
		case n == 1 && b[0] == 'j': // vim down
			if cursor < len(allSelectEntries)-1 {
				cursor++
			}
		case n == 1 && b[0] == 'k': // vim up
			if cursor > 0 {
				cursor--
			}
		case n == 1 && b[0] == 'a': // select all
			for i := range checked {
				checked[i] = true
			}
		case n == 1 && b[0] == 'n': // select none
			for i := range checked {
				checked[i] = false
			}
		case n == 1 && b[0] == 'p': // select precision only
			for i, e := range allSelectEntries {
				checked[i] = e.tier == "precision"
			}
		}

		render()
	}

	return nil, fmt.Errorf("interrupted")
}

func cmdArm(args []string) {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(`snare arm — initialize snare and plant canaries (precision mode by default)

Usage:
  snare arm [flags]

By default, snare arm plants only the highest-signal canaries (awsproc, ssh, k8s, git, npm).
These fire only on active credential use — near-zero false-positive risk.
Running AI agents on this machine? Precision mode stays quiet during normal work
unless a planted fake profile, host, cluster, repository, or package scope is actively used.
Use --all to arm every non-deprecated canary type, or --select to pick interactively.

Flags:
  --webhook <url>    webhook URL (Discord, Slack, Telegram, or custom JSON endpoint)
                     also: SNARE_WEBHOOK env var, which keeps it out of process lists
  --label <name>     name your canary (e.g. prod-admin-legacy-2024) — defaults to hostname
  --all              plant all canary types except deprecated ones
  --select           interactive checklist to pick which canaries to arm
  --dry-run          show what would be planted without writing anything
  --state-dir <path> folder for local state on first arm (default: ask, or a random bland name)
  --help             show this help

Examples:
  snare arm --webhook https://discord.com/api/webhooks/...
  snare arm --webhook https://hooks.slack.com/... --label prod-admin-legacy-2024
  snare arm --all --webhook <url>
  snare arm --select --webhook <url>

Unattended runs (no terminal on stdin) never prompt, and exit non-zero if any
canary fails to plant, register or pass the test alert. Re-runs plant missing
types, restore deleted canary files with the same token, and send a test alert
only when something new was planted or the webhook changed.

Naming tip:
  Use --label to make canaries look like real dormant infrastructure credentials.
  A name like "prod-admin-legacy-2024" looks plausible to a compromised agent
  and is something you'd never invoke yourself — maximizing signal quality.
`)
		return
	}

	webhookURL := flagValue(args, "--webhook")
	if webhookURL == "" {
		webhookURL = strings.TrimSpace(os.Getenv("SNARE_WEBHOOK"))
	}
	label := flagValue(args, "--label")
	dryRun := hasFlag(args, "--dry-run")
	armAll := hasFlag(args, "--all")
	armSelect := hasFlag(args, "--select")

	if label == "" {
		if h, err := os.Hostname(); err == nil {
			label = normalizeAutoLabel(h)
		} else {
			label = "dev"
		}
	}

	// Step 1: Initialize (or reuse existing config)
	// Dry-run skips config writes entirely
	cfg, err := config.Load()
	if err != nil {
		fatal(err)
	}
	webhookChanged := false

	if dryRun {
		if cfg == nil {
			fmt.Println("  [dry-run] would initialize config")
			// Create a temporary in-memory config for dry-run rendering
			base, err := config.WithRandomPath("https://callback.invalid")
			if err != nil {
				fatal(err)
			}
			cfg = &config.Config{
				DeviceID:     "dry-run",
				CallbackBase: base,
				WebhookURL:   webhookURL,
			}
		} else {
			fmt.Printf("  ✓ already initialized (device: %s)\n", cfg.DeviceID)
		}
	} else if cfg == nil {
		interactive := stdinIsTerminal()
		if webhookURL == "" && !interactive && os.Getenv("SNARE_CALLBACK_BASE") == "" {
			fatal(fmt.Errorf("no terminal and no webhook: set --webhook or SNARE_WEBHOOK, or SNARE_CALLBACK_BASE for a receiver with a default destination"))
		}
		prepareStateDir(args)
		if webhookURL == "" && interactive {
			// Try interactive init
			fmt.Println()
			guidedInit(false, true)
			// Reload config after guided init
			cfg, err = config.Load()
			if err != nil || cfg == nil {
				fatal(fmt.Errorf("init failed — run `snare init` manually"))
			}
		} else {
			cfg, err = config.Init("", webhookURL, false)
			if err != nil {
				fatal(err)
			}
			fmt.Printf("  ✓ initialized (device: %s)\n", cfg.DeviceID)
			if webhookURL == "" {
				fmt.Println("  ⚠  no webhook set, so alerts only reach the receiver's default destination, if any.")
			}
		}
	} else {
		if webhookURL != "" && webhookURL != cfg.WebhookURL {
			// Saved after existing canaries move to it, so a failed move is
			// retried on the next run.
			webhookChanged = true
			cfg.WebhookURL = webhookURL
		}
		fmt.Printf("  ✓ already initialized (device: %s)\n", cfg.DeviceID)
		if cfg.WebhookURL == "" {
			fmt.Println("  ⚠  no webhook set, so alerts only reach the receiver's default destination, if any.")
			fmt.Println("     Add yours with `snare config set webhook <url>`.")
		}
	}

	// Step 2: Plant selected canaries
	m, err := manifest.Load()
	if err != nil {
		fatal(err)
	}

	fmt.Println()
	fmt.Println("  Planting canaries...")

	armTypes := precisionTypes
	armMode := "precision"
	switch {
	case armSelect:
		selected, err := runSelectTUI()
		if err != nil {
			fatal(err)
		}
		armTypes = selected
		names := make([]string, len(selected))
		for i, t := range selected {
			names[i] = string(t)
		}
		armMode = "custom"
		fmt.Printf("  Custom mode: planting %s\n", strings.Join(names, ", "))
	case armAll:
		armTypes = defaultAllCanaryTypes()
		armMode = "full"
		fmt.Printf("  Full mode: planting all %d non-deprecated canary types\n", len(armTypes))
	default:
		fmt.Println("  Precision mode: planting active-use canaries only (awsproc, ssh, k8s, git, npm)")
		fmt.Println("  These stay quiet unless a planted fake target is explicitly used.")
	}

	planted := 0
	skipped := 0
	failed := 0
	unregistered := 0
	moveFailed := 0
	for _, bt := range armTypes {
		warnIfDeprecated(bt)
		params, err := buildParams(bt, label, cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "    ✗ %s: %v\n", bt, err)
			failed++
			continue
		}

		paths, err := bait.DefaultPaths(bt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "    ✗ %s: %v\n", bt, err)
			failed++
			continue
		}

		for _, path := range paths {
			if dryRun {
				fmt.Printf("    [dry-run] %s → %s\n", bt, path)
				planted++
				continue
			}

			// Some types pick a fresh filename when the previous one exists,
			// so a re-run matches on type alone to stay idempotent.
			var armed *manifest.Canary
			for _, c := range m.Active() {
				if c.Type == string(bt) {
					armed = &c
					break
				}
			}
			if armed != nil {
				state := "already armed"
				// Restoring the same bytes keeps the token, so a copy taken
				// before the file vanished still alerts.
				if _, err := os.Stat(armed.Path); os.IsNotExist(err) {
					if err := restoreCanary(*armed); err != nil {
						fmt.Fprintf(os.Stderr, "    ✗ %-12s restore: %v\n", bt, err)
						failed++
						continue
					}
					state = "restored"
				}
				if webhookChanged {
					if err := registerToken(cfg, armed.ID, armed.Type, armed.Label); err != nil {
						fmt.Fprintf(os.Stderr, "    ⚠  %-12s webhook update failed: %v\n", bt, err)
						moveFailed++
					}
				}
				fmt.Printf("    ○ %-12s %s (%s)\n", bt, armed.Path, state)
				if state == "restored" {
					planted++
				} else {
					skipped++
				}
				continue
			}

			// Silent pre-render
			preview, err := bait.Plant(bt, params, path, true, true)
			if err != nil {
				fmt.Fprintf(os.Stderr, "    ✗ %-12s %v\n", bt, err)
				failed++
				continue
			}

			// Write manifest
			c := manifest.Canary{
				ID:          params.TokenID,
				Type:        string(bt),
				Label:       label,
				Path:        preview.Path,
				Mode:        preview.Mode,
				Content:     preview.Content,
				ContentHash: manifest.HashContent(preview.Content),
				PlantedAt:   time.Now(),
			}
			if err := m.AddPending(c); err != nil {
				fmt.Fprintf(os.Stderr, "    ✗ %-12s manifest: %v\n", bt, err)
				failed++
				continue
			}

			// Write bait
			if _, err := bait.Plant(bt, params, path, false); err != nil {
				_ = m.Deactivate(params.TokenID, "plant-failed")
				fmt.Fprintf(os.Stderr, "    ✗ %-12s %v\n", bt, err)
				failed++
				continue
			}

			// Activate
			if err := m.Activate(params.TokenID); err != nil {
				fmt.Fprintf(os.Stderr, "    ⚠  %-12s planted but activation failed\n", bt)
				failed++
				continue
			}

			// Register with snare.sh — always, so device owns the token for events auth.
			// registerToken uses "use-global" sentinel when no local webhook configured.
			// A canary that cannot alert is removed, so the next run replants it.
			if err := registerToken(cfg, params.TokenID, string(bt), label); err != nil {
				fmt.Fprintf(os.Stderr, "    ✗ %-12s registration failed, removed: %v\n", bt, err)
				if rmErr := bait.Remove(c, false, false); rmErr != nil {
					fmt.Fprintf(os.Stderr, "       could not remove it: %v. Run `snare repair`.\n", rmErr)
				} else {
					_ = m.Deactivate(params.TokenID, "unregistered")
				}
				unregistered++
				continue
			}

			fmt.Printf("    ✓ %-12s %s\n", bt, path)
			planted++
		}
	}

	if dryRun {
		fmt.Printf("\n  [dry-run] would plant %d canaries\n", planted)
		fmt.Println("  [dry-run] no files were written and no test callback was sent.")
		return
	}

	if webhookChanged {
		if moveFailed > 0 {
			fmt.Fprintf(os.Stderr, "\n  ⚠  webhook not saved: %d canaries still use the old one. Re-run to retry.\n", moveFailed)
		} else if err := cfg.Save(); err != nil {
			fatal(fmt.Errorf("updating webhook: %w", err))
		} else {
			fmt.Println("\n  ✓ webhook updated")
		}
	}

	// Step 3: Fire a test callback and confirm the receiver recorded it.
	// The receiver cannot report whether the webhook itself accepted the
	// alert, so the message says only what was observed.
	if planted > 0 || webhookChanged || cfg.TestPending {
		fmt.Println()
		before := failed
		live := runWebhookTest(cfg)
		switch {
		case live.RegisterErr != nil:
			fmt.Fprintf(os.Stderr, "  ⚠  test token registration failed: %v\n", live.RegisterErr)
			failed++
		case live.FireErr != nil:
			fmt.Fprintf(os.Stderr, "  ⚠  test callback failed: %v\n", live.FireErr)
			failed++
		case live.ObserveErr != nil:
			fmt.Fprintf(os.Stderr, "  ⚠  test callback sent but not recorded: %v\n", live.ObserveErr)
			failed++
		default:
			fmt.Println("  ✓ test callback recorded — check your alert channel for the test alert")
		}
		// Remember a failed test so an unattended re-run cannot exit 0 without one.
		if pending := failed > before; pending != cfg.TestPending && !(webhookChanged && moveFailed > 0) {
			cfg.TestPending = pending
			if err := cfg.Save(); err != nil {
				fmt.Fprintf(os.Stderr, "  ⚠  saving config: %v\n", err)
			}
		}
	}

	// Summary
	fmt.Println()
	total := planted + skipped
	if total == 0 {
		fmt.Println("  No canaries planted. Check errors above.")
	} else {
		fmt.Printf("  🪤 %d canaries armed.", total)
		if skipped > 0 {
			fmt.Printf(" (%d new, %d already armed)", planted, skipped)
		}
		fmt.Println()
		if unregistered > 0 {
			fmt.Printf("  ⚠  %d could not register and were removed. Re-run when the receiver is reachable.\n", unregistered)
		}
	}
	fmt.Println()
	if armMode == "precision" {
		fmt.Println("  Precision mode is safe for first run: alerts require active use of the fake")
		fmt.Println("  profile, host, cluster, repository, or package scope. Passive reads do not fire them.")
	} else {
		fmt.Println("  Canaries are now waiting for a real hit. No event is recorded until bait is used.")
	}
	fmt.Println()
	fmt.Println("  Next:")
	fmt.Println("    snare prove --run   safely trip each precision canary and confirm snare recorded it")
	fmt.Println("    snare doctor        check health any time; it says what to fix")
	fmt.Println("  Remove everything with `snare disarm`.")
	if failed > 0 || unregistered > 0 || moveFailed > 0 || total == 0 {
		os.Exit(1)
	}
}

func restoreCanary(c manifest.Canary) error {
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(c.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(c.Content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func stdinIsTerminal() bool { return isTerminal(int(os.Stdin.Fd())) }
