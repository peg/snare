package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
)

// allCanaryTypes is every plantable canary type. `--all` plants these minus
// deprecatedCanaryTypes.
//
// Keep this in sync with allSelectEntries in cmd_arming.go and the implemented
// bait.Type constants. Ordering matches the website/docs tier order.
var allCanaryTypes = []bait.Type{
	bait.TypeAWSProc,
	bait.TypeSSH,
	bait.TypeK8s,
	bait.TypeGit,
	bait.TypeNPM,
	bait.TypeAWS,
	bait.TypeGCP,
	bait.TypePyPIUpload,
	bait.TypePyPI,
	bait.TypeMCP,
	bait.TypeTerraform,
	bait.TypeOpenAI,
	bait.TypeAnthropic,
	bait.TypeHuggingFace,
}

// deprecatedCanaryTypes still plant when named explicitly, but are left out of
// `--all` and print a warning: each is either conditional on unusual client
// behavior or noisy during normal work.
var deprecatedCanaryTypes = map[bait.Type]bool{
	bait.TypeOpenAI:      true,
	bait.TypeAnthropic:   true,
	bait.TypeHuggingFace: true,
	bait.TypePyPI:        true,
	bait.TypeTerraform:   true,
}

// defaultAllCanaryTypes is the set planted by `--all`.
func defaultAllCanaryTypes() []bait.Type {
	var out []bait.Type
	for _, bt := range allCanaryTypes {
		if !deprecatedCanaryTypes[bt] {
			out = append(out, bt)
		}
	}
	return out
}

func warnIfDeprecated(bt bait.Type) {
	if deprecatedCanaryTypes[bt] {
		fmt.Fprintf(os.Stderr, "warning: canary type %q is deprecated and will be removed in a future release (still planted)\n", bt)
	}
}

// retiredCanaryTypes remain recognizable so existing manifests can be
// inspected and torn down, but new instances cannot be planted. Each relied on
// a client behavior that is not part of the client's supported configuration
// contract, so continuing to advertise it would create false confidence.
var retiredCanaryTypes = map[bait.Type]string{
	bait.TypeAzure:   "the planted JSON file is not consumed by Azure CLI or the default Azure SDK credential chain",
	bait.TypeDocker:  "Docker registry configuration cannot preserve a token-specific callback path without dedicated DNS",
	bait.TypeGitHub:  "GitHub CLI does not support the planted api_endpoint override",
	bait.TypeStripe:  "Stripe CLI does not provide a supported per-profile API endpoint override",
	bait.TypeGeneric: "no common client reads the planted API_BASE_URL",
}

// cmdPlant deploys canary credentials to this machine.
func cmdPlant(args []string) {
	label := flagValue(args, "--label")
	baitType := flagValue(args, "--type")
	dryRun := hasFlag(args, "--dry-run")
	plantAll := hasFlag(args, "--all")

	// Default label to hostname
	if label == "" {
		if h, err := os.Hostname(); err == nil {
			label = normalizeAutoLabel(h)
		} else {
			label = "dev"
		}
	}

	cfg, err := requireConfig()
	if err != nil {
		fatal(err)
	}

	m, err := manifest.Load()
	if err != nil {
		fatal(err)
	}

	if plantAll {
		for _, bt := range defaultAllCanaryTypes() {
			plantOne(bt, label, cfg, m, dryRun)
		}
		return
	}

	if baitType == "" {
		baitType = string(bait.TypeAWSProc)
	}

	bt := bait.Type(baitType)
	plantOne(bt, label, cfg, m, dryRun)
}

func plantOne(bt bait.Type, label string, cfg *config.Config, m *manifest.Manifest, dryRun bool) {
	if reason, retired := retiredCanaryTypes[bt]; retired {
		fatal(fmt.Errorf("canary type %q has been retired: %s", bt, reason))
	}
	if !isSupportedCanaryType(bt) {
		fatal(fmt.Errorf("unknown canary type %q", bt))
	}
	warnIfDeprecated(bt)

	params, err := buildParams(bt, label, cfg)
	if err != nil {
		fatal(err)
	}

	paths, err := bait.DefaultPaths(bt)
	if err != nil {
		fatal(err)
	}

	if dryRun {
		fmt.Printf("[dry-run] would plant %s canary\n\n", bt)
		for _, path := range paths {
			bait.Plant(bt, params, path, true) //nolint
		}
		return
	}

	fmt.Printf("Planting %s canary...\n", bt)

	for _, path := range paths {
		// Step 1: silent dry-run render to get content without touching disk or printing
		preview, err := bait.Plant(bt, params, path, true, true)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ✗ cannot plant %s: %v\n", path, err)
			continue
		}

		// Step 2: write pending manifest record BEFORE touching disk
		c := manifest.Canary{
			ID:          params.TokenID,
			Type:        string(bt),
			Label:       label,
			Path:        preview.Path,
			Mode:        preview.Mode,
			Content:     preview.Content,
			ContentHash: manifest.HashContent(preview.Content),
			CallbackURL: params.CallbackURL,
			PlantedAt:   time.Now(),
		}
		if err := m.AddPending(c); err != nil {
			fmt.Fprintf(os.Stderr, "  ✗ manifest write failed, skipping %s: %v\n", path, err)
			continue
		}

		// Step 3: write bait to disk
		if _, err := bait.Plant(bt, params, path, false); err != nil {
			_ = m.Deactivate(params.TokenID, "plant-failed")
			fmt.Fprintf(os.Stderr, "  ✗ planting %s failed: %v\n", path, err)
			continue
		}

		// Step 4: activate
		if err := m.Activate(params.TokenID); err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠️  bait written but manifest activation failed for %s: %v\n", path, err)
			fmt.Fprintf(os.Stderr, "  ⚠️  Token ID: %s\n", params.TokenID)
			continue
		}

		// Step 5: register with snare.sh — always, so device owns the token for events auth.
		// Uses "use-global" sentinel when no local webhook configured.
		if !dryRun {
			if err := registerToken(cfg, params.TokenID, string(bt), label); err != nil {
				fmt.Fprintf(os.Stderr, "  ⚠️  webhook registration failed (alerts may not arrive): %v\n", err)
			}
		}

		fmt.Printf("  ✓ planted at %s\n", path)
		fmt.Printf("    token:    %s\n", params.TokenID)
		fmt.Printf("    callback: %s\n", params.CallbackURL)
	}

	fmt.Printf("\nRun `snare status` to see active canaries.\n")
	fmt.Printf("Run `snare test` to verify your alert pipeline.\n")
}
