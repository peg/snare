package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
)

type apiEvent struct {
	ID        string `json:"id"`
	ProofID   string `json:"proof_id"`
	Timestamp string `json:"timestamp"`
	IsTest    bool   `json:"is_test"`
	IP        string `json:"ip"`
	UserAgent string `json:"userAgent"`
	Path      string `json:"path"`
}

type tokenProbeResult struct {
	TokenID       string
	StatusCode    int
	OwnedReadable bool
	Unregistered  bool
	AuthFailed    bool
	Unavailable   bool
	APIError      string
	Err           error
	Events        []apiEvent
}

type probeSummary struct {
	Total        int
	Readable     int
	Unregistered int
	AuthFailed   int
	Unavailable  int
}

type webhookTestResult struct {
	RegisterErr error
	FireErr     error
	ObserveErr  error
	ObservedAt  string
}

type proofRecipe struct {
	Canary   manifest.Canary
	Tier     string
	Command  string
	Expected string
	Binary   string
}

func cmdDoctor(args []string) {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(`snare doctor — confidence checks for first-run trust

Usage:
  snare doctor [--test]

Checks:
  - Config presence + device auth fields
  - Callback/API health
  - Local canary file integrity
  - Token registration ownership
  - Events API readability/auth
  - Test callback history

Flags:
  --test    fire a live test callback and confirm it is readable via events API
`)
		return
	}

	runLiveTest := hasFlag(args, "--test")

	fmt.Println()
	fmt.Println("  snare doctor — confidence checks")
	fmt.Println()

	pass := 0
	warn := 0
	fail := 0

	check := func(label, status, detail string) {
		switch status {
		case "ok":
			fmt.Printf("  ✓ %-30s %s\n", label, detail)
			pass++
		case "warn":
			fmt.Printf("  ⚠ %-30s %s\n", label, detail)
			warn++
		case "fail":
			fmt.Printf("  ✗ %-30s %s\n", label, detail)
			fail++
		}
	}

	cfg, err := config.Load()
	if err != nil || cfg == nil {
		detail := "config missing — run `snare arm`"
		if err != nil {
			detail = err.Error()
		}
		check("Config", "fail", detail)
		fmt.Println()
		fmt.Printf("  %d passed, %d warned, %d failed\n\n", pass, warn, fail)
		os.Exit(1)
	}

	check("Config", "ok", "loaded from the state folder")
	if cfg.DeviceID != "" && len(cfg.DeviceSecret) >= 32 {
		check("Device auth", "ok", "device ID + secret present")
	} else {
		check("Device auth", "fail", "device ID/secret missing or invalid")
	}

	healthURL := cfg.APIBase() + "/health"
	resp, err := httpClient.Get(healthURL) //nolint:gosec
	if err != nil {
		check("Callback health", "fail", "callback/API unreachable")
	} else {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			check("Callback health", "ok", "API reachable")
		} else {
			check("Callback health", "warn", fmt.Sprintf("API returned HTTP %d", resp.StatusCode))
		}
	}

	if cfg.WebhookURL == "" {
		check("Webhook config", "warn", "no local webhook (using global fallback)")
	} else {
		check("Webhook config", "ok", webhookSummary(cfg.WebhookURL))
	}

	m, err := manifest.Load()
	if err != nil || m == nil {
		check("Manifest", "fail", "manifest missing or unreadable")
		fmt.Println()
		fmt.Printf("  %d passed, %d warned, %d failed\n\n", pass, warn, fail)
		os.Exit(1)
	}

	active := m.Active()
	if len(active) == 0 {
		check("Active canaries", "fail", "none found — run `snare arm`")
	} else {
		check("Active canaries", "ok", fmt.Sprintf("%d armed", len(active)))

		results := ScanManifest(m)
		missing := 0
		modified := 0
		for _, r := range results {
			switch r.Status {
			case ScanMissing:
				missing++
			case ScanModified:
				modified++
			}
		}

		switch {
		case missing > 0:
			check("Local canary files", "fail", fmt.Sprintf("%d missing from disk — run `snare arm` to replant", missing))
		case modified > 0:
			check("Local canary files", "warn", fmt.Sprintf("%d modified since planting", modified))
		default:
			check("Local canary files", "ok", "all present and unmodified")
		}

		for _, w := range legacyDotenvWarnings(active) {
			check("Dotenv canary path", "warn", w)
		}

		orphans, orphanErr := ScanForOrphans(m)
		if orphanErr != nil {
			check("Orphan scan", "warn", "could not scan for orphaned canaries")
		} else if len(orphans) > 0 {
			check("Orphan scan", "warn", fmt.Sprintf("%d orphaned canary file(s) found", len(orphans)))
		} else {
			check("Orphan scan", "ok", "no orphaned canary files found")
		}
	}

	if len(active) > 0 {
		probes := make([]tokenProbeResult, 0, len(active))
		neverFired := 0
		for _, c := range active {
			p := probeTokenEvents(cfg, c.ID)
			if p.OwnedReadable && countEventsByKind(p.Events, false) == 0 {
				neverFired++
			}
			probes = append(probes, p)
		}
		sum := summarizeProbes(probes)

		switch {
		case sum.AuthFailed > 0:
			check("Token ownership", "fail", fmt.Sprintf("auth rejected for %d/%d token(s)", sum.AuthFailed, sum.Total))
		case sum.Unregistered > 0:
			check("Token ownership", "fail", fmt.Sprintf("%d/%d token(s) not registered — run `snare repair`", sum.Unregistered, sum.Total))
		case sum.Readable == sum.Total:
			check("Token ownership", "ok", fmt.Sprintf("%d/%d token(s) owned by this device", sum.Readable, sum.Total))
		default:
			check("Token ownership", "warn", fmt.Sprintf("%d/%d token(s) unavailable from events API", sum.Unavailable, sum.Total))
		}

		switch {
		case sum.AuthFailed > 0:
			check("Events API", "fail", "device auth failed")
		case sum.Unavailable > 0:
			check("Events API", "warn", fmt.Sprintf("%d/%d token(s) unreadable right now", sum.Unavailable, sum.Total))
		default:
			check("Events API", "ok", "readable for all active tokens")
		}

		if neverFired > 0 {
			check("Real event state", "ok", fmt.Sprintf("%d/%d token(s) are `never fired` (expected until active fake credential use)", neverFired, len(active)))
		}
	}

	testToken := deviceTestTokenID(cfg)
	testProbe := probeTokenEvents(cfg, testToken)
	switch {
	case testProbe.AuthFailed:
		check("Test callback history", "fail", "auth failed reading test token history")
	case testProbe.OwnedReadable && countEventsByKind(testProbe.Events, true) > 0:
		check("Test callback history", "ok", fmt.Sprintf("last test callback recorded at %s", latestEventTimestamp(testProbe.Events, true)))
	case testProbe.OwnedReadable:
		check("Test callback history", "warn", "test token registered but no test callbacks recorded yet")
	case testProbe.Unregistered:
		check("Test callback history", "warn", "no test token history yet — run `snare doctor --test`")
	default:
		check("Test callback history", "warn", "test token state unavailable")
	}

	if runLiveTest {
		live := runWebhookTest(cfg)
		switch {
		case live.RegisterErr != nil:
			check("Live callback test", "fail", fmt.Sprintf("test token registration failed: %v", live.RegisterErr))
		case live.FireErr != nil:
			check("Live callback test", "fail", fmt.Sprintf("callback trigger failed: %v", live.FireErr))
		case live.ObserveErr != nil:
			check("Live callback test", "fail", fmt.Sprintf("callback fired but event not readable: %v", live.ObserveErr))
		default:
			check("Live callback test", "ok", fmt.Sprintf("callback recorded at %s; confirm the test alert reached your channel", live.ObservedAt))
		}
	}

	fmt.Println()
	if fail > 0 {
		fmt.Printf("  %d passed, %d warned, %d failed\n\n", pass, warn, fail)
		os.Exit(1)
	}
	if warn > 0 {
		fmt.Printf("  %d passed, %d warned — mostly healthy\n\n", pass, warn)
		return
	}
	fmt.Printf("  %d passed — confidence is high\n\n", pass)
}

func cmdRepair(args []string) {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(`snare repair — safely re-sync token registrations and test health

Usage:
  snare repair [--dry-run]
  snare sync   [--dry-run]

What it does:
  - re-registers all active tokens (idempotent)
  - verifies post-repair ownership/readability via events API
  - fires a test callback and confirms it is readable

Safety:
  - does not modify canary files
  - does not print webhook URLs or secrets
`)
		return
	}

	dryRun := hasFlag(args, "--dry-run")

	cfg, err := requireConfig()
	if err != nil {
		fatal(err)
	}

	m, err := manifest.Load()
	if err != nil {
		fatal(err)
	}

	active := m.Active()
	if len(active) == 0 {
		fmt.Println("No active canaries. Run `snare arm` to deploy.")
		return
	}

	fmt.Println()
	fmt.Println("  snare repair — re-syncing registrations safely")
	fmt.Println()

	pre := make([]tokenProbeResult, 0, len(active))
	for _, c := range active {
		pre = append(pre, probeTokenEvents(cfg, c.ID))
	}
	preSum := summarizeProbes(pre)
	fmt.Printf("  Pre-check: %d/%d readable, %d unregistered, %d auth-failed, %d unavailable\n",
		preSum.Readable, preSum.Total, preSum.Unregistered, preSum.AuthFailed, preSum.Unavailable)

	if dryRun {
		fmt.Printf("  [dry-run] would re-register %d active token(s)\n", len(active))
		fmt.Println("  [dry-run] would run a live test callback and confirm event readability")
		fmt.Println()
		return
	}

	fmt.Printf("  Re-registering %d active token(s)...\n", len(active))
	regOK := 0
	regFail := 0
	reenrolled := false
	for _, c := range active {
		err := registerToken(cfg, c.ID, c.Type, c.Label)
		if err != nil && !reenrolled && regOK == 0 && !anyOwned(pre) && strings.Contains(err.Error(), "unknown device") {
			// The receiver never minted this device ID (older CLIs invented
			// one locally when enrollment failed), so no registration can
			// succeed with it. Enroll a fresh identity once and retry.
			reenrolled = true
			fmt.Printf("  Device %s is not known to the receiver; enrolling a new device identity...\n", cfg.DeviceID)
			if rerr := cfg.Reenroll(); rerr != nil {
				fatal(rerr)
			}
			fmt.Println("  ✓ device enrolled")
			err = registerToken(cfg, c.ID, c.Type, c.Label)
		}
		if err != nil {
			regFail++
			fmt.Fprintf(os.Stderr, "    ✗ %-12s %s: %v\n", c.Type, shortTokenID(c.ID), err)
			continue
		}
		regOK++
	}
	fmt.Printf("  Registration refresh: %d ok, %d failed\n", regOK, regFail)

	post := make([]tokenProbeResult, 0, len(active))
	for _, c := range active {
		post = append(post, probeTokenEvents(cfg, c.ID))
	}
	postSum := summarizeProbes(post)

	fmt.Printf("  Post-check: %d/%d readable, %d unregistered, %d auth-failed, %d unavailable\n",
		postSum.Readable, postSum.Total, postSum.Unregistered, postSum.AuthFailed, postSum.Unavailable)

	improvedReadable := postSum.Readable - preSum.Readable
	if improvedReadable < 0 {
		improvedReadable = 0
	}
	fixedUnregistered := preSum.Unregistered - postSum.Unregistered
	if fixedUnregistered < 0 {
		fixedUnregistered = 0
	}

	live := runWebhookTest(cfg)
	switch {
	case live.RegisterErr != nil:
		fmt.Fprintf(os.Stderr, "  ✗ Test callback registration failed: %v\n", live.RegisterErr)
	case live.FireErr != nil:
		fmt.Fprintf(os.Stderr, "  ✗ Test callback trigger failed: %v\n", live.FireErr)
	case live.ObserveErr != nil:
		fmt.Fprintf(os.Stderr, "  ✗ Test callback not readable: %v\n", live.ObserveErr)
	default:
		fmt.Printf("  ✓ Test callback recorded at %s\n", live.ObservedAt)
	}

	fmt.Println()
	if improvedReadable > 0 || fixedUnregistered > 0 {
		fmt.Printf("  Drift repaired: %d token(s) regained readable ownership, %d token(s) re-registered.\n",
			improvedReadable, fixedUnregistered)
	} else {
		fmt.Println("  No registration drift detected; ownership mappings were refreshed.")
	}

	if regFail > 0 || postSum.Unregistered > 0 || postSum.AuthFailed > 0 || postSum.Unavailable > 0 ||
		live.RegisterErr != nil || live.FireErr != nil || live.ObserveErr != nil {
		fmt.Println("  Repair incomplete. Run `snare doctor --test` for detailed diagnostics.")
		fmt.Println()
		os.Exit(1)
	}

	fmt.Println("  ✓ Repair complete. Registrations and callback/event path look healthy.")
	fmt.Println()
}

func cmdProve(args []string) {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(`snare prove — trigger canaries on purpose

Usage:
  snare prove [--type awsproc|ssh|k8s|git|npm] [--run]

Prints the command that fires each active canary. With --run, runs them
and confirms each callback reached the receiver.
`)
		return
	}

	rejectRemovedFlags(args, "--report", "--format", "--output", "--redact", "--pack")
	typeFilter := strings.ToLower(flagValue(args, "--type"))
	run := hasFlag(args, "--run")
	if typeFilter != "" && !isPrecisionCanaryType(typeFilter) {
		fatal(fmt.Errorf("unsupported --type %q (expected awsproc, ssh, k8s, git, or npm)", typeFilter))
	}

	cfg, err := requireConfig()
	if err != nil {
		fatal(err)
	}
	m, err := manifest.Load()
	if err != nil {
		fatal(err)
	}

	targets := selectProofCanaries(m.Active(), typeFilter)
	if len(targets) == 0 {
		if typeFilter != "" {
			fmt.Printf("No active %s canary found. Run `snare arm --all` or `snare plant --type %s`.\n", typeFilter, typeFilter)
		} else {
			fmt.Println("No active canaries to prove. Run `snare arm` first.")
		}
		return
	}

	recipes := make([]proofRecipe, 0, len(targets))
	for _, c := range targets {
		recipe, err := buildPrecisionProofRecipe(c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠  skipping %s (%s): %v\n", c.Type, shortTokenID(c.ID), err)
			continue
		}
		recipes = append(recipes, recipe)
	}
	if len(recipes) == 0 {
		fatal(fmt.Errorf("no runnable canary proofs found"))
	}

	fmt.Println()
	for _, recipe := range recipes {
		fmt.Printf("  %-8s %s\n", recipe.Canary.Type, shortTokenID(recipe.Canary.ID))
		fmt.Printf("    command: %s\n", recipe.Command)
		fmt.Printf("    expect:  %s\n", recipe.Expected)
		fmt.Println()
	}
	if !run {
		fmt.Println("  These commands fire real alerts. Add `--run` to run them and check each callback.")
		fmt.Println()
		return
	}
	if _, err := exec.LookPath("sh"); err != nil {
		fatal(fmt.Errorf("--run needs sh; on Windows run it from Git Bash"))
	}

	failures, checked := 0, 0
	fail := func(t, msg string) {
		fmt.Fprintf(os.Stderr, "  ✗ %-8s %s\n", t, msg)
		failures++
	}
	for _, recipe := range recipes {
		t := recipe.Canary.Type
		before := probeTokenEvents(cfg, recipe.Canary.ID)
		switch {
		case before.AuthFailed:
			fail(t, "auth failed — run `snare repair`")
			continue
		case before.Unregistered:
			fail(t, "token is unregistered — run `snare repair`")
			continue
		case before.Unavailable:
			fail(t, "events API unavailable — run `snare doctor`")
			continue
		}
		if _, err := exec.LookPath(recipe.Binary); err != nil {
			fmt.Printf("  -  %-8s skipped: `%s` is not installed\n", t, recipe.Binary)
			continue
		}
		fmt.Printf("  Running %-8s proof...\n", t)
		if err := runProofCommand(recipe.Command, 15*time.Second); err != nil {
			fail(t, fmt.Sprintf("trigger command failed: %v", err))
			continue
		}
		observed, err := waitForNewEvent(cfg, recipe.Canary.ID, before.Events, 8*time.Second)
		if err != nil {
			fail(t, fmt.Sprintf("callback not observed: %v", err))
			continue
		}
		ts := observed.Timestamp
		if ts == "" {
			ts = "just now"
		}
		fmt.Printf("    ✓ callback observed at %s\n", ts)
		checked++
	}
	fmt.Println()
	if failures > 0 {
		fmt.Printf("  %d proof step(s) failed. Run `snare doctor --test` for diagnostics.\n\n", failures)
		os.Exit(1)
	}
	if checked == 0 {
		fmt.Println("  No proof ran: none of the trigger commands are installed.")
		fmt.Println()
		os.Exit(1)
	}
	fmt.Println("  ✓ Callbacks reached the receiver; confirm the alerts arrived in your channel.")
	fmt.Println()
}

func probeTokenEvents(cfg *config.Config, tokenID string) tokenProbeResult {
	return probeTokenProofEvents(cfg, tokenID, "")
}

// probeTokenProofEvents asks the receiver to filter to one proof nonce.
// Receivers that ignore the filter return the normal list.
func probeTokenProofEvents(cfg *config.Config, tokenID, proofID string) tokenProbeResult {
	result := tokenProbeResult{
		TokenID:     tokenID,
		Unavailable: true,
	}

	eventsURL := cfg.APIBase() + "/api/events/" + tokenID
	if proofID != "" {
		eventsURL += "?proof_id=" + proofID // lowercase hex from newProofID; no escaping needed
	}
	resp, err := authedGet(eventsURL, cfg)
	if err != nil {
		result.Err = err
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	body, _ := io.ReadAll(resp.Body)

	var payload struct {
		Events     []apiEvent `json:"events"`
		Registered *bool      `json:"registered"` // absent on older receivers
	}
	if (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound) &&
		json.Unmarshal(body, &payload) == nil && payload.Events != nil {
		result.OwnedReadable = true
		result.Unavailable = false
		result.Events = payload.Events
		// Old events stay readable after a registration lapses, but new
		// callbacks are dropped. Report that instead of "owned".
		result.Unregistered = payload.Registered != nil && !*payload.Registered
		return result
	}

	var errPayload struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &errPayload)
	result.APIError = strings.TrimSpace(errPayload.Error)
	lowerErr := strings.ToLower(result.APIError)

	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		if strings.Contains(lowerErr, "token not registered") {
			result.Unregistered = true
			result.Unavailable = false
			return result
		}
		if containsAny(lowerErr, "invalid device secret", "unknown device", "invalid device_id", "authorization header", "missing device_id") {
			result.AuthFailed = true
			result.Unavailable = false
			return result
		}
	case http.StatusNotFound:
		// Older servers may use 404 for token-not-registered states.
		if strings.Contains(lowerErr, "token") && strings.Contains(lowerErr, "registered") {
			result.Unregistered = true
			result.Unavailable = false
			return result
		}
	}

	return result
}

func anyOwned(probes []tokenProbeResult) bool {
	for _, p := range probes {
		if p.OwnedReadable {
			return true
		}
	}
	return false
}

func summarizeProbes(probes []tokenProbeResult) probeSummary {
	sum := probeSummary{Total: len(probes)}
	for _, p := range probes {
		switch {
		case p.Unregistered:
			sum.Unregistered++
		case p.OwnedReadable:
			sum.Readable++
		case p.AuthFailed:
			sum.AuthFailed++
		default:
			sum.Unavailable++
		}
	}
	return sum
}

func runWebhookTest(cfg *config.Config) webhookTestResult {
	testToken := deviceTestTokenID(cfg)

	res := webhookTestResult{}
	if err := registerToken(cfg, testToken, "test", "test"); err != nil {
		res.RegisterErr = err
	}
	proofID, err := newProofID()
	if err != nil {
		res.FireErr = err
		return res
	}
	if err := httpGet(cfg.CallbackURL(testToken) + "/proof/" + proofID); err != nil {
		res.FireErr = err
		return res
	}

	observed, err := waitForProofEvent(cfg, testToken, proofID, true, 8*time.Second)
	if err != nil {
		res.ObserveErr = err
		return res
	}
	res.ObservedAt = observed.Timestamp
	return res
}

func countEventsByKind(events []apiEvent, testOnly bool) int {
	n := 0
	for _, e := range events {
		if testOnly {
			if e.IsTest {
				n++
			}
			continue
		}
		if !e.IsTest {
			n++
		}
	}
	return n
}

func latestEventTimestamp(events []apiEvent, testOnly bool) string {
	var latest time.Time
	latestRaw := ""
	for _, e := range events {
		if testOnly && !e.IsTest {
			continue
		}
		if !testOnly && e.IsTest {
			continue
		}
		if e.Timestamp == "" {
			continue
		}
		parsed, err := time.Parse(time.RFC3339, e.Timestamp)
		if err != nil {
			if latestRaw == "" {
				latestRaw = e.Timestamp
			}
			continue
		}
		if latestRaw == "" || parsed.After(latest) {
			latest = parsed
			latestRaw = e.Timestamp
		}
	}
	return latestRaw
}

func deviceTestTokenID(cfg *config.Config) string {
	shortID := cfg.DeviceID
	if len(shortID) > 8 {
		shortID = shortID[len(shortID)-8:]
	}
	return "snare-test-" + shortID
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func shortTokenID(tokenID string) string {
	if len(tokenID) <= 20 {
		return tokenID
	}
	return tokenID[:20] + "..."
}

func isPrecisionCanaryType(t string) bool {
	switch t {
	case "awsproc", "ssh", "k8s", "git", "npm":
		return true
	default:
		return false
	}
}

var proofTypeOrder = []string{"awsproc", "ssh", "k8s", "git", "npm"}

func selectProofCanaries(active []manifest.Canary, typeFilter string) []manifest.Canary {
	latestByType := map[string]manifest.Canary{}
	for _, c := range active {
		if !isPrecisionCanaryType(c.Type) {
			continue
		}
		if typeFilter != "" && c.Type != typeFilter {
			continue
		}
		prev, ok := latestByType[c.Type]
		if !ok || c.PlantedAt.After(prev.PlantedAt) {
			latestByType[c.Type] = c
		}
	}

	order := proofTypeOrder
	out := make([]manifest.Canary, 0, len(order))
	if typeFilter != "" {
		order = []string{typeFilter}
	}
	for _, typ := range order {
		if c, ok := latestByType[typ]; ok {
			out = append(out, c)
		}
	}
	return out
}

func buildPrecisionProofRecipe(c manifest.Canary) (proofRecipe, error) {
	switch c.Type {
	case "awsproc":
		profile := extractAWSProcProfile(c.Content)
		if profile == "" {
			return proofRecipe{}, fmt.Errorf("could not parse profile name from canary content")
		}
		return proofRecipe{
			Canary:   c,
			Tier:     "precision",
			Binary:   "aws",
			Command:  "AWS_EC2_METADATA_DISABLED=true AWS_CONFIG_FILE=" + shellQuote(c.Path) + " AWS_SHARED_CREDENTIALS_FILE=/dev/null aws sts get-caller-identity --profile " + shellQuote(profile) + " --no-cli-pager",
			Expected: "AWS CLI may fail auth, but callback should fire immediately during credential resolution",
		}, nil
	case "ssh":
		host := extractSSHHost(c.Content)
		if host == "" {
			return proofRecipe{}, fmt.Errorf("could not parse ssh host from canary content")
		}
		return proofRecipe{
			Canary:   c,
			Tier:     "precision",
			Binary:   "ssh",
			Command:  "ssh -F " + shellQuote(c.Path) + " -o BatchMode=yes -o ConnectTimeout=3 " + shellQuote(host) + " true",
			Expected: "SSH connection fails quickly, but ProxyCommand callback should fire",
		}, nil
	case "k8s":
		return proofRecipe{
			Canary:   c,
			Tier:     "precision",
			Binary:   "kubectl",
			Command:  "kubectl --kubeconfig " + shellQuote(c.Path) + " get namespaces --request-timeout=5s",
			Expected: "kubectl request should fail, but the API-server callback should fire without executing a credential plugin",
		}, nil
	case "git":
		host := extractGitHost(c.Content)
		if host == "" {
			return proofRecipe{}, fmt.Errorf("could not parse Git host from canary content")
		}
		return proofRecipe{
			Canary:   c,
			Tier:     "precision",
			Binary:   "git",
			Command:  "GIT_CONFIG_GLOBAL=" + shellQuote(c.Path) + " GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git ls-remote " + shellQuote("https://"+host+"/snare-proof/repo"),
			Expected: "Git request should fail, but the scoped URL rewrite callback should fire",
		}, nil
	case "npm":
		scope := extractNPMScope(c.Content)
		if scope == "" {
			return proofRecipe{}, fmt.Errorf("could not parse npm scope from canary content")
		}
		return proofRecipe{
			Canary:   c,
			Tier:     "precision",
			Binary:   "npm",
			Command:  "npm view " + shellQuote("@"+scope+"/snare-proof-does-not-exist") + " version --userconfig " + shellQuote(c.Path) + " --loglevel=silent --fetch-retries=0",
			Expected: "npm lookup should fail, but the scoped-registry callback should fire",
		}, nil
	default:
		return proofRecipe{}, fmt.Errorf("unsupported precision type %q", c.Type)
	}
}

func runProofCommand(command string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Do not start a login shell: login profiles can replace PATH, causing the
	// binary checked by LookPath above to differ from the one actually run.
	cmd := exec.CommandContext(ctx, "sh", "-c", command+" >/dev/null 2>&1 || true")
	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("timed out after %s", timeout.Round(time.Second))
		}
		return err
	}
	return nil
}

func extractAWSProcProfile(content string) string {
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "[profile ") || !strings.HasSuffix(trimmed, "]") {
			continue
		}
		profile := strings.TrimSuffix(strings.TrimPrefix(trimmed, "[profile "), "]")
		if profile == "" || strings.HasSuffix(profile, "-source") {
			continue
		}
		return profile
	}
	return ""
}

func extractSSHHost(content string) string {
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "Host ") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 {
			return fields[1]
		}
	}
	return ""
}

func extractGitHost(content string) string {
	const prefix = "insteadOf = https://"
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, prefix) {
			continue
		}
		hostAndPath := strings.TrimPrefix(trimmed, prefix)
		if host, _, ok := strings.Cut(hostAndPath, "/"); ok {
			return host
		}
	}
	return ""
}

func extractNPMScope(content string) string {
	for _, line := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "@") {
			continue
		}
		if scope, _, ok := strings.Cut(strings.TrimPrefix(trimmed, "@"), ":registry="); ok {
			return scope
		}
	}
	return ""
}

func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
