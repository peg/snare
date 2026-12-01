package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
	"github.com/peg/snare/internal/state"
)

// ScanStatus represents the result for a single canary check.
type ScanStatus int

const (
	ScanOK       ScanStatus = iota // canary present, hash matches
	ScanModified                   // canary present, hash mismatch
	ScanMissing                    // canary not on disk
)

// ScanResult holds the outcome of scanning one manifest entry.
type ScanResult struct {
	Canary manifest.Canary
	Status ScanStatus
	Detail string
}

// OrphanResult holds a discovered canary URL with no manifest record.
type OrphanResult struct {
	Path string
	URL  string
}

// canaryURLPattern matches planted callback URLs: a host, a path segment, and
// a token. Only /c/ URLs or URLs on this install's callback host count, so
// ordinary hex-bearing URLs (avatars, commits) are not reported.
var canaryURLPattern = regexp.MustCompile(`https?://(?:[A-Za-z0-9._~-]+:[A-Za-z0-9._~-]+@)?([A-Za-z0-9.-]+(?::[0-9]{1,5})?)(?:/[A-Za-z0-9._~-]+)*/([A-Za-z0-9]{1,64})/(?:[a-z0-9-]+-)?[0-9a-f]{32}\b(?:/[A-Za-z0-9._~/-]*)?`)

func findCanaryURL(content string, hosts map[string]bool) string {
	for _, m := range canaryURLPattern.FindAllStringSubmatch(content, -1) {
		if m[2] == "c" || hosts[strings.ToLower(m[1])] {
			return m[0]
		}
	}
	return ""
}

func callbackHosts() map[string]bool {
	hosts := map[string]bool{}
	if cfg, err := config.Load(); err == nil && cfg != nil {
		for _, b := range []string{cfg.CallbackBase, cfg.NextCallbackBase} {
			if u, err := url.Parse(b); err == nil && u.Host != "" {
				hosts[strings.ToLower(u.Host)] = true
			}
		}
	}
	return hosts
}

// ScanManifest checks each active canary against disk and returns categorised results.
// It does NOT scan for orphans (that requires filesystem walking — see ScanForOrphans).
func ScanManifest(m *manifest.Manifest) []ScanResult {
	active := m.Active()
	results := make([]ScanResult, 0, len(active))
	for _, c := range active {
		r := ScanResult{Canary: c}
		if c.Mode == manifest.ModeRepo {
			r.Status = ScanOK
			if missing, err := bait.RepoState(c); missing {
				r.Status, r.Detail = ScanMissing, "repository not found"
			} else if err != nil {
				r.Status, r.Detail = ScanModified, err.Error()
			}
			results = append(results, r)
			continue
		}
		data, err := os.ReadFile(c.Path)
		if err != nil {
			r.Status = ScanMissing
			r.Detail = "file not found"
			results = append(results, r)
			continue
		}

		if c.Mode == manifest.ModeAppend {
			// Append mode: check the planted block is still present by looking for the ID
			if !strings.Contains(string(data), c.ID) {
				r.Status = ScanMissing
				r.Detail = "canary block not found in file"
			} else {
				// Block present — check if content matches exactly
				if !strings.Contains(string(data), c.Content) {
					r.Status = ScanModified
					r.Detail = "canary block present but content has changed"
				} else {
					r.Status = ScanOK
				}
			}
		} else {
			// New-file mode: compare full content hash
			h := sha256.Sum256(data)
			fileHash := hex.EncodeToString(h[:])
			if fileHash != c.ContentHash {
				r.Status = ScanModified
				r.Detail = "content hash mismatch"
			} else {
				r.Status = ScanOK
			}
		}
		results = append(results, r)
	}
	return results
}

// pathID is a (path, id) pair used for orphan scanning.
type pathID struct{ path, id string }

// ScanForOrphans walks the known canary paths and looks for callback URLs
// in files that have no matching manifest entry. Returns any found orphans.
func ScanForOrphans(m *manifest.Manifest) ([]OrphanResult, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	// Build a set of active canary (path, id) pairs for fast lookup
	active := m.Active()
	hosts := callbackHosts()
	covered := make(map[pathID]bool, len(active))
	for _, c := range active {
		covered[pathID{c.Path, c.ID}] = true
	}

	// Directories to scan for orphaned canary content
	scanDirs := []string{
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".config"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".npmrc"),
		filepath.Join(home, ".pip"),
		filepath.Join(home, ".env.bak"),
		filepath.Join(home, ".env.local.bak"),
		filepath.Join(home, ".env.hf.bak"),
		// Paths used by earlier releases, including retired types.
		filepath.Join(home, ".env"),
		filepath.Join(home, ".env.local"),
		filepath.Join(home, ".env.production"),
		filepath.Join(home, ".env.hf"),
		filepath.Join(home, ".terraformrc"),
		filepath.Join(home, ".cursor", "mcp.json.bak"),
		filepath.Join(home, ".claude", "mcp.json.bak"),
		filepath.Join(home, ".vscode", "mcp.json.bak"),
		filepath.Join(home, ".local", "share", "mcp"),
	}
	if runtime.GOOS == "windows" {
		if appData, err := os.UserConfigDir(); err == nil {
			scanDirs = append(scanDirs, filepath.Join(appData, "gcloud"), filepath.Join(appData, "pip"), filepath.Join(appData, "terraform.rc"), filepath.Join(home, "pip"))
		}
	}

	// Every planting spot, so a lost manifest cannot hide a canary type.
	// Retired types have no default paths; their old spots are listed above.
	types := allCanaryTypes
	for _, name := range []string{".pypirc", ".pypirc.backup", ".pypirc.legacy"} {
		scanDirs = append(scanDirs, filepath.Join(home, name))
	}
	for _, bt := range types {
		paths, _ := bait.DefaultPaths(bt)
		for _, p := range paths {
			scanDirs = append(scanDirs, p)
			if dir := filepath.Dir(p); dir != home {
				scanDirs = append(scanDirs, dir)
			}
		}
	}

	stateDir, _ := state.Dir()
	var orphans []OrphanResult
	seen := map[string]bool{}

	for _, scanPath := range scanDirs {
		if seen[scanPath] {
			continue
		}
		seen[scanPath] = true
		info, err := os.Stat(scanPath)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			continue
		}

		if info.IsDir() {
			// Walk directory
			err := filepath.WalkDir(scanPath, func(path string, d os.DirEntry, err error) error {
				if err == nil && d.IsDir() && stateDir != "" && path == stateDir {
					return filepath.SkipDir
				}
				if err != nil || d.IsDir() {
					return nil
				}
				// Skip large files
				fi, err := d.Info()
				if err != nil || fi.Size() > 1<<20 { // 1 MB cap
					return nil
				}
				if !seen[path] {
					seen[path] = true
					orphans = append(orphans, checkFileForOrphans(path, covered, active, hosts)...)
				}
				return nil
			})
			if err != nil {
				continue
			}
		} else {
			orphans = append(orphans, checkFileForOrphans(scanPath, covered, active, hosts)...)
		}
	}

	return orphans, nil
}

// checkFileForOrphans reads a file and returns any snare canary URLs found
// that don't correspond to a known active canary entry.
func checkFileForOrphans(path string, covered map[pathID]bool, active []manifest.Canary, hosts map[string]bool) []OrphanResult {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	content := string(data)
	found := findCanaryURL(content, hosts)
	if found == "" {
		return nil
	}

	// Check if any known active canary covers this file by ID
	for _, c := range active {
		if c.Path == path && strings.Contains(content, c.ID) {
			return nil // covered by manifest
		}
	}

	return []OrphanResult{{Path: path, URL: found}}
}

// cmdScan checks each active canary against disk and reports status.
func cmdScan(args []string) {
	m, err := manifest.Load()
	if err != nil {
		// Without the manifest every planted canary shows up as unrecorded.
		fmt.Fprintf(os.Stderr, "  ⚠  %v\n", err)
		m = &manifest.Manifest{}
	}

	active := m.Active()
	if len(active) == 0 && err == nil {
		fmt.Println("No active canaries. Run `snare arm` to deploy.")
		return
	}

	results := ScanManifest(m)

	// Count per status
	var nOK, nModified, nMissing int
	for _, r := range results {
		switch r.Status {
		case ScanOK:
			nOK++
		case ScanModified:
			nModified++
		case ScanMissing:
			nMissing++
		}
	}

	// Scan for orphans
	orphans, orphanErr := ScanForOrphans(m)
	if orphanErr != nil {
		fmt.Fprintf(os.Stderr, "  ⚠  orphan scan failed: %v\n", orphanErr)
	}

	fmt.Printf("Canary scan (%d active):\n\n", len(active))

	for _, r := range results {
		var icon, detail string
		switch r.Status {
		case ScanOK:
			icon = "✓"
		case ScanModified:
			icon = "⚠"
			detail = r.Detail
		case ScanMissing:
			icon = "✗"
			detail = r.Detail
		}
		short := r.Canary.ID
		if len(short) > 32 {
			short = short[:32] + "..."
		}
		if detail != "" {
			fmt.Printf("  %s  %-12s  %s\n", icon, r.Canary.Type, r.Canary.Path)
			fmt.Printf("     %-12s  %s  — %s\n", "", short, detail)
		} else {
			fmt.Printf("  %s  %-12s  %s\n", icon, r.Canary.Type, r.Canary.Path)
			fmt.Printf("     %-12s  %s\n", "", short)
		}
		fmt.Println()
	}

	if len(orphans) > 0 {
		fmt.Printf("Orphaned canaries (%d found):\n\n", len(orphans))
		for _, o := range orphans {
			fmt.Printf("  ?  %s\n", o.Path)
			if o.URL != "" && o.URL != "(unknown)" {
				fmt.Printf("     %s\n", o.URL)
			}
			fmt.Println()
		}
	}

	// Summary line
	parts := []string{}
	if nOK > 0 {
		parts = append(parts, fmt.Sprintf("%d OK", nOK))
	}
	if nModified > 0 {
		parts = append(parts, fmt.Sprintf("%d modified", nModified))
	}
	if nMissing > 0 {
		parts = append(parts, fmt.Sprintf("%d missing", nMissing))
	}
	if len(orphans) > 0 {
		parts = append(parts, fmt.Sprintf("%d orphaned", len(orphans)))
	}
	fmt.Println("  " + strings.Join(parts, ", "))
	fmt.Println()

	if err != nil {
		fmt.Println("  The manifest could not be read, so every canary above shows as orphaned.")
		fmt.Println("  Remove them by hand; `snare disarm --purge` would delete the manifest without removing them.")
		os.Exit(1)
	}
	if nModified == 0 && nMissing == 0 && len(orphans) == 0 {
		fmt.Println("  ✓ All active canary files are present and unchanged.")
		fmt.Println("  This is a local health check only; it does not fire alerts.")
		fmt.Println("  Run `snare status` for event state or `snare test` to verify delivery.")
	}
	if nModified > 0 {
		fmt.Println("  ⚠  MODIFIED canaries may have been tampered with.")
		fmt.Println("     Run `snare teardown --force && snare arm` to replant.")
	}
	if nMissing > 0 {
		fmt.Println("  ✗  MISSING canaries are no longer protecting this machine.")
		fmt.Println("     Run `snare arm` to replant.")
	}
	if len(orphans) > 0 {
		fmt.Println("  ?  ORPHANED canaries have no manifest record.")
		fmt.Println("     These may be from a previous install. Run `snare disarm --purge && snare arm` to clean up.")
	}

	// Exit non-zero if anything is wrong
	if nModified > 0 || nMissing > 0 || len(orphans) > 0 {
		os.Exit(1)
	}
}

var legacyDotenvNames = map[string]bool{".env": true, ".env.local": true, ".env.production": true, ".env.hf": true}

// canaryWarnings flags dotenv canaries planted by earlier releases at
// names that dotenv loaders discover, where a project's real key could be sent
// to the canary base URL, and keycloak tokens near expiry, which JWT scanners
// no longer verify.
func canaryWarnings(active []manifest.Canary) []string {
	var out []string
	for _, c := range active {
		switch c.Type {
		case string(bait.TypeKeycloak):
			if exp := c.PlantedAt.Add(bait.KeycloakLifetime); time.Until(exp) < 30*24*time.Hour {
				out = append(out, fmt.Sprintf("keycloak token at %s expires %s; re-plant it: snare teardown --token %s && snare plant --type keycloak", c.Path, exp.Format("2006-01-02"), c.ID))
			}
		case "openai", "anthropic", "generic", "huggingface":
			if legacyDotenvNames[filepath.Base(c.Path)] {
				out = append(out, fmt.Sprintf("%s canary at %s can be loaded by dotenv tools; remove it: snare disarm --type %s", c.Type, c.Path, c.Type))
			}
		}
	}
	return out
}
