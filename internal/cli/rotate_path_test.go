package cli_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/manifest"
)

func readCallbackBase(t *testing.T, home string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "state", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		CallbackBase string `json:"callback_base"`
		APIBase      string `json:"api_base"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.CallbackBase + " " + cfg.APIBase
}

func TestRotatePathRewritesCanariesInPlace(t *testing.T) {
	home := t.TempDir()
	api := newFakeSnareAPI(t)
	defer api.Close()
	api.AddDevice("dev-repath", strings.Repeat("e", 64))
	writeTestConfig(t, home, api.URL()+"/c", "dev-repath", strings.Repeat("e", 64), "")
	writeTestManifest(t, home, manifest.Manifest{Version: 2, DeviceID: "dev-repath", Canaries: []manifest.Canary{}})
	for _, typ := range []string{"ssh", "npm", "k8s", "awsproc"} {
		if out, errOut, code := runSnare(t, home, "plant", "--type", typ, "--label", "repath"); code != 0 {
			t.Fatalf("plant %s: %s %s", typ, out, errOut)
		}
	}
	before := loadManifestForHome(t, home)

	out, errOut, code := runSnare(t, home, "rotate", "--path")
	if code != 0 {
		t.Fatalf("rotate --path: %s %s", out, errOut)
	}
	newBase := regexp.MustCompile(`^` + regexp.QuoteMeta(api.URL()) + `/[a-z2-7]{8,11} ` + regexp.QuoteMeta(api.URL()) + `$`)
	got := readCallbackBase(t, home)
	if !newBase.MatchString(got) {
		t.Fatalf("callback/api base = %q", got)
	}
	base := strings.Fields(got)[0]

	after := loadManifestForHome(t, home)
	if len(after.Active()) != len(before.Active()) {
		t.Fatalf("active canaries %d -> %d", len(before.Active()), len(after.Active()))
	}
	for i, c := range after.Canaries {
		old := before.Canaries[i]
		if !c.Active {
			continue
		}
		if c.ID != old.ID || c.Path != old.Path {
			t.Fatalf("canary identity changed: %+v -> %+v", old, c)
		}
		if strings.Contains(c.Content, "/c/"+c.ID) || !strings.Contains(c.Content, base+"/"+c.ID) {
			t.Fatalf("%s not moved:\n%s", c.Type, c.Content)
		}
		if strings.ReplaceAll(old.Content, api.URL()+"/c/", base+"/") != c.Content &&
			strings.ReplaceAll(old.Content, strings.TrimPrefix(api.URL(), "http://")+"/c/", strings.TrimPrefix(base, "http://")+"/") != c.Content {
			t.Fatalf("%s changed beyond the path:\n%s\n---\n%s", c.Type, old.Content, c.Content)
		}
		disk, err := os.ReadFile(c.Path)
		if err != nil || !strings.Contains(string(disk), c.Content) {
			t.Fatalf("%s on disk does not hold the manifest content: %v", c.Path, err)
		}
		if manifest.HashContent(c.Content) != c.ContentHash {
			t.Fatalf("%s hash not updated", c.Type)
		}
	}

	// Both the new and the legacy URL reach the same token.
	c := mustLatestActiveCanaryByType(t, after, "ssh")
	for _, u := range []string{base + "/" + c.ID + "/ssh", api.URL() + "/c/" + c.ID + "/ssh"} {
		n := realEventCount(api, c.ID)
		resp, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if _, ok := waitForRealEvent(api, c.ID, n, 2*time.Second); !ok {
			t.Fatalf("no event for %s", u)
		}
	}

	if out, errOut, code := runSnare(t, home, "scan"); code != 0 || strings.Contains(out+errOut, "orphan") {
		t.Fatalf("scan after rotate: %d %s %s", code, out, errOut)
	}
	if out, errOut, code := runSnare(t, home, "disarm"); code != 0 {
		t.Fatalf("disarm after rotate: %s %s", out, errOut)
	}
}

func TestRotatePathResignsKeycloakToken(t *testing.T) {
	home := t.TempDir()
	api := newFakeSnareAPI(t)
	defer api.Close()
	api.AddDevice("dev-kc", strings.Repeat("e", 64))
	writeTestConfig(t, home, api.URL()+"/c", "dev-kc", strings.Repeat("e", 64), "")
	writeTestManifest(t, home, manifest.Manifest{Version: 2, DeviceID: "dev-kc", Canaries: []manifest.Canary{}})
	if out, errOut, code := runSnare(t, home, "plant", "--type", "keycloak"); code != 0 {
		t.Fatalf("plant: %s %s", out, errOut)
	}
	if out, errOut, code := runSnare(t, home, "rotate", "--path"); code != 0 {
		t.Fatalf("rotate --path: %s %s", out, errOut)
	}
	base := strings.Fields(readCallbackBase(t, home))[0]
	c := mustLatestActiveCanaryByType(t, loadManifestForHome(t, home), "keycloak")
	if want := bait.KeycloakConfig(base+"/"+c.ID, c.ID, c.PlantedAt); c.Content != want {
		t.Fatalf("content not re-signed for %s:\n%s", base, c.Content)
	}
	if disk, err := os.ReadFile(c.Path); err != nil || string(disk) != c.Content {
		t.Fatalf("disk differs: %v", err)
	}
	if out, errOut, code := runSnare(t, home, "disarm"); code != 0 {
		t.Fatalf("disarm: %s %s", out, errOut)
	}
}

func TestRotatePathRefusesUnreachablePathOrOtherHost(t *testing.T) {
	home := t.TempDir()
	api := newFakeSnareAPI(t)
	defer api.Close()
	api.AddDevice("dev-repath-404", strings.Repeat("d", 64))
	writeTestConfig(t, home, api.URL()+"/c", "dev-repath-404", strings.Repeat("d", 64), "")
	writeTestManifest(t, home, manifest.Manifest{Version: 2, DeviceID: "dev-repath-404", Canaries: []manifest.Canary{}})
	if out, errOut, code := runSnare(t, home, "plant", "--type", "ssh", "--label", "repath"); code != 0 {
		t.Fatalf("plant: %s %s", out, errOut)
	}
	before := loadManifestForHome(t, home)
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()

	for _, args := range [][]string{
		{"rotate", "--path", "--callback-base", other.URL},
		{"rotate", "--path", "--callback-base", api.URL() + "/c"},
		{"rotate", "--path", "--callback-base", api.URL() + "/api"},
		{"rotate", "--path", "--callback-base", "https://x/c$(id)"},
	} {
		if _, _, code := runSnare(t, home, args...); code == 0 {
			t.Fatalf("%v succeeded", args)
		}
	}
	// Same host, but nothing answers the new path.
	writeTestConfig(t, home, other.URL+"/c", "dev-repath-404", strings.Repeat("d", 64), "")
	if out, errOut, code := runSnare(t, home, "rotate", "--path"); code == 0 || !strings.Contains(errOut, "did not answer") {
		t.Fatalf("unreachable path: %d %s %s", code, out, errOut)
	}
	after := loadManifestForHome(t, home)
	if got := readCallbackBase(t, home); !strings.HasPrefix(got, other.URL+"/c ") {
		t.Fatalf("config changed: %q", got)
	}
	if after.Canaries[0].Content != before.Canaries[0].Content {
		t.Fatal("manifest changed")
	}
	if disk, _ := os.ReadFile(before.Canaries[0].Path); !strings.Contains(string(disk), before.Canaries[0].Content) {
		t.Fatal("canary file changed")
	}
}

func TestRotatePathResumesInterruptedRun(t *testing.T) {
	home := t.TempDir()
	api := newFakeSnareAPI(t)
	defer api.Close()
	api.AddDevice("dev-resume", strings.Repeat("b", 64))
	writeTestConfig(t, home, api.URL()+"/c", "dev-resume", strings.Repeat("b", 64), "")
	writeTestManifest(t, home, manifest.Manifest{Version: 2, DeviceID: "dev-resume", Canaries: []manifest.Canary{}})
	for _, typ := range []string{"ssh", "k8s"} {
		if out, errOut, code := runSnare(t, home, "plant", "--type", typ, "--label", "resume"); code != 0 {
			t.Fatalf("plant: %s %s", out, errOut)
		}
	}
	m := loadManifestForHome(t, home)
	target := api.URL() + "/k3vq7z2m"
	// The run died after rewriting the ssh file but before saving the manifest.
	ssh := mustLatestActiveCanaryByType(t, m, "ssh")
	data, _ := os.ReadFile(ssh.Path)
	moved := strings.ReplaceAll(string(data), "/c/"+ssh.ID, "/k3vq7z2m/"+ssh.ID)
	if err := os.WriteFile(ssh.Path, []byte(moved), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{"device_id": "dev-resume", "device_secret": strings.Repeat("b", 64),
		"callback_base": api.URL() + "/c", "api_base": api.URL(), "next_callback_base": target}
	if err := os.WriteFile(filepath.Join(home, "state", "config.json"), mustMarshalJSON(t, cfg), 0600); err != nil {
		t.Fatal(err)
	}

	if out, errOut, code := runSnare(t, home, "rotate", "--path"); code != 0 {
		t.Fatalf("resume: %s %s", out, errOut)
	}
	if got := readCallbackBase(t, home); got != target+" "+api.URL() {
		t.Fatalf("bases = %q", got)
	}
	final := loadManifestForHome(t, home)
	for _, c := range final.Active() {
		disk, _ := os.ReadFile(c.Path)
		if !strings.Contains(c.Content, target+"/"+c.ID) || !strings.Contains(string(disk), c.Content) {
			t.Fatalf("%s not resumed onto %s:\n%s", c.Type, target, c.Content)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(home, "state", "config.json")); strings.Contains(string(data), "next_callback_base") {
		t.Fatal("pending target not cleared")
	}
}

func TestRotatePathRefusesHostedAPIHost(t *testing.T) {
	home := t.TempDir()
	writeTestConfig(t, home, "https://snare.sh/c", "dev-legacy", strings.Repeat("c", 64), "")
	_, errOut, code := runSnare(t, home, "rotate", "--path")
	if code == 0 || !strings.Contains(errOut, "only answer under /c/") {
		t.Fatalf("code=%d stderr=%s", code, errOut)
	}
}
