package state

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func setup(t *testing.T) (home, root string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("SNARE_HOME", "")
	root, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	return home, root
}

func writeConfig(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"device_id":"dev-1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(`{"version":2,"canaries":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
}

func foreign(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "settings"), []byte("theme=dark"), 0600); err != nil {
		t.Fatal(err)
	}
}

func untouched(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "settings" {
		t.Fatalf("%s changed: %v %v", dir, entries, err)
	}
}

func perm(t *testing.T, p string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != want {
		t.Errorf("%s mode = %o, want %o", p, info.Mode().Perm(), want)
	}
}

func TestEnsureUsesUserConfigDir(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want func(home string) string
	}{
		{"default", nil, func(home string) string {
			switch runtime.GOOS {
			case "windows":
				return filepath.Join(home, "AppData", "Roaming")
			case "darwin", "ios":
				return filepath.Join(home, "Library", "Application Support")
			}
			return filepath.Join(home, ".config")
		}},
		{"XDG_CONFIG_HOME and APPDATA", map[string]string{"XDG_CONFIG_HOME": "xdg", "APPDATA": "appdata"}, func(home string) string {
			switch runtime.GOOS {
			case "windows":
				return filepath.Join(home, "appdata")
			case "darwin", "ios":
				return filepath.Join(home, "Library", "Application Support")
			}
			return filepath.Join(home, "xdg")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, _ := setup(t)
			for k, v := range tc.env {
				t.Setenv(k, filepath.Join(home, v))
			}
			d, err := Ensure()
			if err != nil {
				t.Fatal(err)
			}
			if filepath.Dir(d) != tc.want(home) || !slices.Contains(Names, filepath.Base(d)) {
				t.Fatalf("Ensure() = %s, want a candidate under %s", d, tc.want(home))
			}
			perm(t, d, 0700)
			if again, _ := Ensure(); again != d {
				t.Fatalf("second Ensure() = %s, want %s", again, d)
			}
		})
	}
}

func TestDirCreatesNothing(t *testing.T) {
	_, root := setup(t)
	d, err := Dir()
	if err != nil || d != "" {
		t.Fatalf("Dir() = %q, %v; want empty", d, err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Dir() created %s", root)
	}
}

func TestResolutionOrder(t *testing.T) {
	home, root := setup(t)
	foreign := filepath.Join(root, Names[0])
	if err := os.MkdirAll(foreign, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(foreign, "config.json"), []byte(`{"theme":"dark"}`), 0644); err != nil {
		t.Fatal(err)
	}
	ours := filepath.Join(root, Names[len(Names)-1])
	writeConfig(t, ours)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)

	if d, _ := Dir(); d != ours {
		t.Fatalf("Dir() = %s, want %s", d, ours)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("legacy dir touched while a candidate exists: %v", err)
	}
	t.Setenv("SNARE_HOME", filepath.Join(home, "custom"))
	if d, _ := Dir(); d != filepath.Join(home, "custom") {
		t.Fatalf("Dir() = %s, want SNARE_HOME", d)
	}
}

func TestForeignCandidateSkipped(t *testing.T) {
	_, root := setup(t)
	for _, n := range Names[1:] {
		foreign(t, filepath.Join(root, n))
	}
	if d, _ := Dir(); d != "" {
		t.Fatalf("Dir() = %s, want none", d)
	}
	if d, err := Ensure(); err != nil || d != filepath.Join(root, Names[0]) {
		t.Fatalf("Ensure() = %s, %v; want the only free name", d, err)
	}
	for _, n := range Names[1:] {
		untouched(t, filepath.Join(root, n))
	}
}

func TestAllTakenFallsBackToSuffix(t *testing.T) {
	_, root := setup(t)
	for _, n := range Names {
		foreign(t, filepath.Join(root, n))
	}
	d, err := Ensure()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(d)
	if filepath.Dir(d) != root || slices.Contains(Names, base) || !slices.ContainsFunc(Names, func(n string) bool { return strings.HasPrefix(base, n+"-") }) {
		t.Fatalf("Ensure() = %s, want a suffixed name", d)
	}
	for _, n := range Names {
		untouched(t, filepath.Join(root, n))
	}
}

func TestSymlinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	home, root := setup(t)
	real := filepath.Join(home, "real")
	writeConfig(t, real)
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, Names[0])
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if d, _ := Dir(); d != "" {
		t.Fatalf("Dir() followed a symlink to %s", d)
	}
	if _, err := Select(link); err == nil {
		t.Fatal("Select accepted a symlink")
	}
	t.Setenv("SNARE_HOME", link)
	if _, err := Dir(); err == nil {
		t.Fatal("SNARE_HOME symlink accepted")
	}
}

func TestOtherOwnerRefused(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() != 0 {
		t.Skip("needs root to chown")
	}
	_, root := setup(t)
	d := filepath.Join(root, "custom")
	writeConfig(t, d)
	if err := os.Chown(d, 12345, 12345); err != nil {
		t.Fatal(err)
	}
	if got, _ := Dir(); got != "" {
		t.Fatalf("Dir() = %s; want another user's folder skipped", got)
	}
	if _, err := Select(d); err == nil {
		t.Fatal("Select accepted another user's folder")
	}
}

func TestCustomFolder(t *testing.T) {
	home, root := setup(t)
	busy := filepath.Join(home, "busy")
	foreign(t, busy)
	if _, err := Select(busy); err == nil {
		t.Fatal("Select accepted a non-empty foreign folder")
	}
	untouched(t, busy)
	t.Setenv("SNARE_HOME", busy)
	if _, err := Ensure(); err == nil {
		t.Fatal("Ensure wrote into a foreign SNARE_HOME")
	}
	untouched(t, busy)
	t.Setenv("SNARE_HOME", "")

	empty := filepath.Join(home, "empty")
	if err := os.Mkdir(empty, 0700); err != nil {
		t.Fatal(err)
	}
	if d, err := Select(empty); err != nil || d != empty || Discoverable(d) {
		t.Fatalf("Select(empty) = %s, %v", d, err)
	}

	custom := filepath.Join(root, "mine")
	if d, err := Select(custom); err != nil || !Discoverable(d) {
		t.Fatalf("Select(custom) = %s, %v", d, err)
	}
	if d, _ := Dir(); d != "" {
		t.Fatalf("Dir() = %s before anything was written", d)
	}
	if d, err := Ensure(); err != nil || d != custom {
		t.Fatalf("Ensure() = %s, %v; want %s", d, err, custom)
	}
	perm(t, custom, 0700)
}

func TestDiscoverCustomName(t *testing.T) {
	_, root := setup(t)
	loose := filepath.Join(root, "aaa")
	writeConfig(t, loose)
	if err := os.Chmod(loose, 0755); err != nil {
		t.Fatal(err)
	}
	custom := filepath.Join(root, "zzz-mine")
	writeConfig(t, custom)
	want := custom
	if runtime.GOOS == "windows" {
		want = loose
	}
	if d, _ := Dir(); d != want {
		t.Fatalf("Dir() = %s, want %s", d, want)
	}
}

func testMigrate(t *testing.T) {
	home, root := setup(t)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)
	if err := os.MkdirAll(filepath.Join(legacy, "backups"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "backups", "b"), []byte("orig"), 0600); err != nil {
		t.Fatal(err)
	}
	d, err := Dir()
	if err != nil || filepath.Dir(d) != root || !slices.Contains(Names, filepath.Base(d)) {
		t.Fatalf("Dir() = %s, %v; want a candidate under %s", d, err, root)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy dir still exists: %v", err)
	}
	if data, _ := os.ReadFile(filepath.Join(d, "backups", "b")); string(data) != "orig" {
		t.Fatalf("backup content = %q", data)
	}
	perm(t, d, 0700)
	perm(t, filepath.Join(d, "backups"), 0700)
	perm(t, filepath.Join(d, "config.json"), 0600)
	perm(t, filepath.Join(d, "backups", "b"), 0600)
	if again, _ := Dir(); again != d {
		t.Fatalf("Dir() after migration = %s, want %s", again, d)
	}
}

func TestMigrateLegacy(t *testing.T) { testMigrate(t) }

func TestMigrateWhenTargetsExist(t *testing.T) {
	home, root := setup(t)
	for _, n := range Names {
		foreign(t, filepath.Join(root, n))
	}
	writeConfig(t, filepath.Join(home, ".snare"))
	d, err := Dir()
	if err != nil || filepath.Dir(d) != root || slices.Contains(Names, filepath.Base(d)) {
		t.Fatalf("Dir() = %s, %v; want a new suffixed folder", d, err)
	}
	if _, err := os.Stat(filepath.Join(d, "config.json")); err != nil {
		t.Fatal(err)
	}
	for _, n := range Names {
		untouched(t, filepath.Join(root, n))
	}
}

func TestMigrateLegacyByCopy(t *testing.T) {
	rename = func(string, string) error { return errors.New("cross-device link") }
	t.Cleanup(func() { rename = os.Rename })
	testMigrate(t)
}

func TestFailedMigrationKeepsLegacy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	rename = func(string, string) error { return errors.New("cross-device link") }
	t.Cleanup(func() { rename = os.Rename })
	home, root := setup(t)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)
	if err := os.Symlink("config.json", filepath.Join(legacy, "link")); err != nil {
		t.Fatal(err)
	}
	if d, _ := Dir(); d != legacy {
		t.Fatalf("Dir() = %s, want legacy %s", d, legacy)
	}
	if _, err := os.Stat(filepath.Join(legacy, "config.json")); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("failed migration left %v behind", entries)
	}
}

func TestSnareHomeSkipsMigration(t *testing.T) {
	home, _ := setup(t)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)
	custom := filepath.Join(home, "custom")
	t.Setenv("SNARE_HOME", custom)
	if d, _ := Dir(); d != custom {
		t.Fatalf("Dir() = %s, want %s", d, custom)
	}
	if _, err := os.Stat(custom); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Dir() created SNARE_HOME")
	}
	if d, err := Ensure(); err != nil || d != custom {
		t.Fatalf("Ensure() = %s, %v", d, err)
	}
	perm(t, custom, 0700)
	if _, err := os.Stat(filepath.Join(legacy, "config.json")); err != nil {
		t.Fatalf("legacy moved despite SNARE_HOME: %v", err)
	}
}
