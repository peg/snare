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
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	t.Setenv("SNARE_HOME", "")
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	return home, root
}

// forget drops the in-process choice so the next lookup reads the disk.
func forget() {
	mu.Lock()
	clear(chosen)
	mu.Unlock()
}

func write(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeConfig(t *testing.T, dir string) {
	t.Helper()
	write(t, filepath.Join(dir, "config.json"), `{"device_id":"dev-1","device_secret":"s"}`)
}

func foreign(t *testing.T, dir string) {
	t.Helper()
	write(t, filepath.Join(dir, "settings"), "theme=dark")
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

func unixOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("owner, mode and symlink checks are Unix-only")
	}
}

func TestEnsureUsesConfigRoot(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want func(home string) string
	}{
		{"default", nil, func(home string) string {
			switch runtime.GOOS {
			case "windows":
				return filepath.Join(home, "AppData", "Local")
			case "darwin", "ios":
				return filepath.Join(home, "Library", "Application Support")
			}
			return filepath.Join(home, ".config")
		}},
		{"XDG_CONFIG_HOME and LOCALAPPDATA", map[string]string{"XDG_CONFIG_HOME": "xdg", "LOCALAPPDATA": "local", "APPDATA": "roaming"}, func(home string) string {
			switch runtime.GOOS {
			case "windows":
				return filepath.Join(home, "local")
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

func TestConfigOnlyFolderFoundAgain(t *testing.T) {
	_, root := setup(t)
	d, err := Ensure()
	if err != nil {
		t.Fatal(err)
	}
	writeConfig(t, d)
	forget()
	if got, err := Dir(); err != nil || got != d {
		t.Fatalf("Dir() = %s, %v; want %s", got, err, d)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 1 {
		t.Fatalf("root holds %v, want one folder", entries)
	}
}

func TestResolutionOrder(t *testing.T) {
	home, root := setup(t)
	write(t, filepath.Join(root, Names[0], "config.json"), `{"theme":"dark"}`)
	ours := filepath.Join(root, Names[len(Names)-1])
	writeConfig(t, ours)
	if d, err := Dir(); err != nil || d != ours {
		t.Fatalf("Dir() = %s, %v; want %s", d, err, ours)
	}
	writeConfig(t, filepath.Join(home, ".snare"))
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
	if base := filepath.Base(d); filepath.Dir(d) != root || slices.Contains(Names, base) || !suggested(base) {
		t.Fatalf("Ensure() = %s, want a suffixed name", d)
	}
	for _, n := range Names {
		untouched(t, filepath.Join(root, n))
	}
	writeConfig(t, d)
	forget()
	if got, err := Dir(); err != nil || got != d {
		t.Fatalf("Dir() = %s, %v; want %s", got, err, d)
	}
}

func TestUnsafeStateFailsClosed(t *testing.T) {
	unixOnly(t)
	t.Run("loose candidate", func(t *testing.T) {
		_, root := setup(t)
		d := filepath.Join(root, Names[0])
		writeConfig(t, d)
		if err := os.Chmod(d, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := Ensure(); err == nil || !strings.Contains(err.Error(), "chmod 700") {
			t.Fatalf("Ensure() error = %v, want a chmod hint", err)
		}
		if entries, _ := os.ReadDir(root); len(entries) != 1 {
			t.Fatalf("new state created beside %s: %v", d, entries)
		}
	})
	t.Run("symlink candidate", func(t *testing.T) {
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
		if _, err := Dir(); err == nil {
			t.Fatal("Dir() accepted a symlinked candidate")
		}
		if _, err := Select(link); err == nil {
			t.Fatal("Select accepted a symlink")
		}
		t.Setenv("SNARE_HOME", link)
		if _, err := Dir(); err == nil {
			t.Fatal("SNARE_HOME symlink accepted")
		}
	})
	t.Run("loose legacy", func(t *testing.T) {
		home, root := setup(t)
		legacy := filepath.Join(home, ".snare")
		writeConfig(t, legacy)
		if err := os.Chmod(legacy, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := Ensure(); err == nil {
			t.Fatal("Ensure() ignored a loose ~/.snare")
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("new state created")
		}
	})
	t.Run("other owner", func(t *testing.T) {
		if os.Getuid() != 0 {
			t.Skip("needs root to chown")
		}
		_, root := setup(t)
		d := filepath.Join(root, Names[0])
		writeConfig(t, d)
		if err := os.Chown(d, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if _, err := Dir(); err == nil {
			t.Fatal("Dir() accepted another user's folder")
		}
		if _, err := Select(d); err == nil {
			t.Fatal("Select accepted another user's folder")
		}
	})
}

func TestSeveralFoldersRefused(t *testing.T) {
	_, root := setup(t)
	writeConfig(t, filepath.Join(root, "aaa"))
	writeConfig(t, filepath.Join(root, Names[0]))
	if d, err := Dir(); err == nil || !strings.Contains(err.Error(), "aaa") {
		t.Fatalf("Dir() = %s, %v; want an error listing both", d, err)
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
	if err := os.Mkdir(empty, 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(empty, 0777); err != nil {
		t.Fatal(err)
	}
	if d, err := Select(empty); err != nil || d != empty || Discoverable(d) {
		t.Fatalf("Select(empty) = %s, %v", d, err)
	}
	perm(t, empty, 0700)

	if runtime.GOOS != "windows" {
		shared := filepath.Join(home, "shared")
		writeConfig(t, shared)
		if err := os.Chmod(shared, 0777); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SNARE_HOME", shared)
		if _, err := Dir(); err == nil {
			t.Fatal("SNARE_HOME accepted a world-writable folder")
		}
		t.Setenv("SNARE_HOME", "")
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
	custom := filepath.Join(root, "zzz-mine")
	writeConfig(t, custom)
	write(t, filepath.Join(root, "aaa", "config.json"), `{"device_id":"x"}`)
	if d, err := Dir(); err != nil || d != custom {
		t.Fatalf("Dir() = %s, %v; want %s", d, err, custom)
	}
}

func TestMigrateLegacy(t *testing.T) {
	home, root := setup(t)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)
	write(t, filepath.Join(legacy, "backups", "b"), "orig")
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
	perm(t, filepath.Join(d, "config.json"), 0600)
	perm(t, filepath.Join(d, "backups", "b"), 0600)
	forget()
	if again, err := Dir(); err != nil || again != d {
		t.Fatalf("Dir() after migration = %s, %v; want %s", again, err, d)
	}
}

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

func TestOldLegacyConfigNotMoved(t *testing.T) {
	home, _ := setup(t)
	legacy := filepath.Join(home, ".snare")
	write(t, filepath.Join(legacy, "config.json"), `{"device_id":"dev-1"}`)
	if d, err := Dir(); err != nil || d != legacy {
		t.Fatalf("Dir() = %s, %v; want legacy until it has a secret", d, err)
	}
}

func TestFailedMigrationKeepsLegacy(t *testing.T) {
	rename = func(string, string) error { return errors.New("cross-device link") }
	t.Cleanup(func() { rename = os.Rename })
	home, root := setup(t)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)
	if d, err := Dir(); err != nil || d != legacy {
		t.Fatalf("Dir() = %s, %v; want legacy %s", d, err, legacy)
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

func TestWriteFileIgnoresPlantedTemp(t *testing.T) {
	unixOnly(t)
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	write(t, victim, "keep")
	path := filepath.Join(dir, "config.json")
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(victim); string(data) != "keep" {
		t.Fatalf("WriteFile followed a planted symlink: %q", data)
	}
	perm(t, path, 0600)
}

func TestFolderAndLegacyRefused(t *testing.T) {
	home, root := setup(t)
	planted := filepath.Join(root, "aaa")
	writeConfig(t, planted)
	legacy := filepath.Join(home, ".snare")
	writeConfig(t, legacy)
	if _, err := Dir(); err == nil || !strings.Contains(err.Error(), planted) || !strings.Contains(err.Error(), legacy) {
		t.Fatalf("Dir() error = %v, want both folders listed", err)
	}
	if _, err := os.Stat(filepath.Join(legacy, "config.json")); err != nil {
		t.Fatal(err)
	}
}

func TestLegacyWithoutConfigLeftAlone(t *testing.T) {
	home, root := setup(t)
	legacy := filepath.Join(home, ".snare")
	write(t, filepath.Join(legacy, "backups", "b"), "orig")
	if d, err := Dir(); err != nil || d != "" {
		t.Fatalf("Dir() = %s, %v; want none", d, err)
	}
	d, err := Ensure()
	if err != nil || filepath.Dir(d) != root {
		t.Fatalf("Ensure() = %s, %v", d, err)
	}
	if data, _ := os.ReadFile(filepath.Join(legacy, "backups", "b")); string(data) != "orig" {
		t.Fatal("legacy backups moved")
	}
}

func TestReadOnlyLeavesSnareHomeMode(t *testing.T) {
	unixOnly(t)
	home, _ := setup(t)
	d := filepath.Join(home, "shared")
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0777); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SNARE_HOME", d)
	if got, err := Dir(); err != nil || got != d {
		t.Fatalf("Dir() = %s, %v", got, err)
	}
	perm(t, d, 0777)
	if _, err := Ensure(); err != nil {
		t.Fatal(err)
	}
	perm(t, d, 0700)
}

func TestEnsureRechecksChosenFolder(t *testing.T) {
	home, _ := setup(t)
	d := filepath.Join(home, "picked")
	if _, err := Select(d); err != nil {
		t.Fatal(err)
	}
	foreign(t, d)
	if _, err := Ensure(); err == nil {
		t.Fatal("Ensure wrote into a folder that became foreign")
	}
	untouched(t, d)
}

func TestDefaultConfigFoundWhenXDGDiffers(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("XDG_CONFIG_HOME applies to Linux and BSD only")
	}
	home, _ := setup(t)
	def := filepath.Join(home, ".config", Names[0])
	writeConfig(t, def)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	if d, err := Ensure(); err != nil || d != def {
		t.Fatalf("Ensure() = %s, %v; want %s", d, err, def)
	}
	forget()
	writeConfig(t, filepath.Join(home, "xdg", Names[1]))
	if d, err := Dir(); err == nil {
		t.Fatalf("Dir() = %s; want an error for state in both roots", d)
	}
}

func TestDefaultConfigSpelledDifferently(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("XDG_CONFIG_HOME applies to Linux and BSD only")
	}
	home, _ := setup(t)
	def := filepath.Join(home, ".config", Names[0])
	writeConfig(t, def)
	link := filepath.Join(home, "cfglink")
	if err := os.Symlink(filepath.Join(home, ".config"), link); err != nil {
		t.Fatal(err)
	}
	for _, xdg := range []string{filepath.Join(home, ".config") + "/", link} {
		forget()
		t.Setenv("XDG_CONFIG_HOME", xdg)
		if d, err := Dir(); err != nil || d == "" {
			t.Fatalf("XDG_CONFIG_HOME=%s: Dir() = %q, %v; want the one folder", xdg, d, err)
		}
	}
}
