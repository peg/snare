// Package state locates the directory that holds snare's config, manifest
// and backups. Each install uses a bland folder name so a casual directory
// listing does not name snare; the names are public, so this is not a secret.
//
// No pointer file is kept: the folder is found by scanning the user config
// directory for one that carries snare's config, or by SNARE_HOME. Owner and
// mode checks apply on Unix only.
package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Names are the suggested folder names under Root.
var Names = []string{"hostprofile", "sessionprefs", "shellstate", "termprefs", "devprefs", "cfgstate", "localprefs", "userstate"}

var (
	mu     sync.Mutex
	chosen = map[string]string{}
	rename = os.Rename
)

// Root is the directory scanned for the state folder: %LOCALAPPDATA% on
// Windows, os.UserConfigDir elsewhere.
func Root() (string, error) {
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return d, nil
		}
		home, err := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Local"), err
	}
	return os.UserConfigDir()
}

// Dir returns the state directory, or "" when this machine has none.
func Dir() (string, error) { return resolve(false) }

// Ensure returns the state directory, creating it if needed.
func Ensure() (string, error) { return resolve(true) }

func resolve(create bool) (string, error) {
	if d := os.Getenv("SNARE_HOME"); d != "" {
		err := check(d, false)
		if err == nil && create {
			err = makeDir(d)
		}
		if err != nil {
			return "", fmt.Errorf("SNARE_HOME: %w", err)
		}
		return d, nil
	}
	root, err := Root()
	if err != nil {
		return "", err
	}
	mu.Lock()
	defer mu.Unlock()
	if d := chosen[root]; d != "" {
		if create {
			return d, makeDir(d)
		}
		if _, err := os.Lstat(d); err != nil {
			return "", nil
		}
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	legacy := filepath.Join(home, ".snare")
	if err := private(legacy); err != nil {
		return "", err
	}
	d, err := find(root)
	// XDG_CONFIG_HOME often differs between a login shell and sudo, cron or
	// Ansible; look in the default too so neither side starts a second device.
	if alt := filepath.Join(home, ".config"); err == nil && runtime.GOOS != "windows" && runtime.GOOS != "darwin" && !sameDir(alt, root) {
		var other string
		if other, err = find(alt); err == nil && other != "" {
			if d == "" {
				d = other
			} else if !sameDir(d, other) {
				err = several([]string{d, other})
			}
		}
	}
	switch {
	case err != nil:
		return "", err
	case d != "" && hasConfig(legacy):
		return "", several([]string{d, legacy})
	case d != "":
		return d, nil
	case hasConfig(legacy) && !signed(legacy):
		// An old config gains its device secret on the next load; move it after.
		return legacy, nil
	}
	if hasConfig(legacy) {
		d, err := migrate(root, legacy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "snare: could not move %s: %v; still using it\n", legacy, err)
			return legacy, nil
		}
		chosen[root] = d
		fmt.Fprintf(os.Stderr, "snare: moved state from %s to %s\n", legacy, d)
		return d, nil
	}
	if !create {
		return "", nil
	}
	d, err = reserve(root)
	if err != nil {
		return "", err
	}
	chosen[root] = d
	return d, nil
}

// Free returns Root, the suggested names that do not exist there yet, and a
// random index into them to offer as the default.
func Free() (root string, names []string, def int, err error) {
	if root, err = Root(); err != nil {
		return "", nil, 0, err
	}
	for _, n := range candidates() {
		if _, err := os.Lstat(filepath.Join(root, n)); errors.Is(err, fs.ErrNotExist) {
			names = append(names, n)
			if len(names) == len(Names) {
				break
			}
		}
	}
	if len(names) == 0 {
		return "", nil, 0, fmt.Errorf("no free folder name in %s; use --state-dir or SNARE_HOME", root)
	}
	return root, names, randInt(len(names)), nil
}

// Select makes dir the state directory for this process. It is created on
// first write. An existing dir must be empty or already hold snare state.
func Select(dir string) (string, error) {
	d, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if err := check(d, true); err != nil {
		return "", err
	}
	root, err := Root()
	if err != nil {
		return "", err
	}
	mu.Lock()
	chosen[root] = d
	mu.Unlock()
	return d, nil
}

// Discoverable reports whether dir is found without SNARE_HOME.
func Discoverable(dir string) bool {
	root, err := Root()
	return err == nil && filepath.Dir(dir) == filepath.Clean(root) && !strings.HasPrefix(filepath.Base(dir), ".")
}

// sameDir reports whether a and b name the same directory.
func sameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

// find returns the one folder in root holding snare state. It fails closed
// when several do, or when a suggested name holds a snare config that is
// unsafe to use, rather than starting over beside it.
func find(root string) (string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", nil
	}
	var found []string
	for _, e := range entries {
		n := e.Name()
		d := filepath.Join(root, n)
		if strings.HasPrefix(n, ".") || !hasConfig(d) {
			continue
		}
		err := private(d)
		if err == nil && !signed(d) {
			err = fmt.Errorf("%s holds an old snare config without a device secret; set SNARE_HOME to %s and run snare config once to upgrade it", d, d)
		}
		if err == nil {
			found = append(found, d)
		} else if suggested(n) {
			return "", err
		}
	}
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		return found[0], nil
	}
	return "", several(found)
}

func several(dirs []string) error {
	return fmt.Errorf("several snare state folders found (%s); set SNARE_HOME to the one to keep and remove the others", strings.Join(dirs, ", "))
}

func suggested(n string) bool {
	base, suffix, _ := strings.Cut(n, "-")
	if _, err := hex.DecodeString(suffix); err != nil || len(suffix) > 4 {
		return false
	}
	return slices.Contains(Names, base)
}

// private fails when d holds snare state but is not a private directory of
// this user.
func private(d string) error {
	if !hasConfig(d) {
		return nil
	}
	fi, err := os.Lstat(d)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink to snare state; replace it with the real folder or set SNARE_HOME", d)
	case !ownedByMe(fi):
		return fmt.Errorf("%s holds snare state but belongs to another user; remove it or set SNARE_HOME", d)
	case checkPerm && fi.Mode().Perm() != 0700:
		return fmt.Errorf("%s holds snare state but is mode %o; run chmod 700 %s", d, fi.Mode().Perm(), d)
	}
	return nil
}

func readConfig(d string) (id, secret string) {
	p := filepath.Join(d, "config.json")
	if !regular(p) {
		return "", ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", ""
	}
	var c struct {
		DeviceID     string `json:"device_id"`
		DeviceSecret string `json:"device_secret"`
	}
	if json.Unmarshal(data, &c) != nil {
		return "", ""
	}
	return c.DeviceID, c.DeviceSecret
}

func hasConfig(d string) bool {
	id, _ := readConfig(d)
	return id != "" || regular(filepath.Join(d, "serve", "snare.db"))
}

func signed(d string) bool {
	if regular(filepath.Join(d, "serve", "snare.db")) {
		return true
	}
	id, secret := readConfig(d)
	return id != "" && secret != ""
}

func regular(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

var known = []string{"config.json", "sealed", "sealed.key", "manifest.json", "backups", "serve", "autorun.json"}

// onlyOurs reports whether d holds nothing but snare's files.
func onlyOurs(d string) bool {
	entries, err := os.ReadDir(d)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !slices.Contains(known, e.Name()) && !strings.HasSuffix(e.Name(), ".tmp") {
			return false
		}
	}
	return true
}

// check refuses an explicit state path that is a symlink, belongs to someone
// else, is not private, or holds files that are not snare's. With fix, an
// empty folder of this user is made private.
func check(d string, fix bool) error {
	fi, err := os.Lstat(d)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink; refusing to use it", d)
	case !fi.IsDir():
		return fmt.Errorf("%s exists and is not a directory", d)
	case !ownedByMe(fi):
		return fmt.Errorf("%s is owned by another user; refusing to use it", d)
	case !signed(d) && !onlyOurs(d):
		return fmt.Errorf("%s already exists and is not a snare state folder; choose another", d)
	case !checkPerm || fi.Mode().Perm() == 0700:
		return nil
	}
	if entries, err := os.ReadDir(d); err != nil || len(entries) > 0 {
		return fmt.Errorf("%s is mode %o; run chmod 700 %s", d, fi.Mode().Perm(), d)
	}
	if !fix {
		return nil
	}
	return os.Chmod(d, 0700)
}

func makeDir(d string) error {
	if _, err := os.Lstat(d); err == nil {
		return check(d, true)
	}
	if err := os.MkdirAll(filepath.Dir(d), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(d, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return check(d, true)
}

// candidates lists the names in random order, then suffixed fallbacks.
func candidates() []string {
	n := slices.Clone(Names)
	for i := len(n) - 1; i > 0; i-- {
		j := randInt(i + 1)
		n[i], n[j] = n[j], n[i]
	}
	for i := 0; i < 8; i++ {
		b := make([]byte, 2)
		_, _ = rand.Read(b)
		n = append(n, Names[randInt(len(Names))]+"-"+hex.EncodeToString(b))
	}
	return n
}

func randInt(n int) int {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(i.Int64())
}

// reserve atomically creates a new folder that did not exist before.
func reserve(root string) (string, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	for _, n := range candidates() {
		d := filepath.Join(root, n)
		err := os.Mkdir(d, 0700)
		if err == nil {
			return d, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
	}
	return "", fmt.Errorf("no free folder name in %s; set SNARE_HOME", root)
}

// migrate renames legacy to a free name in root.
func migrate(root, legacy string) (string, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	for _, n := range candidates() {
		d := filepath.Join(root, n)
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := rename(legacy, d); err != nil {
			return "", err
		}
		if err := os.Chmod(d, 0700); err != nil {
			fmt.Fprintf(os.Stderr, "snare: could not make %s private: %v\n", d, err)
		}
		return d, nil
	}
	return "", fmt.Errorf("no free folder name in %s", root)
}

// WriteFile atomically replaces path with data (mode 0600) through a fresh
// temp file, never one that could have been planted under a predictable name.
func WriteFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
