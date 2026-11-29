// Package state locates the directory that holds snare's config, manifest
// and backups. Each install uses a bland folder name so a directory listing
// does not reveal that the credentials on this machine are canaries.
//
// No pointer file is kept: the folder is found by scanning the user config
// directory for one that carries snare's files, or by SNARE_HOME.
package state

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Names are the suggested folder names under os.UserConfigDir.
var Names = []string{"hostprofile", "sessionprefs", "shellstate", "termprefs", "devprefs", "cfgstate", "localprefs", "userstate"}

var (
	mu     sync.Mutex
	chosen = map[string]string{}
	rename = os.Rename
)

// Dir returns the state directory, or "" when this machine has none.
func Dir() (string, error) { return resolve(false) }

// Ensure returns the state directory, creating it if needed.
func Ensure() (string, error) { return resolve(true) }

func resolve(create bool) (string, error) {
	if d := os.Getenv("SNARE_HOME"); d != "" {
		if err := check(d); err != nil {
			return "", fmt.Errorf("SNARE_HOME: %w", err)
		}
		if create {
			return d, makeDir(d)
		}
		return d, nil
	}
	root, err := os.UserConfigDir()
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
	if d := find(root); d != "" {
		return d, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	legacy := filepath.Join(home, ".snare")
	if fi, err := os.Lstat(legacy); err == nil && fi.IsDir() {
		d, err := migrate(root, legacy)
		if err != nil {
			fmt.Fprintf(os.Stderr, "snare: could not move %s: %v\n", legacy, err)
			return legacy, nil
		}
		chosen[root] = d
		fmt.Fprintf(os.Stderr, "snare: moved state from %s to %s\n", legacy, d)
		return d, nil
	}
	if !create {
		return "", nil
	}
	d, err := reserve(root)
	if err != nil {
		return "", err
	}
	chosen[root] = d
	return d, nil
}

// Free returns the config directory, the suggested names that do not exist
// there yet, and a random index into them to offer as the default.
func Free() (root string, names []string, def int, err error) {
	if root, err = os.UserConfigDir(); err != nil {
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
	if err := check(d); err != nil {
		return "", err
	}
	root, err := os.UserConfigDir()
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
	root, err := os.UserConfigDir()
	return err == nil && filepath.Dir(dir) == filepath.Clean(root)
}

func find(root string) string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if d := filepath.Join(root, e.Name()); !strings.HasPrefix(e.Name(), ".") && ours(d) {
			return d
		}
	}
	return ""
}

// ours trusts a folder only if it is a private directory of this user that
// holds snare's files, since real tools may use similar names.
func ours(d string) bool {
	fi, err := os.Lstat(d)
	return err == nil && fi.IsDir() && ownedByMe(fi) && (!checkPerm || fi.Mode().Perm() == 0700) && signed(d)
}

func signed(d string) bool {
	if regular(filepath.Join(d, "serve", "snare.db")) {
		return true
	}
	if !regular(filepath.Join(d, "manifest.json")) {
		return false
	}
	data, err := os.ReadFile(filepath.Join(d, "config.json"))
	if err != nil {
		return false
	}
	var c struct {
		DeviceID string `json:"device_id"`
	}
	return json.Unmarshal(data, &c) == nil && c.DeviceID != ""
}

var known = map[string]bool{"config.json": true, "config.json.tmp": true, "manifest.json": true, "manifest.json.tmp": true, "backups": true, "serve": true}

// onlyOurs reports whether d is empty or holds nothing but snare's files.
func onlyOurs(d string) bool {
	entries, err := os.ReadDir(d)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !known[e.Name()] {
			return false
		}
	}
	return true
}

func regular(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// check refuses an explicit state path that is a symlink, belongs to someone
// else, or holds files that are not snare's.
func check(d string) error {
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
	case signed(d) || onlyOurs(d):
		return nil
	}
	return fmt.Errorf("%s already exists and is not a snare state folder; choose another", d)
}

func makeDir(d string) error {
	if _, err := os.Lstat(d); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(d, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return check(d)
}

// candidates lists the names in random order, then suffixed fallbacks.
func candidates() []string {
	n := append([]string(nil), Names...)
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

// migrate moves legacy into a newly reserved folder. Without a rename it
// copies into a hidden temporary folder, which discovery skips, verifies the
// copy, renames it into place and only then removes legacy.
func migrate(root, legacy string) (string, error) {
	d, err := reserve(root)
	if err != nil {
		return "", err
	}
	if rename(legacy, d) == nil {
		return d, os.Chmod(d, 0700)
	}
	if err := os.Remove(d); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(root, ".partial-")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(legacy, func(p string, e fs.DirEntry, err error) error {
		if err != nil || p == legacy {
			return err
		}
		rel, err := filepath.Rel(legacy, p)
		if err != nil {
			return err
		}
		return copyEntry(p, filepath.Join(tmp, rel))
	})
	if err == nil {
		err = os.Rename(tmp, d)
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	if err := os.RemoveAll(legacy); err != nil {
		fmt.Fprintf(os.Stderr, "snare: copied state to %s; remove %s yourself: %v\n", d, legacy, err)
	}
	return d, nil
}

func copyEntry(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	mode := info.Mode().Perm()
	switch {
	case info.IsDir():
		if err := os.Mkdir(dst, mode); err != nil {
			return err
		}
		return os.Chmod(dst, mode)
	case info.Mode().IsRegular():
		data, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		if err := os.Chmod(dst, mode); err != nil {
			return err
		}
		if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
			return fmt.Errorf("copy of %s does not match", src)
		}
		return nil
	}
	return fmt.Errorf("unexpected file type at %s", src)
}
