// Package manifest tracks what canaries have been planted and where. It is
// kept encrypted in the state directory so the folder does not read as a list
// of bait. The key sits beside it, so this hides the list from casual reads,
// not from a process that knows snare's format.
package manifest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/peg/snare/internal/state"
)

const (
	dataFile       = "sealed"
	keyFile        = "sealed.key"
	legacyFile     = "manifest.json"
	currentVersion = 2
)

// ErrUnreadable marks a manifest that the key beside it cannot open.
var ErrUnreadable = errors.New("manifest unreadable")

type unreadable string

func (e unreadable) Error() string      { return string(e) }
func (unreadable) Is(target error) bool { return target == ErrUnreadable }

var (
	aad = []byte("snare manifest")
	// tombstone replaces a migrated manifest.json so an older binary refuses
	// to run instead of treating the machine as unarmed.
	tombstone = []byte(`{"version":3,"canaries":[]}`)
)

// Mode describes how bait was written to disk.
type Mode string

const (
	ModeAppend  Mode = "append"  // appended to an existing file (e.g. ~/.aws/credentials)
	ModeNewFile Mode = "newfile" // created as a new file (e.g. GCP JSON, .env)
)

// Canary represents a single planted canary artifact.
type Canary struct {
	ID             string     `json:"id"`              // unique token ID (matches snare.sh token)
	Type           string     `json:"type"`            // aws, github, stripe, gcp, generic
	Label          string     `json:"label,omitempty"` // user-supplied label (e.g. "openclaw")
	Path           string     `json:"path"`            // absolute path where bait was planted
	Mode           Mode       `json:"mode"`            // "append" or "newfile"
	Content        string     `json:"content"`         // exact bytes written to disk
	ContentHash    string     `json:"content_hash"`    // SHA-256 of Content — used for teardown verification
	PlantedAt      time.Time  `json:"planted_at"`
	LastSeen       *time.Time `json:"last_seen,omitempty"` // populated via snare.sh API on snare status
	Active         bool       `json:"active"`
	InactiveReason string     `json:"inactive_reason,omitempty"` // "teardown" | "uninstall" | "manual"
	InactiveAt     *time.Time `json:"inactive_at,omitempty"`
}

// HashContent returns the SHA-256 hex digest of s.
func HashContent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum)
}

// Manifest is the full set of planted canaries for this machine.
type Manifest struct {
	Version  int      `json:"version"`
	DeviceID string   `json:"device_id"`
	Canaries []Canary `json:"canaries"`
}

// Load reads the manifest, folding in and encrypting a plaintext one left by
// an older release. Returns an empty manifest (not an error) if none exists.
func Load() (*Manifest, error) {
	m := &Manifest{Version: currentVersion}
	dir, err := state.Dir()
	if err != nil || dir == "" {
		return m, err
	}
	sealed, err := readFile(filepath.Join(dir, dataFile))
	if err == nil && sealed != nil {
		var plain []byte
		if plain, err = open(dir, sealed); err == nil {
			err = decode(plain, m)
		}
	}
	if err != nil {
		return nil, err
	}

	legacyPath := filepath.Join(dir, legacyFile)
	plain, err := readFile(legacyPath)
	if err != nil || plain == nil || bytes.Equal(bytes.TrimSpace(plain), tombstone) {
		return m, err
	}
	var old Manifest
	if err := decode(plain, &old); err != nil {
		if sealed != nil {
			return m, nil
		}
		return nil, err
	}
	for _, c := range old.Canaries {
		if m.FindByID(c.ID) == nil {
			m.Canaries = append(m.Canaries, c)
		}
	}
	if m.DeviceID == "" {
		m.DeviceID = old.DeviceID
	}
	// A failed migration leaves the plaintext in place for the next run.
	if m.Save() == nil && state.WriteFile(legacyPath, tombstone) == nil {
		leftovers, _ := filepath.Glob(legacyPath + ".*.tmp")
		for _, f := range leftovers {
			_ = os.Remove(f)
		}
	}
	return m, nil
}

func readFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func decode(data []byte, m *Manifest) error {
	if err := json.Unmarshal(data, m); err != nil {
		return fmt.Errorf("manifest corrupt or unreadable: %w", err)
	}
	if m.Version > currentVersion {
		return fmt.Errorf("manifest version %d is newer than this binary supports (%d) — upgrade snare", m.Version, currentVersion)
	}
	return nil
}

// Save encrypts and writes the manifest atomically.
func (m *Manifest) Save() error {
	dir, err := state.Ensure()
	if err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	aead, err := cipherFor(dir, true)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	return state.WriteFile(filepath.Join(dir, dataFile), aead.Seal(nonce, nonce, data, aad))
}

func open(dir string, data []byte) ([]byte, error) {
	aead, err := cipherFor(dir, false)
	if err != nil {
		return nil, err
	}
	n := aead.NonceSize()
	if len(data) < n {
		return nil, unreadable("manifest corrupt or unreadable")
	}
	plain, err := aead.Open(nil, data[:n], data[n:], aad)
	if err != nil {
		return nil, unreadable("manifest corrupt or does not match its key")
	}
	return plain, nil
}

// cipherFor returns AES-256-GCM under the state folder's key, making the key
// first when create is set.
func cipherFor(dir string, create bool) (cipher.AEAD, error) {
	path := filepath.Join(dir, keyFile)
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		if err = newKey(path); err == nil || errors.Is(err, os.ErrExist) {
			key, err = os.ReadFile(path)
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, unreadable(fmt.Sprintf("manifest key %s is missing; run `snare restore <file>` with a backup, or `snare scan` to list canaries", path))
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, unreadable(fmt.Sprintf("manifest key %s is corrupt", path))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// newKey publishes a synced key by hard link, so the file is complete when it
// appears and concurrent first runs all keep the one that linked first.
func newKey(path string) error {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), keyFile+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(key)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

// ParseBackup decodes a manifest from a backup and checks each canary is one
// that teardown can only match against bait snare planted.
func ParseBackup(data []byte) (*Manifest, error) {
	var b Manifest
	if err := decode(data, &b); err != nil {
		return nil, err
	}
	for _, c := range b.Canaries {
		switch {
		case c.ID == "" || (c.Mode != ModeAppend && c.Mode != ModeNewFile) || HashContent(c.Content) != c.ContentHash || !strings.Contains(c.Content, c.ID):
			return nil, fmt.Errorf("backup canary %q is malformed", c.ID)
		case !filepath.IsAbs(c.Path):
			return nil, fmt.Errorf("backup canary path %s is not absolute here; was the backup made on another OS?", c.Path)
		}
	}
	return &b, nil
}

// Restore adds the canaries in b, from ParseBackup, that are not already
// recorded, and returns how many it added. A manifest that its key cannot
// open is replaced, since nothing can read it.
func Restore(b *Manifest) (int, error) {
	m, err := Load()
	if errors.Is(err, ErrUnreadable) {
		var dir string
		if dir, err = state.Ensure(); err != nil {
			return 0, err
		}
		for _, f := range []string{dataFile, keyFile} {
			if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return 0, err
			}
		}
		m = &Manifest{Version: currentVersion}
	} else if err != nil {
		return 0, err
	}
	if m.DeviceID != "" && b.DeviceID != "" && m.DeviceID != b.DeviceID {
		return 0, fmt.Errorf("this manifest is device %s, the backup is device %s", m.DeviceID, b.DeviceID)
	}
	added := 0
	for _, c := range b.Canaries {
		if m.FindByID(c.ID) == nil {
			m.Canaries = append(m.Canaries, c)
			added++
		}
	}
	if m.DeviceID == "" {
		m.DeviceID = b.DeviceID
	}
	return added, m.Save()
}

// AddPending writes a canary in pending state before bait is written to disk.
// Call Activate(id) after successfully writing bait.
// This ensures orphaned bait (bait on disk with no manifest record) can't happen.
func (m *Manifest) AddPending(c Canary) error {
	c.Active = false
	c.InactiveReason = "pending"
	m.Canaries = append(m.Canaries, c)
	return m.Save()
}

// Activate marks a pending canary as active after bait is successfully written.
func (m *Manifest) Activate(id string) error {
	c := m.FindByID(id)
	if c == nil {
		return fmt.Errorf("canary %s not found in manifest", id)
	}
	c.Active = true
	c.InactiveReason = ""
	return m.Save()
}

// Add adds a canary to the manifest and saves.
// Prefer AddPending + Activate for transactional safety.
func (m *Manifest) Add(c Canary) error {
	m.Canaries = append(m.Canaries, c)
	return m.Save()
}

// Pending returns canaries stuck in pending state (bait write may have failed).
func (m *Manifest) Pending() []Canary {
	var pending []Canary
	for _, c := range m.Canaries {
		if !c.Active && c.InactiveReason == "pending" {
			pending = append(pending, c)
		}
	}
	return pending
}

// FindByID returns a pointer to the canary with the given ID, or nil.
func (m *Manifest) FindByID(id string) *Canary {
	for i := range m.Canaries {
		if m.Canaries[i].ID == id {
			return &m.Canaries[i]
		}
	}
	return nil
}

// Deactivate marks a canary inactive with a reason and saves.
// Returns an error if the ID is not found.
func (m *Manifest) Deactivate(id string, reason string) error {
	c := m.FindByID(id)
	if c == nil {
		return fmt.Errorf("canary %s not found in manifest", id)
	}
	now := time.Now()
	c.Active = false
	c.InactiveReason = reason
	c.InactiveAt = &now
	return m.Save()
}

// Remove deletes a canary from the manifest entirely and saves.
// Prefer Deactivate for audit trails; use Remove only for uninstall.
func (m *Manifest) Remove(id string) error {
	filtered := make([]Canary, 0, len(m.Canaries))
	found := false
	for _, c := range m.Canaries {
		if c.ID == id {
			found = true
			continue
		}
		filtered = append(filtered, c)
	}
	if !found {
		return fmt.Errorf("canary %s not found in manifest", id)
	}
	m.Canaries = filtered
	return m.Save()
}

// Active returns only currently active canaries.
func (m *Manifest) Active() []Canary {
	var active []Canary
	for _, c := range m.Canaries {
		if c.Active {
			active = append(active, c)
		}
	}
	return active
}
