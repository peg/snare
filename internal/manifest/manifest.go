// Package manifest tracks what canaries have been planted and where. It is
// kept encrypted in the state directory so the folder does not read as a list
// of bait. The key sits beside it, so this hides the list from casual reads,
// not from a process that knows snare's format.
package manifest

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/peg/snare/internal/state"
)

const (
	dataFile       = "data"
	keyFile        = "data.key"
	legacyFile     = "manifest.json"
	currentVersion = 2
)

var aad = []byte("snare manifest v1")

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
	if err != nil || plain == nil {
		return m, err
	}
	var old Manifest
	if err := decode(plain, &old); err != nil {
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
	if m.Save() == nil {
		_ = os.Remove(legacyPath)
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
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(data)+aead.Overhead())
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
		return nil, errors.New("manifest corrupt or unreadable")
	}
	plain, err := aead.Open(nil, data[:n], data[n:], aad)
	if err != nil {
		return nil, errors.New("manifest corrupt or does not match its key")
	}
	return plain, nil
}

// cipherFor returns AES-256-GCM under the state folder's key. With create, a
// missing key is made exclusively so concurrent first runs agree on one.
func cipherFor(dir string, create bool) (cipher.AEAD, error) {
	path := filepath.Join(dir, keyFile)
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		key = make([]byte, 32)
		if _, err = rand.Read(key); err != nil {
			return nil, err
		}
		var f *os.File
		if f, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			_, err = f.Write(key)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		} else if errors.Is(err, os.ErrExist) {
			key, err = os.ReadFile(path)
		}
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("manifest key %s is missing; `snare scan` still finds planted canaries", path)
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("manifest key %s is corrupt", path)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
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
