// Package vault implements sealbox's append-only encrypted secret store.
//
// Design invariants (see DESIGN.md):
//
//   - Entry files are written exactly once, made read-only and (on macOS)
//     marked with the user-immutable flag. No code path in this package ever
//     rewrites, truncates or deletes an entry file.
//   - Deletion is soft: a tombstone entry is appended; history survives.
//   - The store is a CRDT-style grow-only set. Two copies of a vault directory
//     (e.g. synced via iCloud Drive) merge by file-level union; current state
//     is a fold over all entries ordered by (lamport, machine, seq).
//   - Every entry is bound to its vault, header and filename via AEAD
//     (AES-256-GCM) with the header as associated data, plus a content-hash
//     filename. Renamed, forged or cross-vault-spliced files fail to load.
package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// FormatVersion is the on-disk format version for manifests and entries.
	FormatVersion = 1
	// ManifestName is the write-once vault descriptor file name.
	ManifestName = "sealbox.json"
	// EntriesDir is the subdirectory holding append-only entry files.
	EntriesDir = "entries"

	entryExt = ".sbe"
)

// Manifest is the write-once vault descriptor stored inside the (synced)
// vault directory. It contains no secret material.
type Manifest struct {
	V             int    `json:"v"`
	VaultID       string `json:"vault_id"`
	KeyCheckNonce string `json:"keycheck_nonce"`
	KeyCheckCT    string `json:"keycheck_ct"`
	CreatedTS     string `json:"created_ts"`
}

// EntryFile is the on-disk envelope of a single append-only entry.
// Everything sensitive (op, project, key, value) lives inside CT.
type EntryFile struct {
	V       int    `json:"v"`
	Seq     uint64 `json:"seq"`     // per-machine, gapless — gaps mean destroyed entries
	Machine string `json:"machine"` // 8-hex machine id
	Lamport uint64 `json:"lamport"` // total order across machines
	TS      string `json:"ts"`      // RFC3339 UTC, informational
	Nonce   string `json:"nonce"`
	CT      string `json:"ct"`
}

// Payload is the plaintext content of an entry (encrypted on disk).
type Payload struct {
	Op      string `json:"op"` // "set" | "del"
	Project string `json:"project"`
	Key     string `json:"key"`
	Value   string `json:"value,omitempty"`
	Note    string `json:"note,omitempty"`
	Origin  string `json:"origin,omitempty"` // cli | mcp | import | restore
}

// Entry is a decoded, authenticated entry.
type Entry struct {
	EntryFile
	Payload
	Filename string
}

// Vault is an open handle to a vault directory plus this machine's local state.
type Vault struct {
	Dir      string
	Manifest Manifest
	Key      []byte
	Local    *Local
}

// Init creates a new vault at dir and stores its master key on this machine
// (macOS Keychain by default, local keyfile with useKeyfile).
func Init(local *Local, dir string, useKeyfile bool) (*Vault, error) {
	manifestPath := filepath.Join(dir, ManifestName)
	if _, err := os.Lstat(manifestPath); err == nil {
		return nil, fmt.Errorf("a vault already exists at %s", dir)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	vaultID := randHex(16)
	nonce, ct, err := seal(key, keycheckAAD(vaultID), keycheckPT(vaultID))
	if err != nil {
		return nil, err
	}
	m := Manifest{
		V:             FormatVersion,
		VaultID:       vaultID,
		KeyCheckNonce: b64(nonce),
		KeyCheckCT:    b64(ct),
		CreatedTS:     nowTS(),
	}
	// Store the key first: an orphaned keychain item is harmless, an
	// unreadable manifest with no key is not.
	if err := storeKey(local, vaultID, key, useKeyfile); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, EntriesDir), 0o700); err != nil {
		return nil, err
	}
	if err := writeImmutable(manifestPath, raw); err != nil {
		return nil, err
	}
	// Local shadow of the manifest: recovery source if the vault dir is destroyed.
	if err := writeImmutableIfMissing(filepath.Join(local.ShadowDir(vaultID), ManifestName), raw); err != nil {
		return nil, err
	}
	local.Config.Vaults[abs(dir)] = vaultID
	if local.Config.DefaultVault == "" {
		local.Config.DefaultVault = abs(dir)
	}
	if err := local.Save(); err != nil {
		return nil, err
	}
	return &Vault{Dir: dir, Manifest: m, Key: key, Local: local}, nil
}

// Open opens an existing vault whose key is already on this machine.
func Open(local *Local, dir string) (*Vault, error) {
	m, err := readManifest(dir)
	if err != nil {
		return nil, err
	}
	key, err := loadKey(local, m.VaultID)
	if err != nil {
		return nil, err
	}
	if err := checkKey(m, key); err != nil {
		return nil, err
	}
	// Track known vault paths so verify can find the shadow even after
	// the vault dir is destroyed.
	if local.Config.Vaults[abs(dir)] != m.VaultID {
		local.Config.Vaults[abs(dir)] = m.VaultID
		_ = local.Save()
	}
	return &Vault{Dir: dir, Manifest: m, Key: key, Local: local}, nil
}

// Join connects this machine to an existing (synced) vault directory using
// the master key obtained from `sealbox enroll` on another machine.
func Join(local *Local, dir string, key []byte, useKeyfile bool) (*Vault, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	m, err := readManifest(dir)
	if err != nil {
		return nil, err
	}
	if err := checkKey(m, key); err != nil {
		return nil, err
	}
	if err := storeKey(local, m.VaultID, key, useKeyfile); err != nil {
		return nil, err
	}
	local.Config.Vaults[abs(dir)] = m.VaultID
	if local.Config.DefaultVault == "" {
		local.Config.DefaultVault = abs(dir)
	}
	if err := local.Save(); err != nil {
		return nil, err
	}
	return &Vault{Dir: dir, Manifest: m, Key: key, Local: local}, nil
}

func readManifest(dir string) (Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return Manifest{}, fmt.Errorf("no vault at %s (missing %s)", dir, ManifestName)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return Manifest{}, fmt.Errorf("corrupt manifest at %s: %v", dir, err)
	}
	if m.V != FormatVersion {
		return Manifest{}, fmt.Errorf("unsupported vault format v%d (this sealbox speaks v%d)", m.V, FormatVersion)
	}
	return m, nil
}

func keycheckPT(vaultID string) []byte  { return []byte("sealbox-keycheck:" + vaultID) }
func keycheckAAD(vaultID string) []byte { return []byte("sealbox1-keycheck|" + vaultID) }

func checkKey(m Manifest, key []byte) error {
	nonce, err := unb64(m.KeyCheckNonce)
	if err != nil {
		return fmt.Errorf("corrupt manifest keycheck: %v", err)
	}
	ct, err := unb64(m.KeyCheckCT)
	if err != nil {
		return fmt.Errorf("corrupt manifest keycheck: %v", err)
	}
	pt, err := openSealed(key, keycheckAAD(m.VaultID), nonce, ct)
	if err != nil || string(pt) != string(keycheckPT(m.VaultID)) {
		return fmt.Errorf("master key does not match vault %s", m.VaultID[:8])
	}
	return nil
}

func entryAAD(vaultID string, seq uint64, machine string, lamport uint64, ts string) []byte {
	return []byte(fmt.Sprintf("sealbox%d|%s|%d|%s|%d|%s", FormatVersion, vaultID, seq, machine, lamport, ts))
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // kernel RNG failure is not recoverable
	}
	return hex.EncodeToString(b)
}

func shortHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:4])
}

func nowTS() string { return time.Now().UTC().Format(time.RFC3339) }

func abs(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return a
}
