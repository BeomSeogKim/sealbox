package vault

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// storeKey stores the master key on this machine: macOS Keychain by default,
// or a 0400 keyfile under the local sealbox home (never inside the synced
// vault directory) with useKeyfile.
func storeKey(local *Local, vaultID string, key []byte, useKeyfile bool) error {
	if !useKeyfile {
		if err := keychainSet(vaultID, hex.EncodeToString(key)); err != nil {
			return fmt.Errorf("%v\n  hint: pass --keyfile to store the key in a local file instead", err)
		}
		local.Config.KeyStore[vaultID] = "keychain"
		return nil
	}
	p := local.keyfilePath(vaultID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p, []byte(hex.EncodeToString(key)+"\n"), 0o400); err != nil {
		return err
	}
	local.Config.KeyStore[vaultID] = "keyfile"
	return nil
}

// loadKey retrieves the master key for a vault from this machine's key store.
func loadKey(local *Local, vaultID string) ([]byte, error) {
	decode := func(s string) ([]byte, error) {
		k, err := hex.DecodeString(strings.TrimSpace(s))
		if err != nil || len(k) != 32 {
			return nil, errors.New("malformed key material in key store")
		}
		return k, nil
	}
	if local.Config.KeyStore[vaultID] != "keyfile" {
		if s, err := keychainGet(vaultID); err == nil {
			return decode(s)
		}
	}
	raw, err := os.ReadFile(local.keyfilePath(vaultID))
	if err != nil {
		return nil, fmt.Errorf("no master key for vault %s on this machine — run `sealbox enroll` on an enrolled machine, then `sealbox join` here", short8(vaultID))
	}
	return decode(string(raw))
}

// ParseKeyHex parses user-entered key material, tolerating the dashes and
// whitespace that `sealbox enroll` prints.
func ParseKeyHex(s string) ([]byte, error) {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			b.WriteRune(r)
		case r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r':
		default:
			return nil, fmt.Errorf("unexpected character %q in key", r)
		}
	}
	k, err := hex.DecodeString(strings.ToLower(b.String()))
	if err != nil || len(k) != 32 {
		return nil, errors.New("key must be 64 hex characters (32 bytes)")
	}
	return k, nil
}

// FormatKeyHex renders a key the way `sealbox enroll` displays it.
func FormatKeyHex(key []byte) string {
	h := hex.EncodeToString(key)
	var parts []string
	for i := 0; i < len(h); i += 8 {
		parts = append(parts, h[i:i+8])
	}
	return strings.Join(parts, "-")
}

func short8(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
