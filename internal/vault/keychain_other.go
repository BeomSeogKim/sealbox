//go:build !darwin

package vault

import "errors"

var errNoKeychain = errors.New("OS keychain integration is macOS-only for now; use --keyfile")

func keychainSet(vaultID, secretHex string) error { return errNoKeychain }
func keychainGet(vaultID string) (string, error)  { return "", errNoKeychain }
