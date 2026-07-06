//go:build darwin

package vault

import (
	"fmt"
	"os/exec"
	"strings"
)

const keychainService = "sealbox"

// keychainSet stores the master key in the login Keychain via /usr/bin/security.
// Arguments are passed as argv (no shell), so no quoting issues.
func keychainSet(vaultID, secretHex string) error {
	out, err := exec.Command("/usr/bin/security", "add-generic-password",
		"-a", vaultID,
		"-s", keychainService,
		"-l", "sealbox vault "+short8(vaultID),
		"-w", secretHex,
		"-U").CombinedOutput()
	if err != nil {
		return fmt.Errorf("keychain write failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func keychainGet(vaultID string) (string, error) {
	out, err := exec.Command("/usr/bin/security", "find-generic-password",
		"-a", vaultID,
		"-s", keychainService,
		"-w").Output()
	if err != nil {
		return "", fmt.Errorf("keychain read failed (item missing or keychain locked)")
	}
	return strings.TrimSpace(string(out)), nil
}
