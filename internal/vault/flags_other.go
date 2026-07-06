//go:build !darwin

package vault

import "os"

// BSD file flags are unavailable on this platform (Linux chattr +i needs
// root). Immutability degrades to 0444 permissions; verify still detects
// destroyed entries via sequence gaps, and the shadow still heals them.
func setImmutable(path string) error   { return nil }
func clearImmutable(path string) error { return nil }
func isImmutable(fi os.FileInfo) bool  { return true }
