//go:build darwin

package vault

import (
	"os"
	"syscall"
)

// ufImmutable is UF_IMMUTABLE from <sys/stat.h>: the BSD user-immutable flag.
// While set, the file cannot be written, truncated, renamed or unlinked —
// not even by its owner — until the flag is explicitly cleared with chflags.
const ufImmutable = 0x2

func setImmutable(path string) error   { return syscall.Chflags(path, ufImmutable) }
func clearImmutable(path string) error { return syscall.Chflags(path, 0) }

func isImmutable(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Flags&ufImmutable != 0
}
