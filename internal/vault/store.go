package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// writeImmutable writes data to path exactly once: temp file + fsync + atomic
// rename, then read-only permissions and (on macOS) the user-immutable flag.
// It refuses to overwrite an existing file — there is deliberately no code
// path in sealbox that can rewrite an entry.
func writeImmutable(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("refusing to overwrite existing file %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp-" + randHex(4)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o444); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	// Best-effort: some filesystems/sync services don't support BSD flags.
	// verify --repair re-asserts the flag wherever possible.
	_ = setImmutable(path)
	return nil
}

func writeImmutableIfMissing(path string, data []byte) error {
	if _, err := os.Lstat(path); err == nil {
		return nil
	}
	return writeImmutable(path, data)
}

// Append seals a payload and writes it as a new immutable entry, plus a local
// shadow copy for disaster recovery. It never modifies existing files.
// A per-vault local flock serializes same-machine writers; cross-machine
// concurrency is safe by construction (distinct machine ids → distinct names).
func (v *Vault) Append(p Payload) (*Entry, error) {
	unlock, err := v.lockLocal()
	if err != nil {
		return nil, err
	}
	defer unlock()

	entries, _, err := v.LoadAll()
	if err != nil {
		return nil, err
	}
	me := v.Local.Config.MachineID
	var seq, lamport uint64
	for _, e := range entries {
		if e.Machine == me && e.Seq > seq {
			seq = e.Seq
		}
		if e.Lamport > lamport {
			lamport = e.Lamport
		}
	}
	// Also scan raw filenames: even if one of our old entries is unreadable,
	// we must never reuse its sequence number.
	if fnSeq := maxSeqFromNames(filepath.Join(v.Dir, EntriesDir), me); fnSeq > seq {
		seq = fnSeq
	}
	seq++
	lamport++

	ts := nowTS()
	pt, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	nonce, ct, err := seal(v.Key, entryAAD(v.Manifest.VaultID, seq, me, lamport, ts), pt)
	if err != nil {
		return nil, err
	}
	ef := EntryFile{V: FormatVersion, Seq: seq, Machine: me, Lamport: lamport, TS: ts, Nonce: b64(nonce), CT: b64(ct)}
	raw, err := json.Marshal(ef)
	if err != nil {
		return nil, err
	}
	name := entryFilename(seq, me, raw)
	if err := writeImmutable(filepath.Join(v.Dir, EntriesDir, name), raw); err != nil {
		return nil, err
	}
	if err := writeImmutableIfMissing(filepath.Join(v.Local.ShadowDir(v.Manifest.VaultID), EntriesDir, name), raw); err != nil {
		fmt.Fprintf(os.Stderr, "sealbox: warning: could not write shadow copy: %v\n", err)
	}
	return &Entry{EntryFile: ef, Payload: p, Filename: name}, nil
}

func entryFilename(seq uint64, machine string, raw []byte) string {
	return fmt.Sprintf("%08d-%s-%s%s", seq, machine, shortHash(raw), entryExt)
}

// parseEntryName extracts (seq, machine) from an entry filename.
func parseEntryName(name string) (seq uint64, machine string, ok bool) {
	base, found := strings.CutSuffix(name, entryExt)
	if !found {
		return 0, "", false
	}
	parts := strings.Split(base, "-")
	if len(parts) != 3 {
		return 0, "", false
	}
	n, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return 0, "", false
	}
	return n, parts[1], true
}

func maxSeqFromNames(dir, machine string) uint64 {
	des, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var max uint64
	for _, de := range des {
		if seq, m, ok := parseEntryName(de.Name()); ok && m == machine && seq > max {
			max = seq
		}
	}
	return max
}

// Problem describes an integrity issue found while reading the store.
type Problem struct {
	File string
	Desc string
}

// LoadAll reads, authenticates and orders every entry in the vault directory.
// Undecodable or tampered files are reported as Problems, never silently
// skipped and never fatal for the rest of the store.
func (v *Vault) LoadAll() ([]Entry, []Problem, error) {
	return loadEntriesDir(filepath.Join(v.Dir, EntriesDir), v.Manifest.VaultID, v.Key)
}

func loadEntriesDir(dir, vaultID string, key []byte) ([]Entry, []Problem, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var entries []Entry
	var problems []Problem
	for _, de := range des {
		name := de.Name()
		if strings.HasPrefix(name, ".") { // .DS_Store, iCloud placeholders' metadata
			continue
		}
		if de.IsDir() || !strings.HasSuffix(name, entryExt) {
			problems = append(problems, Problem{name, "unexpected file in entries dir"})
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			problems = append(problems, Problem{name, "unreadable: " + err.Error()})
			continue
		}
		e, err := decodeEntry(name, raw, vaultID, key)
		if err != nil {
			problems = append(problems, Problem{name, err.Error()})
			continue
		}
		entries = append(entries, *e)
	}
	sortEntries(entries)
	return entries, problems, nil
}

func decodeEntry(name string, raw []byte, vaultID string, key []byte) (*Entry, error) {
	var ef EntryFile
	if err := json.Unmarshal(raw, &ef); err != nil {
		return nil, fmt.Errorf("corrupt entry: %v", err)
	}
	if ef.V != FormatVersion {
		return nil, fmt.Errorf("unsupported entry version %d", ef.V)
	}
	// The filename commits to the sealed header and content hash: a renamed
	// or forged file cannot masquerade as a valid entry.
	if want := entryFilename(ef.Seq, ef.Machine, raw); want != name {
		return nil, fmt.Errorf("filename mismatch (expected %s) — renamed or forged", want)
	}
	nonce, err := unb64(ef.Nonce)
	if err != nil {
		return nil, fmt.Errorf("corrupt entry nonce: %v", err)
	}
	ct, err := unb64(ef.CT)
	if err != nil {
		return nil, fmt.Errorf("corrupt entry ciphertext: %v", err)
	}
	pt, err := openSealed(key, entryAAD(vaultID, ef.Seq, ef.Machine, ef.Lamport, ef.TS), nonce, ct)
	if err != nil {
		return nil, err
	}
	var p Payload
	if err := json.Unmarshal(pt, &p); err != nil {
		return nil, fmt.Errorf("corrupt payload: %v", err)
	}
	return &Entry{EntryFile: ef, Payload: p, Filename: name}, nil
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.Lamport != b.Lamport {
			return a.Lamport < b.Lamport
		}
		if a.Machine != b.Machine {
			return a.Machine < b.Machine
		}
		return a.Seq < b.Seq
	})
}

// State maps project → key → the latest live "set" entry.
type State map[string]map[string]Entry

// Fold replays the ordered entry log into current state. Tombstones hide
// keys from the state but never erase history.
func Fold(entries []Entry) State {
	st := State{}
	for _, e := range entries {
		switch e.Op {
		case "set":
			m := st[e.Project]
			if m == nil {
				m = map[string]Entry{}
				st[e.Project] = m
			}
			m[e.Key] = e
		case "del":
			if m := st[e.Project]; m != nil {
				delete(m, e.Key)
				if len(m) == 0 {
					delete(st, e.Project)
				}
			}
		}
	}
	return st
}

// HistoryOf returns every op for project/key in fold order.
func HistoryOf(entries []Entry, project, key string) []Entry {
	var out []Entry
	for _, e := range entries {
		if e.Project == project && e.Key == key {
			out = append(out, e)
		}
	}
	return out
}

func (v *Vault) lockLocal() (func(), error) {
	p := v.Local.lockPath(v.Manifest.VaultID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// ClearImmutableTree removes immutable flags and read-only permissions from
// every file under dir so the tree can be deleted. Intentional teardown and
// tests only — regular sealbox operation never calls this.
func ClearImmutableTree(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		_ = clearImmutable(p)
		if !d.IsDir() {
			_ = os.Chmod(p, 0o600)
		}
		return nil
	})
}
