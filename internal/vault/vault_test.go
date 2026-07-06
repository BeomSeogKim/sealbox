package vault

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// testLocal builds an isolated Local home. Cleanup clears immutable flags so
// t.TempDir removal (which runs after, LIFO) can succeed.
func testLocal(t *testing.T) *Local {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	l, err := OpenLocal(home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ClearImmutableTree(home) })
	return l
}

func testVault(t *testing.T) *Vault {
	t.Helper()
	l := testLocal(t)
	dir := filepath.Join(t.TempDir(), "vault")
	t.Cleanup(func() { _ = ClearImmutableTree(dir) })
	v, err := Init(l, dir, true) // keyfile: tests must not touch the real Keychain
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustAppend(t *testing.T, v *Vault, p Payload) *Entry {
	t.Helper()
	e, err := v.Append(p)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRoundtripFoldAndOrder(t *testing.T) {
	v := testVault(t)
	mustAppend(t, v, Payload{Op: "set", Project: "a", Key: "K1", Value: "v1"})
	mustAppend(t, v, Payload{Op: "set", Project: "a", Key: "K2", Value: "other"})
	mustAppend(t, v, Payload{Op: "set", Project: "b", Key: "K3", Value: "third"})
	mustAppend(t, v, Payload{Op: "set", Project: "a", Key: "K1", Value: "v2"}) // update

	entries, problems, err := v.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %v", problems)
	}
	if len(entries) != 4 {
		t.Fatalf("want 4 entries, got %d", len(entries))
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].Lamport <= entries[i-1].Lamport {
			t.Fatalf("lamport not strictly increasing for single machine: %d then %d", entries[i-1].Lamport, entries[i].Lamport)
		}
	}
	st := Fold(entries)
	if got := st["a"]["K1"].Value; got != "v2" {
		t.Fatalf("fold: a/K1 = %q, want v2 (last writer wins)", got)
	}
	if len(st["a"]) != 2 || len(st["b"]) != 1 {
		t.Fatalf("fold shape wrong: %+v", st)
	}
}

func TestTombstoneSoftDeleteAndHistory(t *testing.T) {
	v := testVault(t)
	mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K", Value: "first"})
	mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K", Value: "second"})
	mustAppend(t, v, Payload{Op: "del", Project: "p", Key: "K"})

	entries, _, _ := v.LoadAll()
	if _, ok := Fold(entries)["p"]["K"]; ok {
		t.Fatal("deleted key still visible in fold")
	}
	hist := HistoryOf(entries, "p", "K")
	if len(hist) != 3 {
		t.Fatalf("history must keep everything: want 3 ops, got %d", len(hist))
	}
	if hist[0].Value != "first" {
		t.Fatal("oldest value lost from history")
	}
	// Restore = append the old value as a new set.
	mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K", Value: hist[0].Value, Origin: "restore"})
	entries, _, _ = v.LoadAll()
	if got := Fold(entries)["p"]["K"].Value; got != "first" {
		t.Fatalf("restore failed: got %q", got)
	}
}

// TestTwoMachinesSharedDir simulates the iCloud model: two machines (two
// Local homes) appending to the same synced vault directory.
func TestTwoMachinesSharedDir(t *testing.T) {
	v1 := testVault(t)
	mustAppend(t, v1, Payload{Op: "set", Project: "p", Key: "A", Value: "from-machine-1"})

	l2 := testLocal(t)
	if l2.Config.MachineID == v1.Local.Config.MachineID {
		t.Fatal("test setup: machine ids collided")
	}
	// Wrong key must be rejected.
	wrong := make([]byte, 32)
	if _, err := Join(l2, v1.Dir, wrong, true); err == nil {
		t.Fatal("join accepted a wrong master key")
	}
	// Right key (as the human would type it, with dashes).
	key, err := ParseKeyHex(FormatKeyHex(v1.Key))
	if err != nil {
		t.Fatal(err)
	}
	v2, err := Join(l2, v1.Dir, key, true)
	if err != nil {
		t.Fatal(err)
	}
	mustAppend(t, v2, Payload{Op: "set", Project: "p", Key: "B", Value: "from-machine-2"})
	mustAppend(t, v2, Payload{Op: "set", Project: "p", Key: "A", Value: "overridden-by-2"})

	entries, problems, err := v1.LoadAll()
	if err != nil || len(problems) != 0 {
		t.Fatalf("load: %v %v", err, problems)
	}
	st := Fold(entries)
	if st["p"]["A"].Value != "overridden-by-2" || st["p"]["B"].Value != "from-machine-2" {
		t.Fatalf("cross-machine fold wrong: %+v", st["p"])
	}
	machines := map[string]bool{}
	for _, e := range entries {
		machines[e.Machine] = true
	}
	if len(machines) != 2 {
		t.Fatalf("expected entries from 2 machines, got %d", len(machines))
	}
}

func TestForgedAndRenamedFilesAreRejected(t *testing.T) {
	v := testVault(t)
	good := mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K", Value: "real"})

	entriesDir := filepath.Join(v.Dir, EntriesDir)
	// Forged file: attacker-invented content under a plausible name.
	forged := filepath.Join(entriesDir, "00000099-deadbeef-cafebabe.sbe")
	if err := os.WriteFile(forged, []byte(`{"v":1,"seq":99,"machine":"deadbeef","lamport":99,"ts":"2026-01-01T00:00:00Z","nonce":"AAAA","ct":"AAAA"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// Renamed file: copy a real entry under a different name.
	raw, err := os.ReadFile(filepath.Join(entriesDir, good.Filename))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entriesDir, "00000042-"+good.Machine+"-12345678.sbe"), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	entries, problems, err := v.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Value != "real" {
		t.Fatalf("forged/renamed files leaked into entries: %+v", entries)
	}
	if len(problems) != 2 {
		t.Fatalf("want 2 problems (forged + renamed), got %d: %v", len(problems), problems)
	}
}

func TestVerifyRestoresDestroyedEntryFromShadow(t *testing.T) {
	v := testVault(t)
	mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K1", Value: "one"})
	victim := mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K2", Value: "two"})
	mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K3", Value: "three"})

	// Simulate a hostile/buggy process force-deleting one entry.
	victimPath := filepath.Join(v.Dir, EntriesDir, victim.Filename)
	_ = clearImmutable(victimPath)
	if err := os.Remove(victimPath); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(v.Local, v.Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range rep.Problems {
		if p.File == victim.Filename && strings.Contains(p.Desc, "missing from vault") {
			found = true
		}
	}
	if !found {
		t.Fatalf("verify did not flag the destroyed entry: %+v", rep.Problems)
	}

	if _, err := Verify(v.Local, v.Dir, true); err != nil {
		t.Fatal(err)
	}
	rep, err = Verify(v.Local, v.Dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Problems) != 0 {
		t.Fatalf("problems remain after repair: %+v", rep.Problems)
	}
	entries, _, _ := v.LoadAll()
	if got := Fold(entries)["p"]["K2"].Value; got != "two" {
		t.Fatalf("restored entry wrong: %q", got)
	}
}

// TestDisasterRecovery wipes the entire vault directory (the "agent ran
// rm -rf with flags cleared" scenario) and rebuilds it from the shadow.
func TestDisasterRecovery(t *testing.T) {
	v := testVault(t)
	mustAppend(t, v, Payload{Op: "set", Project: "infra", Key: "DB_URL", Value: "postgres://x"})
	mustAppend(t, v, Payload{Op: "set", Project: "app", Key: "TOKEN", Value: "tok-123"})
	before, _, _ := v.LoadAll()

	if err := ClearImmutableTree(v.Dir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(v.Dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(v.Dir); err == nil {
		t.Fatal("test setup: vault dir still exists")
	}

	rep, err := Verify(v.Local, v.Dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != len(before) {
		t.Fatalf("recovered %d entries, want %d", rep.Entries, len(before))
	}
	v2, err := Open(v.Local, v.Dir)
	if err != nil {
		t.Fatal(err)
	}
	after, problems, _ := v2.LoadAll()
	if len(problems) != 0 || len(after) != len(before) {
		t.Fatalf("recovery incomplete: %d entries, problems %v", len(after), problems)
	}
	st := Fold(after)
	if st["infra"]["DB_URL"].Value != "postgres://x" || st["app"]["TOKEN"].Value != "tok-123" {
		t.Fatal("recovered values wrong")
	}
}

func TestWriteImmutableRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { _ = ClearImmutableTree(dir) })
	p := filepath.Join(dir, "x")
	if err := writeImmutable(p, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := writeImmutable(p, []byte("two")); err == nil {
		t.Fatal("writeImmutable overwrote an existing file")
	}
}

func TestImmutableFlagBlocksDeletion(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("BSD file flags are darwin-only")
	}
	v := testVault(t)
	e := mustAppend(t, v, Payload{Op: "set", Project: "p", Key: "K", Value: "guarded"})
	p := filepath.Join(v.Dir, EntriesDir, e.Filename)
	if err := os.Remove(p); err == nil {
		t.Fatal("os.Remove succeeded on an immutable entry — uchg not applied")
	}
	if err := os.WriteFile(p, []byte("clobber"), 0o644); err == nil {
		t.Fatal("overwrite succeeded on an immutable entry — uchg not applied")
	}
}

func TestKeyPhraseRoundtrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i * 7)
	}
	got, err := ParseKeyHex(FormatKeyHex(key))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got) != hex.EncodeToString(key) {
		t.Fatal("key phrase roundtrip mismatch")
	}
	if _, err := ParseKeyHex("zz"); err == nil {
		t.Fatal("accepted junk key")
	}
}
