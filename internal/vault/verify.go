package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Report is the result of Verify.
type Report struct {
	Entries  int
	Projects int
	Keys     int
	Machines map[string]uint64 // machine id → highest seq seen
	Problems []Problem
	Repaired []string
}

// Verify checks — and with repair=true, heals — a vault directory against its
// local shadow. It works even if the vault directory was completely destroyed,
// as long as this machine's shadow exists:
//
//   - manifest missing            → restored from shadow
//   - entry missing from vault    → restored from shadow
//   - entry missing from shadow   → backfilled (e.g. entries synced from
//     another machine)
//   - per-machine sequence gaps   → reported (an entry was destroyed and no
//     copy survives on this machine)
//   - tampered/renamed/forged     → reported (AEAD + filename cross-check)
//   - softened hardening          → immutable flag / 0444 re-asserted
func Verify(local *Local, dir string, repair bool) (*Report, error) {
	rep := &Report{Machines: map[string]uint64{}}
	absDir := abs(dir)

	// 1. Manifest: vault dir first, shadow fallback.
	m, err := readManifest(dir)
	if err != nil {
		vid := local.Config.Vaults[absDir]
		if vid == "" {
			return nil, fmt.Errorf("no vault at %s and no shadow is known for that path on this machine", dir)
		}
		raw, rerr := os.ReadFile(filepath.Join(local.ShadowDir(vid), ManifestName))
		if rerr != nil {
			return nil, fmt.Errorf("vault manifest is missing and its shadow is unreadable: %v", rerr)
		}
		rep.Problems = append(rep.Problems, Problem{ManifestName, "manifest missing from vault dir"})
		if repair {
			if err := writeImmutableIfMissing(filepath.Join(dir, ManifestName), raw); err != nil {
				return nil, err
			}
			rep.Repaired = append(rep.Repaired, "restored "+ManifestName+" from shadow")
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
	}
	key, err := loadKey(local, m.VaultID)
	if err != nil {
		return nil, err
	}
	if err := checkKey(m, key); err != nil {
		return nil, err
	}

	vDir := filepath.Join(dir, EntriesDir)
	sDir := filepath.Join(local.ShadowDir(m.VaultID), EntriesDir)

	vaultEntries, vProblems, err := loadEntriesDir(vDir, m.VaultID, key)
	if err != nil {
		return nil, err
	}
	shadowEntries, _, err := loadEntriesDir(sDir, m.VaultID, key)
	if err != nil {
		return nil, err
	}
	rep.Problems = append(rep.Problems, vProblems...)

	inVault := map[string]bool{}
	for _, e := range vaultEntries {
		inVault[e.Filename] = true
	}
	inShadow := map[string]bool{}
	for _, e := range shadowEntries {
		inShadow[e.Filename] = true
	}

	// 2. Entries present only in the shadow → the vault copy was destroyed.
	for _, e := range shadowEntries {
		if inVault[e.Filename] {
			continue
		}
		rep.Problems = append(rep.Problems, Problem{e.Filename, "entry missing from vault (copy exists in shadow)"})
		if repair {
			raw, err := os.ReadFile(filepath.Join(sDir, e.Filename))
			if err == nil && writeImmutableIfMissing(filepath.Join(vDir, e.Filename), raw) == nil {
				rep.Repaired = append(rep.Repaired, "restored "+e.Filename+" from shadow")
				inVault[e.Filename] = true
				vaultEntries = append(vaultEntries, e)
			}
		}
	}
	// 3. Entries the shadow lacks (e.g. synced in from another machine) → backfill.
	for _, e := range vaultEntries {
		if inShadow[e.Filename] {
			continue
		}
		if repair {
			raw, err := os.ReadFile(filepath.Join(vDir, e.Filename))
			if err == nil && writeImmutableIfMissing(filepath.Join(sDir, e.Filename), raw) == nil {
				rep.Repaired = append(rep.Repaired, "backfilled shadow copy of "+e.Filename)
				inShadow[e.Filename] = true
			}
		} else {
			rep.Problems = append(rep.Problems, Problem{e.Filename, "no shadow copy on this machine yet (verify --repair backfills)"})
		}
	}

	// 4. Per-machine gapless sequence check: a gap means an entry existed and
	// was destroyed, and no copy survives on this machine.
	seqs := map[string][]uint64{}
	for _, e := range vaultEntries {
		seqs[e.Machine] = append(seqs[e.Machine], e.Seq)
	}
	for mach, ss := range seqs {
		sort.Slice(ss, func(i, j int) bool { return ss[i] < ss[j] })
		var prev uint64
		for _, s := range ss {
			if s == prev {
				rep.Problems = append(rep.Problems, Problem{"", fmt.Sprintf("machine %s: duplicate seq %d (concurrent-writer anomaly)", mach, s)})
				continue
			}
			for g := prev + 1; g < s; g++ {
				rep.Problems = append(rep.Problems, Problem{"", fmt.Sprintf("machine %s: seq %d MISSING — an entry was destroyed and has no surviving copy here", mach, g)})
			}
			prev = s
		}
		rep.Machines[mach] = prev
	}

	// 5. Hardening: immutable flag + read-only perms on manifest and entries,
	// in both the vault dir and the shadow. Files that arrive via file sync
	// (iCloud, Dropbox) come in soft; re-assert.
	var targets []string
	targets = append(targets, filepath.Join(dir, ManifestName), filepath.Join(local.ShadowDir(m.VaultID), ManifestName))
	for name := range inVault {
		targets = append(targets, filepath.Join(vDir, name))
	}
	for name := range inShadow {
		targets = append(targets, filepath.Join(sDir, name))
	}
	softened := 0
	for _, p := range targets {
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if isImmutable(fi) {
			continue
		}
		if repair {
			_ = os.Chmod(p, 0o444)
			if setImmutable(p) == nil {
				rep.Repaired = append(rep.Repaired, "re-hardened "+filepath.Base(p))
			}
		} else {
			softened++
		}
	}
	if softened > 0 {
		rep.Problems = append(rep.Problems, Problem{"", fmt.Sprintf("%d file(s) not hardened (mutable) — verify --repair re-asserts flags", softened)})
	}

	sortEntries(vaultEntries)
	st := Fold(vaultEntries)
	rep.Entries = len(vaultEntries)
	rep.Projects = len(st)
	for _, ks := range st {
		rep.Keys += len(ks)
	}
	return rep, nil
}
