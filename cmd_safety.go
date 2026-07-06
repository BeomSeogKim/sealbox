package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"sealbox/internal/vault"
)

func cmdHistory(args []string) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return fail("usage: sealbox history PROJECT[/KEY]")
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	entries, _, err := v.LoadAll()
	if err != nil {
		return fail("%v", err)
	}
	arg := pos[0]
	if strings.Contains(arg, "/") {
		project, key, err := parseRef(arg)
		if err != nil {
			return fail("%v", err)
		}
		if !printKeyHistory(entries, project, key) {
			return fail("no history for %s/%s", project, key)
		}
		return 0
	}
	// Whole project: every key that ever existed in it.
	keys := map[string]bool{}
	for _, e := range entries {
		if e.Project == arg {
			keys[e.Key] = true
		}
	}
	if len(keys) == 0 {
		return fail("no history for project %q", arg)
	}
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		printKeyHistory(entries, arg, k)
	}
	return 0
}

func printKeyHistory(entries []vault.Entry, project, key string) bool {
	ops := vault.HistoryOf(entries, project, key)
	if len(ops) == 0 {
		return false
	}
	fmt.Printf("%s/%s\n", project, key)
	vn := 0
	for _, e := range ops {
		note := ""
		if e.Note != "" {
			note = "  — " + e.Note
		}
		switch e.Op {
		case "set":
			vn++
			fmt.Printf("  v%-3d set  %s  %s  fp:%s  [%s]%s\n", vn, fmtTS(e.TS), e.Machine, fp(e.Value), e.Origin, note)
		case "del":
			fmt.Printf("  ---  del  %s  %s  [%s]%s\n", fmtTS(e.TS), e.Machine, e.Origin, note)
		}
	}
	return true
}

func cmdRestore(args []string) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return fail("usage: sealbox restore PROJECT/KEY@vN   (see versions: sealbox history PROJECT/KEY)")
	}
	ref, ver, ok := strings.Cut(pos[0], "@")
	if !ok || !strings.HasPrefix(ver, "v") {
		return fail("expected PROJECT/KEY@vN, got %q", fs.Arg(0))
	}
	n, err := strconv.Atoi(strings.TrimPrefix(ver, "v"))
	if err != nil || n < 1 {
		return fail("bad version %q", ver)
	}
	project, key, err := parseRef(ref)
	if err != nil {
		return fail("%v", err)
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	entries, _, err := v.LoadAll()
	if err != nil {
		return fail("%v", err)
	}
	var sets []vault.Entry
	for _, e := range vault.HistoryOf(entries, project, key) {
		if e.Op == "set" {
			sets = append(sets, e)
		}
	}
	if n > len(sets) {
		return fail("%s/%s has only %d version(s)", project, key, len(sets))
	}
	old := sets[n-1]
	if _, err := v.Append(vault.Payload{Op: "set", Project: project, Key: key, Value: old.Value, Origin: "restore", Note: fmt.Sprintf("restored v%d (%s)", n, fmtTS(old.TS))}); err != nil {
		return fail("%v", err)
	}
	v.Local.Audit(vault.AuditRecord{Actor: "cli", Action: "restore", Project: project, Keys: []string{key}, Note: ver, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	fmt.Printf("✓ %s/%s restored to v%d (now v%d, fp:%s)\n", project, key, n, len(sets)+1, fp(old.Value))
	return 0
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	repair := fs.Bool("repair", false, "restore missing files from shadow, backfill shadow, re-assert immutability")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	local, err := openLocal()
	if err != nil {
		return fail("%v", err)
	}
	dir := resolveVaultDir(*vaultFlag, local)
	rep, err := vault.Verify(local, dir, *repair)
	if err != nil {
		return fail("%v", err)
	}
	for _, r := range rep.Repaired {
		fmt.Printf("  ✓ %s\n", r)
	}
	if *repair && len(rep.Repaired) > 0 {
		// Re-check so the summary reflects the healed state.
		rep, err = vault.Verify(local, dir, false)
		if err != nil {
			return fail("%v", err)
		}
	}
	status := "OK"
	if len(rep.Problems) > 0 {
		status = fmt.Sprintf("%d PROBLEM(S)", len(rep.Problems))
	}
	fmt.Printf("vault %s — %d entries, %d projects, %d keys\n", status, rep.Entries, rep.Projects, rep.Keys)
	var machines []string
	for m := range rep.Machines {
		machines = append(machines, m)
	}
	sort.Strings(machines)
	for _, m := range machines {
		fmt.Printf("  machine %s: entries up to seq %d, gapless\n", m, rep.Machines[m])
	}
	for _, p := range rep.Problems {
		if p.File != "" {
			fmt.Printf("  ✗ %s: %s\n", p.File, p.Desc)
		} else {
			fmt.Printf("  ✗ %s\n", p.Desc)
		}
	}
	if len(rep.Problems) > 0 {
		if !*repair {
			fmt.Println("  hint: sealbox verify --repair")
		}
		local.Audit(vault.AuditRecord{Actor: "cli", Action: "verify", Note: fmt.Sprintf("%d problems", len(rep.Problems)), TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
		return 1
	}
	local.Audit(vault.AuditRecord{Actor: "cli", Action: "verify", Note: "ok", TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	return 0
}

func cmdAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	n := fs.Int("n", 30, "number of recent records to show")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	local, err := openLocal()
	if err != nil {
		return fail("%v", err)
	}
	files := local.AuditFiles()
	if len(files) == 0 {
		fmt.Println("audit log is empty")
		return 0
	}
	var lines []string
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		fh.Close()
	}
	if len(lines) > *n {
		lines = lines[len(lines)-*n:]
	}
	for _, ln := range lines {
		var r vault.AuditRecord
		if err := json.Unmarshal([]byte(ln), &r); err != nil {
			continue
		}
		target := r.Project
		if len(r.Keys) == 1 {
			target = r.Project + "/" + r.Keys[0]
		} else if len(r.Keys) > 1 {
			target = fmt.Sprintf("%s (%d keys)", r.Project, len(r.Keys))
		}
		extra := ""
		if len(r.Cmd) > 0 {
			c := strings.Join(r.Cmd, " ")
			if len(c) > 40 {
				c = c[:37] + "..."
			}
			extra += "  cmd=" + c
		}
		if r.Exit != nil {
			extra += fmt.Sprintf("  exit=%d", *r.Exit)
		}
		if r.PComm != "" {
			extra += "  parent=" + r.PComm
		}
		if r.AgentEnv != "" {
			extra += " [" + r.AgentEnv + "]"
		}
		if r.Note != "" {
			extra += "  note=" + r.Note
		}
		fmt.Printf("%s  %-12s %-4s %-30s%s\n", fmtTS(r.TS), r.Action, r.Actor, target, extra)
	}
	return 0
}
