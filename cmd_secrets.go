package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"sealbox/internal/dotenv"
	"sealbox/internal/vault"
)

func cmdSet(args []string) int {
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	note := fs.String("note", "", "optional note stored with this version")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return fail("usage: sealbox set PROJECT/KEY [--note N]  (value via hidden prompt or stdin)")
	}
	project, key, err := parseRef(pos[0])
	if err != nil {
		return fail("%v", err)
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	value, err := promptSecret("value for " + project + "/" + key)
	if err != nil {
		return fail("%v", err)
	}
	if value == "" {
		return fail("empty value (pipe it via stdin or type it at the prompt)")
	}
	if _, err := v.Append(vault.Payload{Op: "set", Project: project, Key: key, Value: value, Note: *note, Origin: "cli"}); err != nil {
		return fail("%v", err)
	}
	entries, _, _ := v.LoadAll()
	v.Local.Audit(vault.AuditRecord{Actor: "cli", Action: "set", Project: project, Keys: []string{key}, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	fmt.Printf("✓ %s/%s set (v%d)\n", project, key, setVersionCount(entries, project, key))
	return 0
}

func cmdGet(args []string) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	unsafe := fs.Bool("unsafe-plaintext", false, "allow in a non-interactive session (audited)")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return fail("usage: sealbox get PROJECT/KEY")
	}
	project, key, err := parseRef(pos[0])
	if err != nil {
		return fail("%v", err)
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	if !gatePlaintext(v.Local, "get", project, []string{key}, *unsafe) {
		return 1
	}
	entries, _, err := v.LoadAll()
	if err != nil {
		return fail("%v", err)
	}
	e, ok := vault.Fold(entries)[project][key]
	if !ok {
		return fail("%s/%s not found (see `sealbox ls %s`)", project, key, project)
	}
	fmt.Println(e.Value)
	return 0
}

func cmdRm(args []string) int {
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	yes := fs.Bool("yes", false, "skip confirmation")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		return fail("usage: sealbox rm PROJECT/KEY [--yes]")
	}
	project, key, err := parseRef(pos[0])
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
	if _, ok := vault.Fold(entries)[project][key]; !ok {
		return fail("%s/%s not found", project, key)
	}
	if !*yes {
		if !isCharDevice(os.Stdin) {
			return fail("non-interactive session: pass --yes (deletion is soft; history is kept)")
		}
		fmt.Fprintf(os.Stderr, "soft-delete %s/%s? History is kept and restorable. [y/N] ", project, key)
		var answer string
		fmt.Fscanln(os.Stdin, &answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			fmt.Fprintln(os.Stderr, "aborted")
			return 1
		}
	}
	if _, err := v.Append(vault.Payload{Op: "del", Project: project, Key: key, Origin: "cli"}); err != nil {
		return fail("%v", err)
	}
	v.Local.Audit(vault.AuditRecord{Actor: "cli", Action: "rm", Project: project, Keys: []string{key}, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	fmt.Printf("✓ %s/%s soft-deleted — restore anytime: sealbox history %s/%s\n", project, key, project, key)
	return 0
}

func cmdLs(args []string) int {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	entries, problems, err := v.LoadAll()
	if err != nil {
		return fail("%v", err)
	}
	if len(problems) > 0 {
		fmt.Fprintf(os.Stderr, "sealbox: warning: %d integrity problem(s) — run `sealbox verify`\n", len(problems))
	}
	st := vault.Fold(entries)
	filter := ""
	if len(pos) > 0 {
		filter = pos[0]
	}
	if filter != "" && st[filter] == nil {
		return fail("project %q not found", filter)
	}
	if len(st) == 0 {
		fmt.Println("vault is empty — add a secret: sealbox set PROJECT/KEY")
		return 0
	}
	var projects []string
	for p := range st {
		if filter == "" || p == filter {
			projects = append(projects, p)
		}
	}
	sort.Strings(projects)
	for _, p := range projects {
		keys := st[p]
		fmt.Printf("%s  (%d key%s)\n", p, len(keys), plural(len(keys)))
		var names []string
		for k := range keys {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			e := keys[k]
			fmt.Printf("  %-28s v%-3d %s  by %s\n", k, setVersionCount(entries, p, k), fmtTS(e.TS), e.Machine)
		}
	}
	return 0
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func cmdExport(args []string) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	project := fs.String("p", "", "project to export (required)")
	unsafe := fs.Bool("unsafe-plaintext", false, "allow in a non-interactive session (audited)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *project == "" {
		return fail("usage: sealbox export -p PROJECT")
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	entries, _, err := v.LoadAll()
	if err != nil {
		return fail("%v", err)
	}
	keys := vault.Fold(entries)[*project]
	if len(keys) == 0 {
		return fail("project %q has no keys", *project)
	}
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	if !gatePlaintext(v.Local, "export", *project, names, *unsafe) {
		return 1
	}
	for _, k := range names {
		fmt.Printf("%s=%s\n", k, dotenvQuote(keys[k].Value))
	}
	return 0
}

func cmdImport(args []string) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	project := fs.String("p", "", "project to import into (required)")
	pos, err := parseFlagsAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if *project == "" || len(pos) != 1 {
		return fail("usage: sealbox import FILE -p PROJECT   (FILE may be '-' for stdin)")
	}
	if !projRe.MatchString(*project) {
		return fail("invalid project name %q", *project)
	}
	src := pos[0]
	var data []byte
	if src == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(src)
	}
	if err != nil {
		return fail("%v", err)
	}
	kvs, err := dotenv.Parse(data)
	if err != nil {
		return fail("%s: %v", src, err)
	}
	if len(kvs) == 0 {
		return fail("%s: no KEY=VALUE assignments found", src)
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	var imported, skipped []string
	for _, kv := range kvs {
		if !keyRe.MatchString(kv.Key) || kv.Value == "" {
			skipped = append(skipped, fmt.Sprintf("%s (line %d)", kv.Key, kv.Line))
			continue
		}
		if _, err := v.Append(vault.Payload{Op: "set", Project: *project, Key: kv.Key, Value: kv.Value, Origin: "import"}); err != nil {
			return fail("importing %s: %v", kv.Key, err)
		}
		imported = append(imported, kv.Key)
	}
	v.Local.Audit(vault.AuditRecord{Actor: "cli", Action: "import", Project: *project, Keys: imported, Note: src, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	fmt.Printf("✓ imported %d key%s into %s: %s\n", len(imported), plural(len(imported)), *project, strings.Join(imported, ", "))
	if len(skipped) > 0 {
		fmt.Printf("  skipped %d (invalid key name or empty value): %s\n", len(skipped), strings.Join(skipped, ", "))
	}
	fmt.Println("  the source file was NOT modified — remove it yourself once you've verified with `sealbox run`.")
	return 0
}
