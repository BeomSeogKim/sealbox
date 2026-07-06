package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"sealbox/internal/redact"
	"sealbox/internal/vault"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func cmdRun(args []string) int {
	// Split our flags from the child's argv at "--" before flag parsing, so
	// the child's own flags are never interpreted by sealbox.
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		return fail("usage: sealbox run -p PROJECT [--redact] -- CMD [ARGS...]")
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var projects multiFlag
	fs.Var(&projects, "p", "project to inject (repeatable; later projects override on key conflicts)")
	fs.Var(&projects, "project", "alias of -p")
	redactOut := fs.Bool("redact", false, "mask secret values in the command's output")
	vaultFlag := fs.String("vault", "", "vault directory")
	allowEmpty := fs.Bool("allow-empty", false, "run even if a project has no keys yet")
	if err := fs.Parse(args[:sep]); err != nil {
		return 2
	}
	argv := args[sep+1:]
	if len(argv) == 0 {
		return fail("no command after --")
	}
	if len(projects) == 0 {
		return fail("at least one -p PROJECT is required")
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
	env, secrets, keys, err := buildEnv(vault.Fold(entries), projects, *allowEmpty)
	if err != nil {
		return fail("%v", err)
	}
	exit := execChild(argv, env, *redactOut, secrets, "")
	note := ""
	if *redactOut {
		note = "redacted"
	}
	v.Local.Audit(vault.AuditRecord{
		Actor: "cli", Action: "run", Project: strings.Join(projects, ","), Keys: keys,
		Cmd: argv, Exit: &exit, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker(), Note: note,
	})
	return exit
}

// buildEnv extends the parent environment with the selected projects' secrets.
// Returns the env, a label→value map for redaction, and the injected key list.
func buildEnv(st vault.State, projects []string, allowEmpty bool) ([]string, map[string]string, []string, error) {
	env := os.Environ()
	secrets := map[string]string{}
	var keys []string
	for _, p := range projects {
		ks := st[p]
		if len(ks) == 0 && !allowEmpty {
			return nil, nil, nil, fmt.Errorf("project %q has no keys (see `sealbox ls`; --allow-empty to run anyway)", p)
		}
		for k, e := range ks {
			env = append(env, k+"="+e.Value) // duplicates: last one wins (os/exec guarantees this)
			secrets["[SEALBOX:"+p+"/"+k+"]"] = e.Value
			keys = append(keys, p+"/"+k)
		}
	}
	sort.Strings(keys)
	return env, secrets, keys, nil
}

// execChild runs argv with env, forwarding signals and the exit code.
// With redactOut, the child's stdout/stderr are piped through redactors.
func execChild(argv, env []string, redactOut bool, secrets map[string]string, dir string) int {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = dir
	cmd.Stdin = os.Stdin
	var flushers []*redact.Redactor
	if redactOut {
		ro := redact.New(os.Stdout, secrets)
		re := redact.New(os.Stderr, secrets)
		cmd.Stdout, cmd.Stderr = ro, re
		flushers = append(flushers, ro, re)
	} else {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "sealbox: error: %v\n", err)
		return 127
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sig:
				_ = cmd.Process.Signal(s)
			case <-done:
				return
			}
		}
	}()
	err := cmd.Wait()
	close(done)
	signal.Stop(sig)
	for _, f := range flushers {
		_ = f.Flush()
	}
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	fmt.Fprintf(os.Stderr, "sealbox: error: %v\n", err)
	return 1
}
