package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"sealbox/internal/vault"
)

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "sealbox: error: "+format+"\n", a...)
	return 1
}

// parseFlagsAnywhere parses fs over args, allowing flags and positional
// arguments to be interleaved (stdlib flag stops at the first positional).
func parseFlagsAnywhere(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func homeDir() string {
	if h := os.Getenv("SEALBOX_HOME"); h != "" {
		return h
	}
	uh, err := os.UserHomeDir()
	if err != nil {
		return ".sealbox"
	}
	return filepath.Join(uh, ".sealbox")
}

func openLocal() (*vault.Local, error) {
	return vault.OpenLocal(homeDir())
}

// resolveVaultDir: --vault flag > SEALBOX_VAULT > config default > ~/.sealbox/vault.
func resolveVaultDir(flagVal string, local *vault.Local) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv("SEALBOX_VAULT"); v != "" {
		return v
	}
	if local.Config.DefaultVault != "" {
		return local.Config.DefaultVault
	}
	return filepath.Join(local.Home, "vault")
}

// openVault opens the resolved vault; on failure it prints the error and
// returns a non-zero exit code for the caller to return.
func openVault(flagVal string) (*vault.Vault, int) {
	local, err := openLocal()
	if err != nil {
		return nil, fail("%v", err)
	}
	dir := resolveVaultDir(flagVal, local)
	v, err := vault.Open(local, dir)
	if err != nil {
		return nil, fail("%v\n  hint: `sealbox init` creates a vault; `sealbox join --at DIR` connects to a synced one", err)
	}
	return v, 0
}

func isCharDevice(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// agentMarker returns the name of the first environment variable indicating
// a non-human (agent/CI) session, or "".
func agentMarker() string {
	for _, k := range []string{"SEALBOX_AGENT", "CLAUDECODE", "CURSOR_AGENT", "GITHUB_ACTIONS", "CI"} {
		if os.Getenv(k) != "" {
			return k
		}
	}
	return ""
}

func humanCheck() (human bool, marker string) {
	marker = agentMarker()
	return isCharDevice(os.Stderr) && marker == "", marker
}

// gatePlaintext enforces the plaintext gate for value-revealing commands and
// writes the audit record either way. This is a guardrail, not a wall: it
// stops accidental exposure and forces intent — the hard boundary is that
// agents should be pointed at `run`/MCP, where values never appear.
func gatePlaintext(local *vault.Local, action, project string, keys []string, unsafe bool) bool {
	human, marker := humanCheck()
	rec := vault.AuditRecord{
		Actor: "cli", Action: action, Project: project, Keys: keys,
		TTY: isCharDevice(os.Stderr), AgentEnv: marker,
	}
	if human || unsafe {
		if !human {
			rec.Note = "unsafe-plaintext override"
		}
		local.Audit(rec)
		return true
	}
	rec.Action = action + ".denied"
	local.Audit(rec)
	fmt.Fprintf(os.Stderr, `sealbox: %s is blocked: it prints plaintext, and this is a non-interactive/agent session (%s).
  Agents: use  sealbox run -p PROJECT -- CMD  — secrets are injected into the
  command's environment without ever being shown (add --redact to mask output).
  Humans at a real terminal may add --unsafe-plaintext (loudly audited).
`, action, markerOr(marker))
	return false
}

func markerOr(m string) string {
	if m == "" {
		return "no TTY"
	}
	return "detected: " + m
}

// promptSecret reads a secret value: hidden prompt on a TTY, otherwise all of
// stdin with exactly one trailing newline trimmed (multi-line values like
// certificates survive intact).
func promptSecret(label string) (string, error) {
	if !isCharDevice(os.Stdin) {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		return strings.TrimSuffix(string(b), "\n"), nil
	}
	fmt.Fprintf(os.Stderr, "%s (input hidden): ", label)
	echo := func(on string) {
		c := exec.Command("/bin/stty", on)
		c.Stdin = os.Stdin
		_ = c.Run()
	}
	echo("-echo")
	defer func() {
		echo("echo")
		fmt.Fprintln(os.Stderr)
	}()
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

var (
	keyRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	projRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

func parseRef(s string) (project, key string, err error) {
	i := strings.IndexByte(s, '/')
	if i <= 0 || i == len(s)-1 {
		return "", "", fmt.Errorf("expected PROJECT/KEY, got %q", s)
	}
	project, key = s[:i], s[i+1:]
	if !projRe.MatchString(project) {
		return "", "", fmt.Errorf("invalid project name %q", project)
	}
	if !keyRe.MatchString(key) {
		return "", "", fmt.Errorf("invalid key %q (must be a valid environment variable name)", key)
	}
	return project, key, nil
}

func fmtTS(ts string) string {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ts
	}
	return t.Local().Format("2006-01-02 15:04")
}

// fp is a short public fingerprint of a value: lets history distinguish
// rotations without revealing anything.
func fp(value string) string {
	h := sha256.Sum256([]byte(value))
	return hex.EncodeToString(h[:4])
}

// setVersionCount returns how many "set" ops exist for project/key.
func setVersionCount(entries []vault.Entry, project, key string) int {
	n := 0
	for _, e := range vault.HistoryOf(entries, project, key) {
		if e.Op == "set" {
			n++
		}
	}
	return n
}

var bareValueRe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]*$`)

// dotenvQuote renders a value for `export` output.
func dotenvQuote(v string) string {
	if bareValueRe.MatchString(v) && v != "" {
		return v
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(v) + `"`
}
