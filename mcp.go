package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	"sealbox/internal/redact"
	"sealbox/internal/vault"
)

// cmdMCP serves the Model Context Protocol over stdio (newline-delimited
// JSON-RPC 2.0). Deliberately hand-rolled: zero dependencies, auditable.
//
// The tool surface is the product's security posture: there is no tool that
// returns a plaintext secret. Agents list key names, store new values, and
// run commands that consume secrets from their environment — with output
// always redacted.
func cmdMCP(args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	return serveMCP(v)
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func serveMCP(v *vault.Vault) int {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64*1024), 16*1024*1024)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		line := bytes.TrimSpace(in.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcReq
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue // notification (e.g. notifications/initialized): nothing to do
		}
		result, rpcErr := handleMCP(v, req.Method, req.Params)
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rpcErr != nil {
			resp["error"] = rpcErr
		} else {
			resp["result"] = result
		}
		if err := out.Encode(resp); err != nil {
			return 1
		}
	}
	return 0
}

func handleMCP(v *vault.Vault, method string, params json.RawMessage) (any, map[string]any) {
	switch method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(params, &p)
		pv := p.ProtocolVersion
		switch pv {
		case "2024-11-05", "2025-03-26", "2025-06-18":
		default:
			pv = "2025-06-18"
		}
		return map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "sealbox", "version": version},
			"instructions": "sealbox holds this machine's secrets. Plaintext values are NEVER returned — " +
				"do not ask for them. To USE a secret, call sealbox_run with a command that reads it from " +
				"its environment, e.g. argv [\"sh\",\"-c\",\"curl -H \\\"Authorization: Bearer $API_KEY\\\" https://api.example.com\"]. " +
				"Output comes back with secret values redacted. sealbox_set stores new secrets (append-only, " +
				"versioned — you cannot destroy anything). sealbox_list shows key names; sealbox_history shows version metadata.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": mcpTools()}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, rpcError(-32602, "bad params")
		}
		text, isErr := callTool(v, p.Name, p.Arguments)
		return map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		}, nil
	default:
		return nil, rpcError(-32601, "method not found: "+method)
	}
}

func rpcError(code int, msg string) map[string]any {
	return map[string]any{"code": code, "message": msg}
}

func mcpTools() []map[string]any {
	obj := func(props map[string]any, required ...string) map[string]any {
		s := map[string]any{"type": "object", "properties": props}
		if len(required) > 0 {
			s["required"] = required
		}
		return s
	}
	str := func(desc string) map[string]any {
		return map[string]any{"type": "string", "description": desc}
	}
	return []map[string]any{
		{
			"name":        "sealbox_list",
			"description": "List projects and secret KEY NAMES (values are never shown).",
			"inputSchema": obj(map[string]any{"project": str("optional project filter")}),
		},
		{
			"name": "sealbox_run",
			"description": "Run a command with a project's secrets injected as environment variables. " +
				"You never see the values — write commands that read them from the environment " +
				"(e.g. [\"sh\",\"-c\",\"psql \\\"$DATABASE_URL\\\" -c 'select 1'\"]). Output is returned with secrets redacted.",
			"inputSchema": obj(map[string]any{
				"project":     str("project namespace(s), comma-separated; their keys become env vars"),
				"argv":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "command and arguments"},
				"cwd":         str("working directory (optional)"),
				"timeout_sec": map[string]any{"type": "integer", "description": "max seconds (default 120, max 600)"},
			}, "project", "argv"),
		},
		{
			"name":        "sealbox_set",
			"description": "Store or update a secret. Append-only and versioned: previous values are kept and restorable, nothing is ever destroyed.",
			"inputSchema": obj(map[string]any{
				"project": str("project namespace"),
				"key":     str("ENV_VAR-style key name"),
				"value":   str("the secret value"),
				"note":    str("optional note for the audit trail"),
			}, "project", "key", "value"),
		},
		{
			"name":        "sealbox_history",
			"description": "Version metadata for a secret: timestamps, machines, fingerprints — no values.",
			"inputSchema": obj(map[string]any{"project": str("project"), "key": str("key")}, "project", "key"),
		},
	}
}

func callTool(v *vault.Vault, name string, args json.RawMessage) (string, bool) {
	switch name {
	case "sealbox_list":
		var p struct {
			Project string `json:"project"`
		}
		_ = json.Unmarshal(args, &p)
		entries, _, err := v.LoadAll()
		if err != nil {
			return err.Error(), true
		}
		st := vault.Fold(entries)
		var b strings.Builder
		var projects []string
		for pr := range st {
			if p.Project == "" || pr == p.Project {
				projects = append(projects, pr)
			}
		}
		if len(projects) == 0 {
			return "no matching projects (vault may be empty)", false
		}
		sort.Strings(projects)
		for _, pr := range projects {
			fmt.Fprintf(&b, "%s:\n", pr)
			var names []string
			for k := range st[pr] {
				names = append(names, k)
			}
			sort.Strings(names)
			for _, k := range names {
				e := st[pr][k]
				fmt.Fprintf(&b, "  %s (v%d, %s)\n", k, setVersionCount(entries, pr, k), fmtTS(e.TS))
			}
		}
		v.Local.Audit(vault.AuditRecord{Actor: "mcp", Action: "list", Project: p.Project, AgentEnv: "mcp"})
		return b.String(), false

	case "sealbox_set":
		var p struct {
			Project, Key, Value, Note string
		}
		if err := json.Unmarshal(args, &p); err != nil {
			return "bad arguments: " + err.Error(), true
		}
		if !projRe.MatchString(p.Project) || !keyRe.MatchString(p.Key) {
			return "invalid project or key name", true
		}
		if p.Value == "" {
			return "empty value", true
		}
		if _, err := v.Append(vault.Payload{Op: "set", Project: p.Project, Key: p.Key, Value: p.Value, Note: p.Note, Origin: "mcp"}); err != nil {
			return err.Error(), true
		}
		entries, _, _ := v.LoadAll()
		v.Local.Audit(vault.AuditRecord{Actor: "mcp", Action: "set", Project: p.Project, Keys: []string{p.Key}, AgentEnv: "mcp"})
		return fmt.Sprintf("stored %s/%s (v%d)", p.Project, p.Key, setVersionCount(entries, p.Project, p.Key)), false

	case "sealbox_history":
		var p struct{ Project, Key string }
		if err := json.Unmarshal(args, &p); err != nil {
			return "bad arguments: " + err.Error(), true
		}
		entries, _, err := v.LoadAll()
		if err != nil {
			return err.Error(), true
		}
		ops := vault.HistoryOf(entries, p.Project, p.Key)
		if len(ops) == 0 {
			return fmt.Sprintf("no history for %s/%s", p.Project, p.Key), true
		}
		var b strings.Builder
		vn := 0
		for _, e := range ops {
			if e.Op == "set" {
				vn++
				fmt.Fprintf(&b, "v%d set %s machine=%s fp=%s origin=%s\n", vn, fmtTS(e.TS), e.Machine, fp(e.Value), e.Origin)
			} else {
				fmt.Fprintf(&b, "-- del %s machine=%s origin=%s\n", fmtTS(e.TS), e.Machine, e.Origin)
			}
		}
		v.Local.Audit(vault.AuditRecord{Actor: "mcp", Action: "history", Project: p.Project, Keys: []string{p.Key}, AgentEnv: "mcp"})
		return b.String(), false

	case "sealbox_run":
		var p struct {
			Project    string   `json:"project"`
			Argv       []string `json:"argv"`
			Cwd        string   `json:"cwd"`
			TimeoutSec int      `json:"timeout_sec"`
		}
		if err := json.Unmarshal(args, &p); err != nil {
			return "bad arguments: " + err.Error(), true
		}
		if len(p.Argv) == 0 {
			return "argv must not be empty", true
		}
		var projects []string
		for _, pr := range strings.Split(p.Project, ",") {
			if pr = strings.TrimSpace(pr); pr != "" {
				projects = append(projects, pr)
			}
		}
		if len(projects) == 0 {
			return "project is required", true
		}
		entries, _, err := v.LoadAll()
		if err != nil {
			return err.Error(), true
		}
		env, secrets, keys, err := buildEnv(vault.Fold(entries), projects, false)
		if err != nil {
			return err.Error(), true
		}
		// Children must know they run under an agent broker: nested plaintext
		// commands (sealbox get/export) stay gated.
		env = append(env, "SEALBOX_AGENT=1")
		text, exit := runCaptured(p.Argv, env, secrets, p.Cwd, p.TimeoutSec)
		v.Local.Audit(vault.AuditRecord{
			Actor: "mcp", Action: "run", Project: p.Project, Keys: keys,
			Cmd: p.Argv, Exit: &exit, AgentEnv: "mcp", Note: "redacted",
		})
		return text, false

	default:
		return "unknown tool: " + name, true
	}
}

// cappedBuf keeps at most max bytes and remembers whether it truncated.
type cappedBuf struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuf) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if room <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		c.buf.Write(p[:room])
		c.truncated = true
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

func (c *cappedBuf) String() string {
	s := c.buf.String()
	if c.truncated {
		s += "\n[output truncated at 100KB]"
	}
	return s
}

// runCaptured executes argv with env, capturing redacted output, under a timeout.
func runCaptured(argv, env []string, secrets map[string]string, cwd string, timeoutSec int) (string, int) {
	if timeoutSec <= 0 {
		timeoutSec = 120
	}
	if timeoutSec > 600 {
		timeoutSec = 600
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Dir = cwd
	cmd.WaitDelay = 5 * time.Second
	outBuf := &cappedBuf{max: 100_000}
	errBuf := &cappedBuf{max: 100_000}
	ro := redact.New(outBuf, secrets)
	re := redact.New(errBuf, secrets)
	cmd.Stdout, cmd.Stderr = ro, re

	exit := 0
	err := cmd.Run()
	_ = ro.Flush()
	_ = re.Flush()
	if err != nil {
		exit = 1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			exit = ee.ExitCode()
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				exit = 128 + int(ws.Signal())
			}
		}
	}
	note := ""
	if ctx.Err() == context.DeadlineExceeded {
		note = fmt.Sprintf(" (timed out after %ds)", timeoutSec)
	}
	return fmt.Sprintf("exit code: %d%s\n--- stdout ---\n%s\n--- stderr ---\n%s", exit, note, outBuf, errBuf), exit
}
