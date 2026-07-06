package vault

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Local is this machine's private (never synced) sealbox state:
// config, master keys, shadow copies, audit log, locks.
type Local struct {
	Home   string
	Config Config
}

// Config is ~/.sealbox/config.json. Local preferences only — nothing in it
// is security-critical (keys live in the Keychain/keyfile, data in the vault).
type Config struct {
	MachineID    string            `json:"machine_id"`
	MachineName  string            `json:"machine_name"`
	DefaultVault string            `json:"default_vault,omitempty"`
	Vaults       map[string]string `json:"vaults,omitempty"`    // abs vault path → vault_id
	KeyStore     map[string]string `json:"key_store,omitempty"` // vault_id → keychain|keyfile
}

// OpenLocal loads (or initializes) the local sealbox home.
func OpenLocal(home string) (*Local, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, err
	}
	l := &Local{Home: home}
	raw, err := os.ReadFile(filepath.Join(home, "config.json"))
	if err == nil {
		_ = json.Unmarshal(raw, &l.Config)
	}
	changed := false
	if l.Config.MachineID == "" {
		l.Config.MachineID = randHex(4)
		host, _ := os.Hostname()
		l.Config.MachineName = strings.Split(host, ".")[0]
		changed = true
	}
	if l.Config.Vaults == nil {
		l.Config.Vaults = map[string]string{}
	}
	if l.Config.KeyStore == nil {
		l.Config.KeyStore = map[string]string{}
	}
	if changed {
		if err := l.Save(); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Save persists the local config.
func (l *Local) Save() error {
	raw, err := json.MarshalIndent(l.Config, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(l.Home, "config.json"), append(raw, '\n'), 0o600)
}

// ShadowDir is where this machine keeps its disaster-recovery copies for a vault.
func (l *Local) ShadowDir(vaultID string) string {
	return filepath.Join(l.Home, "shadow", vaultID)
}

func (l *Local) keyfilePath(vaultID string) string {
	return filepath.Join(l.Home, "key", vaultID+".key")
}

func (l *Local) lockPath(vaultID string) string {
	return filepath.Join(l.Home, "locks", vaultID+".lock")
}

// AuditRecord is one line of the local access log.
type AuditRecord struct {
	TS       string   `json:"ts"`
	Machine  string   `json:"machine"`
	Actor    string   `json:"actor"` // cli | mcp
	Action   string   `json:"action"`
	Project  string   `json:"project,omitempty"`
	Keys     []string `json:"keys,omitempty"`
	Cmd      []string `json:"cmd,omitempty"`
	Exit     *int     `json:"exit,omitempty"`
	TTY      bool     `json:"tty"`
	AgentEnv string   `json:"agent_env,omitempty"`
	PPID     int      `json:"ppid,omitempty"`
	PComm    string   `json:"pcomm,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// Audit appends a record to the local audit log (one JSONL file per month).
// Best-effort by design: auditing must never block a secret operation.
func (l *Local) Audit(rec AuditRecord) {
	rec.TS = nowTS()
	rec.Machine = l.Config.MachineID
	if rec.PPID == 0 {
		rec.PPID = os.Getppid()
		rec.PComm = parentComm(rec.PPID)
	}
	dir := filepath.Join(l.Home, "audit")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	p := filepath.Join(dir, time.Now().UTC().Format("2006-01")+".jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
}

// AuditFiles returns the audit log paths, oldest first.
func (l *Local) AuditFiles() []string {
	des, err := os.ReadDir(filepath.Join(l.Home, "audit"))
	if err != nil {
		return nil
	}
	var out []string
	for _, de := range des {
		if strings.HasSuffix(de.Name(), ".jsonl") {
			out = append(out, filepath.Join(l.Home, "audit", de.Name()))
		}
	}
	return out
}

func parentComm(pid int) string {
	out, err := exec.Command("/bin/ps", "-o", "comm=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
