package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"sealbox/internal/vault"
)

func cmdInit(args []string) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	at := fs.String("at", "", "vault directory (default ~/.sealbox/vault; pick an iCloud/Dropbox folder to sync machines)")
	keyfile := fs.Bool("keyfile", false, "store the master key in a local file instead of the macOS Keychain")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	local, err := openLocal()
	if err != nil {
		return fail("%v", err)
	}
	dir := *at
	if dir == "" {
		dir = filepath.Join(local.Home, "vault")
	}
	v, err := vault.Init(local, dir, *keyfile)
	if err != nil {
		return fail("%v", err)
	}
	local.Audit(vault.AuditRecord{Actor: "cli", Action: "init", Note: v.Dir, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	fmt.Printf(`✓ vault created
  path       %s
  vault id   %s
  key store  %s
  machine    %s (%s)

next steps
  sealbox set myproject/API_KEY           add a secret
  sealbox run -p myproject -- CMD         use secrets without exposing them
  sealbox import .env -p myproject        migrate an existing .env
  sealbox enroll                          connect another machine
  claude mcp add sealbox -- sealbox mcp   let agents use (never see) secrets
`, v.Dir, v.Manifest.VaultID[:8], local.Config.KeyStore[v.Manifest.VaultID], local.Config.MachineID, local.Config.MachineName)
	return 0
}

func cmdJoin(args []string) int {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	at := fs.String("at", "", "synced vault directory to connect to (required)")
	keyfile := fs.Bool("keyfile", false, "store the master key in a local file instead of the macOS Keychain")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *at == "" {
		return fail("--at DIR is required (the synced vault directory, e.g. inside iCloud Drive)")
	}
	local, err := openLocal()
	if err != nil {
		return fail("%v", err)
	}
	keyStr, err := promptSecret("vault master key (run `sealbox enroll` on an enrolled machine)")
	if err != nil {
		return fail("%v", err)
	}
	key, err := vault.ParseKeyHex(keyStr)
	if err != nil {
		return fail("%v", err)
	}
	v, err := vault.Join(local, *at, key, *keyfile)
	if err != nil {
		return fail("%v", err)
	}
	local.Audit(vault.AuditRecord{Actor: "cli", Action: "join", Note: v.Dir, TTY: isCharDevice(os.Stderr), AgentEnv: agentMarker()})
	// Build this machine's shadow immediately: disaster recovery should not
	// wait for the first write.
	rep, err := vault.Verify(local, *at, true)
	if err != nil {
		return fail("joined, but shadow build failed: %v", err)
	}
	fmt.Printf(`✓ joined vault %s
  path     %s
  entries  %d  (projects %d, keys %d)
  shadow   built (%d files copied)
`, v.Manifest.VaultID[:8], v.Dir, rep.Entries, rep.Projects, rep.Keys, len(rep.Repaired))
	return 0
}

func cmdEnroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	vaultFlag := fs.String("vault", "", "vault directory")
	unsafe := fs.Bool("unsafe-plaintext", false, "allow in a non-interactive session (audited)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	v, code := openVault(*vaultFlag)
	if code != 0 {
		return code
	}
	if !gatePlaintext(v.Local, "enroll", "", nil, *unsafe) {
		return 1
	}
	fmt.Fprintf(os.Stderr, `This is the MASTER KEY for vault %s. Anyone holding it can read the vault.
Show it only to type into `+"`sealbox join`"+` on your other machine — never store
it in the synced folder itself.

`, v.Manifest.VaultID[:8])
	fmt.Println(vault.FormatKeyHex(v.Key))
	return 0
}
