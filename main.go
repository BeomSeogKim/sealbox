// Command sealbox is an agent-proof, local-first secrets manager:
// secrets are never plaintext on disk, never destroyable by a coding agent,
// and a vault is a plain directory you can sync with iCloud/Dropbox/git.
package main

import (
	"fmt"
	"os"
)

const version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printHelp(os.Stderr)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "help", "-h", "--help":
		printHelp(os.Stdout)
		return 0
	case "version", "--version":
		fmt.Println("sealbox " + version)
		return 0
	case "init":
		return cmdInit(rest)
	case "join":
		return cmdJoin(rest)
	case "enroll":
		return cmdEnroll(rest)
	case "set":
		return cmdSet(rest)
	case "get":
		return cmdGet(rest)
	case "rm":
		return cmdRm(rest)
	case "ls":
		return cmdLs(rest)
	case "export":
		return cmdExport(rest)
	case "import":
		return cmdImport(rest)
	case "run":
		return cmdRun(rest)
	case "history":
		return cmdHistory(rest)
	case "restore":
		return cmdRestore(rest)
	case "verify":
		return cmdVerify(rest)
	case "audit":
		return cmdAudit(rest)
	case "mcp":
		return cmdMCP(rest)
	default:
		fmt.Fprintf(os.Stderr, "sealbox: unknown command %q (see `sealbox help`)\n", cmd)
		return 2
	}
}

func printHelp(w *os.File) {
	fmt.Fprint(w, `sealbox `+version+` — agent-proof, local-first secrets for the AI coding era

Secrets are encrypted at rest (AES-256-GCM, key in the macOS Keychain),
stored as an append-only log of immutable files: nothing sealbox writes can
be truncated or silently destroyed, deletes are soft, and every access is
audited. A vault is a plain directory — put it in iCloud Drive or Dropbox
and `+"`sealbox join`"+` other machines to it.

USAGE
  sealbox <command> [flags]

SETUP
  init [--at DIR] [--keyfile]      create a vault (default ~/.sealbox/vault)
  join --at DIR [--keyfile]        connect this machine to a synced vault
  enroll                           show the master key, for joining another machine

SECRETS
  set PROJECT/KEY [--note N]       add/update a secret (hidden prompt, or pipe stdin)
  get PROJECT/KEY                  print a secret — interactive terminals only
  rm PROJECT/KEY [--yes]           soft-delete (history kept, restorable)
  ls [PROJECT]                     list projects and key names (never values)
  run -p PROJECT [--redact] -- CMD ARGS...
                                   run CMD with PROJECT's secrets in its env
  import FILE -p PROJECT           import a .env file (source is not modified)
  export -p PROJECT                print a project as dotenv — interactive only

HISTORY & SAFETY
  history PROJECT[/KEY]            every version ever stored (nothing is destroyed)
  restore PROJECT/KEY@vN           bring back an old version
  verify [--repair]                integrity check; heal from local shadow copies
  audit [-n 50]                    who/what touched secrets, incl. agent processes

AGENTS
  mcp                              MCP server (stdio) — agents use secrets via
                                   sealbox_run without ever seeing values
                                   e.g. claude mcp add sealbox -- sealbox mcp

ENVIRONMENT
  SEALBOX_VAULT   vault directory override        SEALBOX_HOME   local state dir
`)
}
