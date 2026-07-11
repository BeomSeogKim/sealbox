# sealbox

**Agent-proof, local-first secrets for the AI coding era.**

Coding agents read your filesystem and run your shell. A plaintext `.env` is
now two accidents waiting to happen: an agent **reads** it into a prompt, or
an agent **truncates/overwrites** it and every credential you own is gone.
Existing tools guard the first accident. sealbox is built for both — and it
stays a single, dependency-free binary that never needs a server or an account.

```
$ printf 'sk-live-...' | sealbox set myapp/API_KEY
$ sealbox run -p myapp -- ./server          # secrets exist only in this process's env

$ rm -rf ~/SealboxVault                      # an agent goes rogue
rm: .../00000001-….sbe: Operation not permitted   # ← immutable files say no

$ chflags -R nouchg ~/SealboxVault && rm -rf ~/SealboxVault   # worst case
$ sealbox verify --repair                    # …one command, fully healed
  ✓ restored sealbox.json from shadow
  ✓ restored 00000001-….sbe from shadow
vault OK — 4 entries, 1 projects, 2 keys
```

## What makes it different

| | plaintext `.env` | Doppler / Infisical | secretctl | SOPS + age | **sealbox** |
|---|---|---|---|---|---|
| plaintext at rest | ✗ exposed | ✓ | ✓ | ✓ | ✓ AES-256-GCM |
| needs server/account | — | cloud | no | no | **no** |
| agent can't *read* values | ✗ | partial | ✓ MCP broker | ✗ (decrypts to disk) | ✓ run/MCP + redaction + gates |
| agent can't *destroy* store | ✗ (it happened) | n/a (cloud) | ✗ | ✗ | **✓ immutable log + shadow + gap detection** |
| deletes are soft / full history | ✗ | partial | ✗ | git-dependent | ✓ append-only, `restore` anytime |
| multi-machine without a server | copy-paste | — | ✗ | git required | ✓ **drop the folder in iCloud/Dropbox** |
| access audit incl. agent attribution | ✗ | cloud logs | partial | ✗ | ✓ local JSONL, parent process + agent markers |
| dependencies | — | SaaS | some | binaries + keys | **zero (Go stdlib only)** |

The wedge nobody else covers: **write-side protection**. Every secret is an
entry in an append-only log of individually immutable files (`chflags uchg`),
double-written to a local shadow outside the vault, with per-machine gapless
sequence numbers. Deleting a secret appends a tombstone — history is never
destroyed, `sealbox restore` brings anything back. If something force-wipes
the vault anyway, `sealbox verify --repair` rebuilds it from the shadow, and
sequence gaps prove whether anything is truly lost.

## Install

```
git clone https://github.com/BeomSeogKim/sealbox && cd sealbox
go build -o /usr/local/bin/sealbox .
```

Zero dependencies — the whole tool is ~2,500 lines of stdlib Go you can read
in an afternoon. macOS first (Keychain, BSD immutable flags); Linux works
with `--keyfile` and degraded immutability.

## Quickstart

```
sealbox init                                # vault at ~/.sealbox/vault, key in Keychain
printf '%s' "$MY_KEY" | sealbox set myapp/API_KEY
sealbox run -p myapp -- npm run dev         # injected env, nothing on disk
sealbox import .env -p myapp                # migrate (source file untouched)
sealbox ls                                  # names only, never values
```

`run` is the only way secrets normally leave the vault: straight into one
process's environment. Inside the child, `$API_KEY` just works:

```
sealbox run -p myapp -- sh -c 'curl -H "Authorization: Bearer $API_KEY" https://api...'
```

## For agents (Claude Code, etc.)

```
claude mcp add sealbox -- sealbox mcp
```

The MCP surface is the security model: **there is no tool that returns a
plaintext value.** Agents get `sealbox_list` (names), `sealbox_set`
(append-only writes), `sealbox_history` (metadata), and `sealbox_run` —
execute a command with secrets in its env, output returned **with values
redacted**. Meanwhile the CLI's `get`/`export` refuse to print plaintext in
non-interactive or agent-marked sessions (`CLAUDECODE`, `CI`, …) — humans at
a real terminal can override with `--unsafe-plaintext`, and every access,
denial and override lands in the audit log with the parent process name:

```
$ sealbox audit -n 3
2026-07-06 10:21  run         cli  demo (2 keys)  cmd=sh -c …  exit=0  parent=bash [CLAUDECODE]
2026-07-06 10:21  get.denied  cli  demo/API_KEY               parent=bash [CLAUDECODE]
2026-07-06 10:22  run         mcp  demo (2 keys)  cmd=…       exit=0  note=redacted
```

Optional hardening for Claude Code (`.claude/settings.json`):

```json
{ "permissions": { "deny": [
  "Bash(chflags:*)",
  "Bash(security find-generic-password:*)",
  "Read(**/.sealbox/**)"
] } }
```

## Multi-machine: a folder, not a server

A vault is a plain directory of write-once files with CRDT semantics:
concurrent appends from different machines create different filenames, so
**any dumb file sync merges cleanly** — iCloud Drive, Dropbox, Syncthing, git.

```
mac-1$ sealbox init --at ~/Library/Mobile\ Documents/com~apple~CloudDocs/SealboxVault
mac-1$ sealbox enroll        # prints the master key (interactive terminals only)

mac-2$ sealbox join --at ~/Library/Mobile\ Documents/com~apple~CloudDocs/SealboxVault
       # paste the key once; it goes into this machine's Keychain
```

The master key never enters the synced folder — a leaked iCloud account
yields only ciphertext. Each machine keeps its own shadow, so every enrolled
machine is also a disaster-recovery replica.

## Threat model — honest edition

**Protects against:** plaintext secrets at rest (grep, backup leaks, synced-
folder exposure); accidental or careless destruction (`> file`, `sed -i`,
`rm -rf`, the classic agent truncation); agents casually reading values
(no file to read, gated CLI, redacted MCP output); silent tampering (AEAD +
filename binding + gapless sequences); losing history (append-only, soft
deletes).

**Does NOT protect against:** a fully malicious process running as your user.
Such a process can read the Keychain via `security`, or observe a child's
environment. That boundary needs OS-level sandboxing (see roadmap) — any
same-user tool claiming otherwise is overselling. sealbox's read-side guards
are **guardrails plus forensics**, not walls; its write-side guarantees
(immutability, shadow, gap detection) are the part that holds even against
deliberate local mischief short of root.

Crypto: AES-256-GCM, random nonces, header-as-AAD, 256-bit random master key
in the macOS Keychain (or 0400 keyfile). No custom primitives.

## Commands

`init` `join` `enroll` — setup · `set` `get` `rm` `ls` `run` `import`
`export` — secrets · `history` `restore` `verify [--repair]` `audit` —
safety · `mcp` — agents. Run `sealbox help` for details.

## Roadmap

Team sharing (age-style multi-recipient), Touch ID-gated key access via a
signed helper, Linux keyring + `chattr` support, sandbox-exec/nono
integration for hard read-side isolation, egress-scoped `run` (secrets valid
only toward declared hosts), root-owned shadow replica, Homebrew tap.

## License

MIT.
