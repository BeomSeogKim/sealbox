# sealbox design

Decisions and on-disk format. Product positioning lives in README.md.

## Problem

Coding agents introduced two failure modes for local secrets that predate
tooling built for human developers:

1. **Read-side**: agents sweep the filesystem; a plaintext `.env` ends up in
   prompts, logs, or model context.
2. **Write-side**: agents rewrite files; a single botched shell command can
   truncate the one file holding every credential (this is a real incident,
   not a hypothetical).

Existing tools (Doppler/Infisical `run`, secretctl, envchain, SOPS) address
read-side exposure to varying degrees. None make the store *indestructible*,
none sync serverlessly via dumb file sync, and none combine read guards,
write guards, audit and agent-native (MCP) access in one dependency-free
binary. That combination is sealbox.

## Non-goals

- Team RBAC/SSO — that's Doppler/Infisical territory.
- Hard confidentiality against a *malicious* same-user process — impossible
  at this layer; requires OS sandboxing (roadmap: cooperate with it).
- Production/server secret delivery — this is a developer-workstation tool.

## Storage format (v1)

A vault is a directory, safe to sync byte-for-byte:

```
VaultDir/
  sealbox.json                     # manifest, write-once, immutable
  entries/
    00000001-a1b2c3d4-9f8e7d6c.sbe # append-only, write-once, immutable
    …
```

**Manifest**: `{v, vault_id, keycheck_nonce, keycheck_ct, created_ts}`.
`keycheck` is an AEAD seal of a fixed string, letting any machine validate a
candidate master key without any secret material in the file.

**Entry file** (JSON): `{v, seq, machine, lamport, ts, nonce, ct}`.
Everything sensitive — `{op, project, key, value, note, origin}` — is inside
`ct`.

**Binding**: `ct` is AES-256-GCM with AAD =
`sealbox1|vault_id|seq|machine|lamport|ts`. The filename is
`<seq>-<machine>-<sha256(filebytes)[:4]>.sbe` and is cross-checked on load.
Consequences: header tampering, file renames, forged files, and cross-vault
splicing all fail authentication; every file is independently verifiable.

**Ordering / state**: state = fold over entries sorted by
`(lamport, machine, seq)`; last `set` wins, `del` is a tombstone that hides
but never erases. `lamport = max(seen)+1` at append time; `seq` is
per-machine and gapless.

## Sync model

The entry set is a grow-only CRDT: merging two vault copies is file-level
union (identical names ⇒ identical bytes, by the hash in the name).
Concurrent appends on different machines produce different filenames — no
sync conflicts by construction, which is what makes brainless file sync
(iCloud/Dropbox/Syncthing/git) a correct replication transport. Same-machine
writers are serialized by a local flock (in `~/.sealbox`, not the synced dir).

## Destruction resistance (the wedge)

Layered, weakest-to-strongest:

1. **Soft deletes** — `rm` appends a tombstone; `restore` re-appends any
   historical value.
2. **Write-once code path** — no function in the codebase opens an existing
   entry for writing; `writeImmutable` refuses to overwrite.
3. **BSD immutable flag** (`uchg`, macOS) — blocks unlink/truncate/rename
   even for the owner until explicitly cleared; survives `rm -rf`.
   Files arriving via sync are re-hardened by `verify --repair`.
4. **Shadow replica** — every entry and the manifest are double-written to
   `~/.sealbox/shadow/<vault_id>/`, outside the synced dir and outside any
   repo an agent works in. `verify --repair` restores the vault from it (and
   backfills it after `join`).
5. **Gapless per-machine sequences** — if an entry is destroyed *and* its
   shadow is gone, the numbering gap proves the loss instead of silence.

Residual risk: root, or a deliberate `chflags -R nouchg` + wipe of vault
*and* shadow *and* every other enrolled machine. Each escalation is loud,
explicit, and (for agents) permission-system-visible.

## Key management

- 256-bit random master key per vault; macOS Keychain
  (`security add-generic-password`) by default, 0400 keyfile fallback.
- The key never enters the vault directory ⇒ the synced folder alone is
  ciphertext-only.
- Enrollment: `enroll` prints the key (hex, dash-grouped, TTY-gated);
  `join` validates it against the manifest keycheck and stores it locally.

Known limitation (documented, accepted for v1): items created via the
`security` CLI are readable by other same-user processes using the same CLI.
A signed helper with a Keychain ACL + user-presence is the roadmap fix.

## Read-side guards — guardrails, not walls

- `run` injects secrets into a single child's environment; nothing touches
  disk. `--redact` (always-on under MCP) masks values in output via a
  streaming matcher that handles chunk-boundary splits and overlapping
  secrets (longest-first, prefix-wait).
- `get`/`export`/`enroll` refuse in non-interactive or agent-marked sessions
  (`SEALBOX_AGENT`, `CLAUDECODE`, `CURSOR_AGENT`, `GITHUB_ACTIONS`, `CI`);
  `--unsafe-plaintext` overrides, loudly audited.
- MCP server (hand-rolled stdio JSON-RPC, zero deps) exposes no
  value-returning tool; `sealbox_run` children get `SEALBOX_AGENT=1` so
  nested plaintext commands stay gated.
- Audit: local JSONL (`~/.sealbox/audit/`), one record per operation with
  parent PID/comm and agent markers. Best-effort by design.

We explicitly do not claim these stop a hostile agent with shell access
(`sealbox run -p x -- env` works — and is audited). The honest boundary is
documented in README's threat model.

## Alternatives considered

- **Extend secretctl** — closest prior art (MCP broker, AES-GCM store), but
  its store is mutable and single-machine; write-protection + CRDT sync is a
  redesign of its core, not a patch.
- **Infisical Agent Vault** — HTTPS-proxy credential brokering; solves a
  different (network egress) slice, requires running a proxy, HTTP-only.
  Complementary, not competing.
- **envchain(-xtra)** — right philosophy for release-on-exec, but
  Keychain-item-per-var, no versioning/history/sync/MCP/audit.
- **SOPS+age** — great git-native encryption; no runtime broker, no
  immutability, decrypts to files, git required for sync.

## Roadmap

age-style multi-recipient team sharing · signed Keychain helper with Touch
ID · Linux keyring + chattr · sandbox-exec/nono cooperation · egress-scoped
run · root-owned shadow · Homebrew tap · `machine_hello` entries for friendly
machine names in history.
