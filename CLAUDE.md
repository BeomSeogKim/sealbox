# sealbox

Agent-proof, local-first secrets manager. Go, **stdlib only — do not add
dependencies** (zero-dep auditability is a product feature).

## Build & test

```
go build -o sealbox .
go vet ./... && gofmt -l . && go test ./...
```

Tests use `--keyfile` mode and MUST NOT touch the real macOS Keychain.
Any test creating vault files must register `ClearImmutableTree` cleanup,
or temp dirs become undeletable (uchg flags).

## Invariants — never weaken

- No code path may rewrite, truncate or delete an entry file. Writes go
  through `writeImmutable` (write-once + uchg) only.
- Deletion is tombstone-append only.
- No CLI/MCP surface may return plaintext secrets to a non-interactive or
  agent session without `--unsafe-plaintext`; the MCP server must have no
  value-returning tool at all.
- The master key never goes inside the vault directory.
- Every secret-touching operation writes an audit record.

On-disk format is specified in DESIGN.md; bump `FormatVersion` for any
incompatible change.
