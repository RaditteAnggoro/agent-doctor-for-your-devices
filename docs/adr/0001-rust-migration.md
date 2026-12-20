# ADR 0001: Migrate Agent Doctor to Rust

- Status: Accepted (2026-12-19). Phase 0 delivered; later phases need the
  maintainer's go-ahead one at a time.
- Plan: [`.agents/artifacts/rust-migration/plan.md`](../../.agents/artifacts/rust-migration/plan.md)

## Context

Agent Doctor is a Go CLI of about 8,100 lines (about 2,400 of them tests) with no
third-party modules. The maintainer wants the project to live long-term in Rust,
including a retro phosphor web UI. The value of the project is its safety model:
explicit scopes, rooted filesystem access, honest unknowns, read-only scans and a
separate, exactly approved Trash action. A rewrite is only acceptable if that
model survives unchanged.

## Decision

1. Build a Cargo workspace beside the Go code. Go stays the shipped product and
   the reference ("oracle") until the Rust port matches it, then it is removed.
2. Port in phases with a gate each: foundation, model, read-only UI, core scanning,
   remaining collectors and CLI, actions, then retiring Go. Actions come last; until
   then `ad-actions` refuses every request.
3. Prove equivalence with differential tests: `tools/parity` runs a CLI on
   synthetic fixtures and compares normalized output with golden files recorded
   from the Go binary.
4. Keep the runtime network-free. Only `ad-server` may open a socket, on loopback.
5. Keep dependencies few and audited (policy below).

## Crate boundaries

Twelve crates under `crates/`, `ad-` prefixed. Path dependencies between them are
added only when a phase uses them. `tools/workspace-rules` enforces in `cargo test`:

- `ad-model` and `ad-decision` depend on no other kind of crate (no I/O).
- Scan-path crates (`ad-model`, `ad-decision`, `ad-platform`, `ad-safety`,
  `ad-scan`, `ad-features`, `ad-report`, `ad-session`) never depend on
  `ad-actions`, `ad-server`, `ad-web` or `ad-cli`.
- `ad-server` and `ad-web` never depend on `ad-actions` before Phase 5.
- Only `ad-server` and `ad-web` may use network crates.

Workspace lints forbid `unsafe` code. A crate that needs it later must justify the
exception in a new ADR.

## Dependency policy

Enforced by [`deny.toml`](../../deny.toml) with `cargo deny check` in CI:

- Licences: MIT, Apache-2.0 (with or without LLVM exception), BSD-2/3-Clause,
  ISC, Zlib and Unicode-3.0. Anything else needs a recorded exception.
- Every RustSec advisory, unmaintained notice and yanked version fails the
  build. An ignore needs a reason and an expiry date.
- Only crates.io; no git or unknown registries; no wildcard versions.
- Banned outright: outbound HTTP clients, OpenSSL and the generic `trash` crate.
  Native Trash must keep the identity-checked Foundation call the Go code uses.
- `Cargo.lock` is committed and CI builds with `--locked`. A new direct
  dependency needs a stated purpose in `THIRD_PARTY_NOTICES.md` when it ships.

## Spike results (Phase 0)

Measured on macOS arm64 with Rust 1.100.1 in a throwaway workspace. Crate counts
are distinct transitive dependencies for all targets. All candidates passed the
policy above (licences, advisories, bans, sources).

### Rooted filesystem access: `cap-std` (with `cap-fs-ext`)

| Check on synthetic files | Result |
| --- | --- |
| open file inside the root | allowed |
| `../outside.txt`, absolute path | refused (`PermissionDenied`) |
| absolute symlink to outside, `../` symlink, directory symlink to outside | refused |
| relative symlink that stays inside | followed, unless `follow(No)` is set |
| `follow(No)` on a symlink / on a regular file | refused / allowed |
| `symlink_metadata` without following; `dev`/`ino` equal `std` values | yes |
| child `Dir` cannot climb back out with `..` | refused |

22 transitive crates (mostly Windows bindings), versus 7 for `rustix` alone.
`rustix` would mean re-implementing beneath-root resolution by hand on macOS and
has no Windows filesystem layer, so `cap-std` is chosen. Windows and Linux
behaviour is unverified until the Phase 3 safety tests run on those CI runners;
that is a Phase 3 exit condition.

### Loopback HTTP server: `tiny_http` (superseded by ADR 0003: `axum`)

`tiny_http` 0.12: 5 transitive crates, synchronous, no async runtime. `axum` 0.8
with `tokio` (minimal features): 40 crates. The server is single-user, loopback-only
and low-traffic, and our security checks (token, `Host`, `Origin`, CSP) sit in our
own code either way. `tiny_http` is chosen behind a small internal interface in
`ad-server` so it can be swapped. Risk: its release activity is low. Re-check its
maintenance status at the start of Phase 2. If it is flagged unmaintained, switch
to `axum`.

### CLI parsing: `lexopt`

Superseded in Phase 4 by hand-written parsing ([ADR 0006](0006-reports-and-cli.md)).

`lexopt` 0.3: no dependencies. `clap` 4 with minimal features: 4 crates. Parity
needs the Go CLI's exact error text and exit code `64`, and Go's `flag` package
syntax (`-flag`, `--flag`, `-flag=value`, flags reordered after positional
arguments). A small hand-written layer on `lexopt` gives that control; `clap`
would need its errors rewritten. `lexopt` is chosen.

## Consequences

- Two toolchains in CI during the transition. The parity job builds the Go
  reference on macOS. Golden files exist for macOS only; Linux and Windows golden
  sets are added in Phase 3, when the collectors they exercise are ported.
- Plan approval hashes cannot be reproduced byte-for-byte from Go's JSON
  encoder, so Phase 5 introduces plan schema `2.0` with a canonical encoding and
  refuses `1.0` plans (they expire within 15 minutes).
- Golden files contain only synthetic data. The harness never scans outside its
  own temporary fixture, never uses `--all` and never enables actions.
