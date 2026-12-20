# Development

Use Go 1.26 or newer and Git. There are no third-party Go modules. Build and test
without an AI client:

```sh
go fmt ./...
go vet ./...
go test -race ./...
go build -trimpath -buildvcs=false -o bin/agent-doctor ./cmd/agent-doctor
```

The same Go commands work in PowerShell; use `bin/agent-doctor.exe` as its output.
`make check` is a Unix convenience, not a Windows prerequisite. Tests use temporary
synthetic data. No test requires root, user data, package uninstall or network access.
Keep `GOTMPDIR` outside this repository when running tests: recent Go versions place
`t.TempDir()` there, and the action safety guard correctly refuses targets inside a
working repository.

The repository includes the owner's development skills under `.agents/skills/`.
Follow [AGENTS.md](../AGENTS.md); choose only the applicable workflow. The product
skill at `.agents/skills/agent-doctor-for-your-devices/` is a separate user-facing
workflow. Its metadata follows the [Agent Skills specification](https://agentskills.io/specification).

CI runs format, vet and tests on macOS, Windows and Linux, then cross-builds six
OS/architecture targets. Those jobs prove only the revision they actually execute.
They do not prove ChromeOS host access or cover every OS version.

The manual release workflow first reruns checks, then produces versioned archives
and SHA-256 checksums as workflow artifacts. It does not publish a tag or release.
After reviewing passing jobs, maintainers may create a release and attach those
artifacts. Include MIT and toolchain notices. Binaries are unsigned unless a future
release explicitly documents signature verification.

## Rust migration workspace

The project is moving to Rust in phases ([ADR 0001](adr/0001-rust-migration.md)).
The Go CLI above remains the shipped product until the Rust port reaches parity.
The Cargo workspace (`crates/`, `tools/`) pins its toolchain in
`rust-toolchain.toml`; rustup installs it on first use.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check        # needs: cargo install --locked cargo-deny
```

`agent-doctor-rs` has every command and flag of the Go CLI, with the same output and
exit codes ([ADR 0006](adr/0006-reports-and-cli.md) lists the intended differences).
`plan` saves a plan and moves nothing ([ADR 0007](adr/0007-action-plans.md)); `action-status`
reads the journal of an attempted plan. `apply` moves the one item of an approved plan to
the macOS Trash; never try it on anything but synthetic files during development:

```sh
cargo run -p ad-cli -- scan --interactive
cargo run -p ad-cli -- scan --interactive --lang id
```

Every text a person reads exists in English and Indonesian
([ADR 0008](adr/0008-two-languages.md)). UI and CLI texts are pairs in the code
(`lang.pick("…", "…")`). Sentences stored in reports, plans and sessions are written in
English; add their Indonesian version to `crates/ad-lang/src/catalog.rs`, or a test fails.

`agent-doctor-ui` shows sessions saved with `agent-doctor scan … --store`
([ADR 0003](adr/0003-read-only-ui.md)). Since UI stage U1 it can start a
read-only scan from `/scan`; all four features are available. Since U2 it can
record review decisions and close a session's review, in Go's `*.review.json`
format ([ADR 0005](adr/0005-ui-scan-and-actions.md)):

```sh
cargo run -p ad-server --bin agent-doctor-ui                 # default session folder
cargo run -p ad-server --bin agent-doctor-ui -- --data-dir DIR --no-open
cargo run -p ad-server --bin agent-doctor-ui -- --enable-actions   # macOS: plan and move one file (U3, U4)
```

It listens on 127.0.0.1 only, on port 7878 unless that is taken (then a free
port; `--port N` never falls back). It opens the default browser with the
one-time sign-in link (`--no-open` and `--enable-actions` only print it). The only `POST` routes are
`/scan`, `/scan/cancel`, `/s/{id}/d/{finding}/review` and `/s/{id}/cancel`, plus
`/s/{id}/d/{finding}/plan` and `/plans/{id}/apply` with `--enable-actions`. They
need the server's `Origin`, the cookie and a form token. A scan uses the same pipeline as the CLI (`ad_features::run`), only reads,
and saves a new private session; nothing changes files, apps or processes. Compare the Rust builds with the Go reference using the
[parity harness](../tools/parity/README.md); it scans only generated synthetic files.

The action tests use a fake Trash inside a temporary folder. One ignored test moves two
synthetic items to the real macOS Trash and puts them back at once; run it only on
purpose:

```sh
AGENT_DOCTOR_NATIVE_TRASH_TEST=1 cargo test -p ad-actions -p ad-cli -- --ignored
```

## Version 0.2 decision evidence and actions

Scans remain read-only and now include decision-oriented evidence. Experimental
phase2 is a separate opt-in path; see [ACTIONS.md](ACTIONS.md) for supported native
macOS Trash/bundle-only uninstall, exact approval, persistence, recovery and residual
races. Read legacy v1 restrictions above as scan behavior; they do not describe the
new separately approved action boundary. Windows/Linux action execution remains
unsupported. Never use personal reports or real app data as development fixtures.

Native macOS integration is opt-in and uses only generated synthetic artifacts;
each native Trash move is immediately restored. Run it separately from normal CI:

```sh
AGENT_DOCTOR_NATIVE_TRASH_TEST=1 go test -run '^TestNativeTrashAndRestoreSynthetic$' -v ./internal/core/actions
```
