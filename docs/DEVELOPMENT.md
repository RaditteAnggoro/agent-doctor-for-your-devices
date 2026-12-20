# Development

Use Git and Rust from [rustup.rs](https://rustup.rs/); rustup installs the version pinned in
`rust-toolchain.toml` on first use. Build and test without an AI client:

```sh
cargo build --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny --locked check        # needs: cargo install --locked cargo-deny
```

The same commands work in PowerShell; `make check` is a Unix shortcut for them. Tests use
temporary synthetic data. No test requires root, user data, package uninstall or network
access. Keep the temporary folder outside this repository: the action safety guard
correctly refuses targets inside a working repository.

`cargo test` also compares whole scans and reports with recorded answers. On macOS,
`make records` does the same for every command. See [recorded answers](../tools/parity/README.md)
for what to do after an intended change.

The repository includes the owner's development skills under `.agents/skills/`.
Follow [AGENTS.md](../AGENTS.md); choose only the applicable workflow. The product
skill at `.agents/skills/agent-doctor-for-your-devices/` is a separate user-facing
workflow. Its metadata follows the [Agent Skills specification](https://agentskills.io/specification).

CI (`.github/workflows/test.yml`) runs formatting, lints, tests and a release build on
macOS, Windows and Linux, the recorded commands on macOS and the dependency check, then
compiles for the six release targets. Those jobs prove only the revision they actually
execute. They do not prove ChromeOS host access or cover every OS version.

## Releases

The version is one line in `Cargo.toml` (`[workspace.package]`). After changing it, run
`cargo build` to refresh `Cargo.lock`, change `CITATION.cff`, add the old number to the
versions in `crates/ad-report/src/redact.rs` and run `parity update`, because the recorded
commands show the version.

Start "Prepare release artifacts" (`.github/workflows/release.yml`) by hand. It reruns the
checks, builds both programs for six targets twice in different folders, stops if the two
results differ, and keeps six archives with `SHA256SUMS` as artifacts of that run. It does
not create a tag or a release. After reviewing passing jobs, maintainers may create a
release and attach those artifacts. The archives contain the MIT licence, the notices,
the licence texts of all packages inside the programs (`tools/notices`; a package without
one stops the release) and those of the Rust library. Binaries are unsigned unless a
future release explicitly documents signature verification.

## The programs

The crates are described in [ARCHITECTURE.md](ARCHITECTURE.md). `plan` saves a plan and moves
nothing ([ADR 0007](adr/0007-action-plans.md)); `action-status` reads the journal of an
attempted plan. `apply` moves the one item of an approved plan to the macOS Trash; never try
it on anything but synthetic files during development:

```sh
cargo run -p ad-cli -- scan --interactive
cargo run -p ad-cli -- scan --interactive --lang id
```

Every text a person reads exists in English and Indonesian
([ADR 0008](adr/0008-two-languages.md)). UI and CLI texts are pairs in the code
(`lang.pick("…", "…")`). Sentences stored in reports, plans and sessions are written in
English; add their Indonesian version to `crates/ad-lang/src/catalog.rs`, or a test fails.

`agent-doctor-ui` is the browser UI: choose a folder, see what could be deleted, tick
files or take all of them, confirm once
([ADR 0009](adr/0009-simple-clean-up-flow.md)). It also shows sessions saved with
`agent-doctor scan … --store`:

```sh
cargo run -p ad-server --bin agent-doctor-ui                 # default session folder
cargo run -p ad-server --bin agent-doctor-ui -- --data-dir DIR --no-open
cargo run -p ad-server --bin agent-doctor-ui -- --enable-actions   # macOS: can move files to the Trash
```

It listens on 127.0.0.1 only, on port 7878 unless that is taken (then a free
port; `--port N` never falls back). It opens the default browser with the
one-time sign-in link (`--no-open` and `--enable-actions` only print it). The only `POST` routes are
`/scan` and `/scan/cancel`, plus `/s/{id}/clean`, `/clean/go` and `/clean/stop` with
`--enable-actions`. They
need the server's `Origin`, the cookie and a form token. A scan uses the same pipeline as the CLI (`ad_features::run`), only reads,
and saves a new private session; nothing changes files, apps or processes.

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
