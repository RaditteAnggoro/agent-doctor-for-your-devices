# Rust migration handoff — 2026-12-20

- Task: move Agent Doctor from Go to Rust long-term, including a retro phosphor
  web UI. See [plan.md](plan.md) and [ADR 0001](../../../docs/adr/0001-rust-migration.md).
- Stage and authority: Phases 0–6 implemented on branch
  `rust-migration/phase-0` (user: "develop itu", then "ok lanjutkan fase fase
  selanjutnya"; UI technology chosen by the user: HTML rendered by Rust).
- Code state: branch from `main` at `1c8af57`, pushed to GitHub so CI runs. The Go
  sources were removed in Phase 6; older sections below still mention them.

## Completed (Phase 0)

- Workspace: `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` (1.100.1, clippy,
  rustfmt), 12 skeleton crates under `crates/`, `unsafe_code = "forbid"`.
- `ad-actions::availability()` always refuses; `agent-doctor-rs` (in `ad-cli`)
  ports no command, refuses `plan`/`apply` with exit 3, unknown commands exit 64.
- `tools/workspace-rules`: crate-boundary check run by `cargo test`.
- `deny.toml`: licence allow list, advisories/unmaintained/yanked denied, banned
  network and `trash` crates, crates.io only.
- `.github/workflows/rust.yml`: fmt, clippy, test, release build on 3 OSes;
  cargo-deny; `cargo check` for 6 targets; macOS parity job against the Go build.
- `tools/parity`: synthetic fixture, 25 cases (help/version/errors, onboarding
  cancel, junk and duplicate scans in JSON/Markdown, file limit, plan refusal,
  stored-session lifecycle and exports), normalization, `golden/macos/`.
- ADR with spike results; `docs/DEVELOPMENT.md` section; `/target/` ignored.

## Completed (Phase 1, [ADR 0002](../../../docs/adr/0002-model-fidelity.md))

- `ad-model`: report, finding, review-state types; `List<T>` keeps Go nil vs
  empty; `Timestamp` (no date crate) with Go RFC 3339, `IsZero`, `After` and
  day arithmetic; `protected()` and `lower_slash()` path rules.
- `ad-decision`: `annotate()` ported word for word with all Go tests.
- Dependencies: `serde` (derive) and `serde_json` (`float_roundtrip`), 14 crates.
- Parity `check` also round-trips every JSON the Go CLI saved in the fixture
  session folder and re-annotates its findings (Go decisions as oracle).
- Phase 1 checks: 46 Rust tests pass; clippy, fmt, deny clean; parity 25/25 plus
  model check; mutation of one decision message fails both oracle checks.

## Completed (Phase 2, [ADR 0003](../../../docs/adr/0003-read-only-ui.md))

- `ad-session` read path (cap-std): handle-by-handle open, links refused, 0700/
  0600, 128 MiB bound, trailing-data refusal, Go error texts; never writes.
- `ad-server` + `agent-doctor-ui`: axum on loopback, one-time token → cookie,
  Host/Origin/Sec-Fetch-Site checks, GET/HEAD only, strict headers, HTML pages
  and JSON API. tiny_http dropped (unfixed 2026 CVEs).
- `ad-web`: server-rendered retro UI, no JavaScript; sessions, Ringkasan with
  storage map, Temuan per feature with state filter, finding evidence/decision
  panel; CSS-only CRT and light theme.
- Phase 2 checks: 70 Rust tests pass; clippy clean for macOS, Windows, Linux
  targets; deny ok; parity 25/25 + model + Go session folder read by ad-session;
  browser check desktop + 375 px, keyboard, no console errors.

## Completed (Phase 3, [ADR 0004](../../../docs/adr/0004-core-scanning.md))

- `ad-safety`: Protected, Root, NoSymlink, Within/Excluded, Identity, Owned,
  Go `%q` and OS-error text.
- `ad-scan`: handle-by-handle walk with Go's counters and warnings;
  `Entry::open` revalidates; `Cancel` replaces Go's context.
- `ad-features`: junk and duplicates (sha2), budget and cancellation semantics.
- `parity scan-diff --bin <go>`: 12 synthetic trees, Go and Rust results
  identical; mutation-tested. New CI job `scan-diff` on Linux/macOS/Windows.
- Phase 3 checks: 90 Rust tests pass; clippy clean for macOS, Windows, Linux
  targets; deny ok; parity 25/25 + model; scan-diff 12/12; 0 Go files changed.

## Completed (Phase 4, [ADR 0006](../../../docs/adr/0006-reports-and-cli.md))

- `ad-features`: applications and performance collectors; `run` covers all four
  features, exclusions, the CPU sample window and `confirm_environment`.
- `ad-report`: JSON, Markdown, CSV and share-safe output, byte-identical to Go.
- `ad-cli` (`agent-doctor-rs`): every Go command and flag, Indonesian onboarding,
  inspect/reveal. `plan`, `apply` and `action-status` still refuse (exit 3).
- UI scan form: Aplikasi and Performa, without a folder.
- Parity: 63 cases; new modes `cli-diff` and `report-diff`, both in CI on 3 OSes.
- The first CI run failed on Linux (message for an unreadable root) and Windows
  (tests used `\\?\` paths); both are fixed. Run 50578484913 (`b639520`) passed
  every job on 3 OSes, including the 6-target cross-check.
- Phase 4 checks: 159 Rust tests; clippy clean for macOS, Windows, Linux targets;
  deny ok; check 63/63, cli-diff 63/63, scan-diff 12/12, report-diff 672/672.
- Not verified: collector results against Go on a real device.

## Completed (Phase 5, plan half, and U3; [ADR 0007](../../../docs/adr/0007-action-plans.md))

- The user accepted the `AGENTS.md` wording of ADR 0005 on 2026-12-20.
- `ad-actions`: plan schema 2.0, canonical approval hash, fingerprints, policies and
  `prepare`/`load`. `apply` and `action-status` still refuse (exit 3).
- `agent-doctor-rs plan`; plan form and plan page in the UI with `--enable-actions`.
- Checks: 173 Rust tests; clippy clean for macOS, Windows, Linux targets; deny ok;
  check 83/83, cli-diff 83/83, scan-diff 12/12, report-diff 672/672. No Go file changed.
- Not verified: app uninstall plans against Go on real applications.

## Completed (Phase 5, apply half)

- `ad_actions::apply` and `status`, journal, marker and locks in `ad-session`, native
  Trash in `ad-actions/src/native.rs`. `action-status` works. The user opened
  `apply` in the CLI on 2026-12-20, for files and app bundles; no UI route reaches it.
- Reviewed by a separate AI agent; findings fixed (see ADR 0007).
- Checks: 196 Rust tests; cli-diff 87/87, scan-diff 12/12, report-diff 672/672;
  24 of 24 mutations caught; opt-in native tests passed on macOS arm64:
  Trash and restore, and the whole CLI cycle with a replay, on synthetic items.
- Not verified: `apply` on a real application or in `~/Applications`, external or
  network volumes, iCloud-synced folders.

## Completed (Phase 6, [ADR 0010](../../../docs/adr/0010-retire-go.md))

- `agent-doctor` is the Rust program, version 1.0.0 (one line in `Cargo.toml`).
- Go's answers are recorded in `tools/parity/golden`; a Go 0.3.0 session is a test fixture.
- `test.yml` is the only CI workflow besides `release.yml`, which builds both programs for
  six targets twice and packs them with all licences (`scripts/`, `tools/notices`).
- `schemas/action-plan.schema.json` said 1.0 and now says 2.0, as the plans do.

## Verification of Phase 0 (local macOS arm64, Rust 1.100.1, Go 1.27.3 from `.tools/go`)

Results on the final Phase 0 state: fmt clean; clippy `-D warnings` clean; 13 Rust
tests passed, 0 failed; release build ok; `cargo deny` advisories/bans/licences/
sources ok; parity `check` matched 25/25 cases (also 3 repeated runs); smoke:
`agent-doctor-rs plan` exit 3, unknown command exit 64; workflow YAML parses.
Go side unchanged: gofmt 0 files, `go vet` ok, `go test -race ./...` all
packages ok. Repeat with:
`cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, `cargo deny --locked check`,
`cargo run -p parity -- check --bin <go-binary>`, and Go `go vet ./...`,
`go test -race ./...` to confirm nothing changed on the Go side.

Not verified locally: Linux/Windows jobs and the six-target `cargo check` (CI
only); cap-std behaviour on Windows and Linux (Phase 3 exit condition).

## Remaining

- UI: optional bundled OFL fonts, only with the user's consent to download them.

- Simple UI done (user request, 2026-12-20, [ADR 0009](../../../docs/adr/0009-simple-clean-up-flow.md)):
  scan, checklist or delete all, one confirmation, result; desktop layout. It replaces the
  technical pages of U2–U4. Still one plan, hash, check and journal per file. Review
  decisions are made in the CLI only.

- UI track U1–U4 is planned in `plan.md`; ADR 0005 is Accepted. U0–U4 are done.
  - **U0 done:** port 7878 with fallback; the browser opens automatically, and
    `--no-open` turns that off.
  - **U1 done (2026-12-19):**
    - `ad-session` can save;
    - `ad-platform` detects the environment;
    - `ad_features::run` is the shared scan pipeline;
    - `ad-server` has `/scan`, `/scan/status` and `/scan/cancel` with the POST
      checks.

    Evidence is in ADR 0005: `scan-diff` now matches the whole report and
    shows Go loading a session saved by Rust.
  - **U2 done (2026-12-19):**
    - `SessionStore::review` and `cancel` are ports of Go's
      `Store.Review`/`Cancel`;
    - `ad-server` has review and close-review POST routes;
    - finding pages have a decision form, and feature pages a decision filter.

    `scan-diff` now has Go and Rust take turns writing to one session folder.
    Evidence is in ADR 0005.

## Next action

Ask the user before each of these: a pull request to `main`, a release (tag and archives)
and app bundles in the UI. Optional: records of the commands for Linux and Windows.
