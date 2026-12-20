# Rust migration plan

Status: **done** (2026-12-20). Phases 0–6 and the UI track U1–U4 are implemented; see the
[handoff](handoff.md). The text below is the plan as it was written, with Go still present.

## Outcome

Agent Doctor moves long-term to one Rust workspace: core, collectors, actions, CLI,
a loopback-only web server and a Leptos web UI with the retro phosphor look
([mockup](https://claude.ai/artifact/Q4ihR5UKnjwz3ZQx6EcwfU), synthetic data).

Acceptance for the whole migration:

- Every documented CLI command, flag, output format and exit code behaves the same,
  proven by differential tests against the Go binary on synthetic fixtures.
- Sessions and review state saved by Go v0.3.x load and update without loss.
- All safety guarantees in `AGENTS.md`, `docs/THREAT_MODEL.md` and `docs/ACTIONS.md`
  hold, with the Go safety, scanner and action tests ported and passing.
- CI passes fmt, clippy, tests and dependency checks on macOS, Windows and Linux, and
  cross-builds the same six targets the Go release builds today.
- The runtime makes no network request except the explicit loopback UI server.

Non-goals: new cleanup powers, Windows/Linux action execution, permanent delete,
privilege escalation, telemetry, cloud features, update checks.

## Settled decisions

- Direction is long-term Rust (user decision, 2026-12-19). Reason: project
  longevity and one language from core to UI, not speed or memory-safety claims.
- No new Go feature work that a Rust phase would replace (no Go `serve` command).
- The UI ships early as a read-only viewer of sessions saved by the Go CLI.
- Actions are ported last. Until then the Rust binary refuses `plan` and `apply`.
- New features (developer artefacts, scan comparison, treemap drill-down,
  application leftovers) start after Phase 3 and are written only in Rust.
- The UI becomes the main way to scan, review and move files to Trash, with the
  CLI kept (user request, 2026-12-19). Staged as U1–U4 below; security in
  [ADR 0005](../../../docs/adr/0005-ui-scan-and-actions.md), status Proposed.

## Current state (evidence, revision `0e814d9`)

Go module with no third-party dependencies, version `0.3.0`
(`internal/buildinfo/provenance.go`). About 8,100 lines including about 2,400 test
lines, plus 475 lines in `tests/`.

| Area | Go package | Lines (incl. tests) | Port notes |
| --- | --- | --- | --- |
| Model | `internal/core/findings` | 180 | Versioned JSON shapes; nullable fields stay `Option` |
| Safety | `internal/core/safety` | 270 (129) | Protected/cloud/link/mount rules, file identity (`syscall.Stat_t`) |
| Scanner | `internal/core/scanner` | 373 (154) | Rooted walk, limits, cancellation |
| Decision | `internal/core/decision` | 321 (100) | Pure rules; easiest to port first |
| Reports | `internal/core/reports` | 1,081 (446) | Markdown escaping, CSV per feature, share-safe redaction |
| Session | `internal/core/session` | 738 (234) | `schema_version "1.0"`, dir `0700`, files `0600`, per-scan lock, atomic write + dir sync |
| Reviewer | `internal/core/reviewer` | 235 (82) | Inspect/explain/reveal; never launches files |
| Actions | `internal/core/actions` | 1,019 (292) | Plan/hash/validate/execute, macOS Foundation Trash via `osascript`, journal |
| Features | `internal/features/*` | 2,248 (708) | junk, duplicates (streaming SHA-256), applications, performance |
| Platform | `internal/platforms` | 191 (48) | Trusted executable paths, fixed argument arrays, `statfs` |
| CLI | `internal/cli` | 1,256 (179) | Indonesian onboarding, numbered menus, flags, exit codes |

Contracts that must survive:

- Exit codes `0, 1, 2, 3, 4, 64, 130` (`docs/REPORTING.md`).
- Default session dir = Go `os.UserConfigDir()` + `agent-doctor/sessions`
  (`internal/core/session/store.go`). The Rust path must be byte-identical on each OS.
- Scan/finding ID pattern `^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$`.
- Rooted filesystem access: `os.Root` is used in 19 non-test places.
- Plan approval hash = SHA-256 of Go `json.Marshal(plan)` with `approval_hash`
  cleared (`internal/core/actions/plan.go`). Go's encoder escapes `<`, `>`, `&`
  and formats `time.Time` its own way, so a Rust encoder will not reproduce it.
- `schemas/*.json`, `examples/*` (synthetic), `policies/*.json` (reference only).

## Target architecture

```text
Cargo.toml                workspace root (Go stays beside it until Phase 6)
rust-toolchain.toml       pinned toolchain
deny.toml                 dependency policy
crates/
  ad-model/     report, finding, review-state, plan types (serde only)
  ad-safety/    scope rules, identity, rooted fs access
  ad-scan/      bounded walker
  ad-features/  junk, duplicates, applications, performance
  ad-decision/  pure decision rules
  ad-lang/      English and Indonesian texts (pure)
  ad-report/    markdown, csv, json, share-safe
  ad-session/   private store, locks, atomic writes
  ad-platform/  fixed-argument probes, statfs, native Trash backend
  ad-actions/   plan, approve, execute, journal (Phase 5)
  ad-server/    loopback HTTP + token, read-only API (Phase 2)
  ad-web/       Leptos CSR UI, built with trunk into static files
  ad-cli/       binary
tools/parity/   differential test harness (Go vs Rust)
```

Dependency rules, enforced by review and a workspace check:

- `ad-model`, `ad-decision` and `ad-lang` do no I/O.
- Scan crates never depend on `ad-actions`. `ad-server` and `ad-web` never depend on
  `ad-actions` before Phase 5, and afterwards only through the same plan/approval API
  the CLI uses.
- Only `ad-server` opens a socket, and only on loopback.

Binary names during transition: `agent-doctor-ui` (Phase 2 viewer),
`agent-doctor-rs` (Phases 3–5). The Rust binary takes the name `agent-doctor` only
in Phase 6.

## Dependency policy (Phase 0 deliverable)

- Commit `Cargo.lock`. Pin the toolchain. Minimal crate features.
- `cargo-deny`: licence allowlist compatible with MIT (MIT, Apache-2.0, BSD-2/3,
  ISC, Zlib, Unicode-3.0). Deny GPL/AGPL and unknown licences. Deny yanked crates,
  RustSec advisories and duplicate major versions where practical.
- No crate whose runtime makes network requests, collects telemetry or runs build
  scripts that download. Every new direct dependency is listed with its purpose in
  `THIRD_PARTY_NOTICES.md`.
- Release archives ship the Rust toolchain and crate licence notices, replacing the
  Go `LICENSE`/`PATENTS` copies.

## Phases

Each phase ends with its checks green on all three CI operating systems and a
handoff update. Commands below are the intended ones; confirm them in Phase 0.

### Phase 0 — Foundation (done 2026-12-19, see handoff)

- Workspace skeleton, `rust-toolchain.toml`, `deny.toml`, empty crates that build.
- CI job beside the Go jobs: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`, `cargo deny check`, on macOS/Windows/Linux, plus six cross-target
  builds matching the Go matrix.
- Parity harness: build the Go binary, run it on generated synthetic fixtures,
  store normalized golden outputs (scan ID, timestamps, durations, temp paths
  replaced) under `tools/parity/golden/`. A script regenerates them, never a device scan.
- ADR `docs/adr/0001-rust-migration.md`: why, scope, dependency policy, phase gates.
- Spikes (decide before Phase 1, record in the ADR):
  1. Rooted filesystem access with symlink/reparse refusal on all three OSes,
     equivalent to `os.Root` (candidates to evaluate: `cap-std`, `rustix` with
     `openat`-style resolution).
  2. HTTP server crate weighed by dependency count (for example `axum` versus a
     smaller server).
  3. CLI parsing (`clap` versus a small hand-written parser that keeps exact
     error text and exit code `64`).

Exit: CI green, golden set covers every command and format, ADR merged.

### Phase 1 — Model and pure logic (done 2026-12-19, see ADR 0002)

- `ad-model`: all report, finding, review-state types; round-trips every file in
  `examples/` and the golden set without loss; unknown fields are ignored on read,
  as Go's decoder does today (no `DisallowUnknownFields` in `internal/`).
- `ad-decision`: port `internal/core/decision` with its tests.
- Property test: Go JSON → Rust → JSON is semantically equal.

Exit: Rust reads every Go-produced report and review state.

### Phase 2 — Read-only UI (done 2026-12-19, see ADR 0003)

- `ad-session` read path: open the Go session dir with the same `0700`/`0600` and
  symlink checks; never write in this phase.
- `ad-server` (`agent-doctor-ui`): binds `127.0.0.1` only, random port, one-time
  token handed to the browser at launch, `Host` and `Origin` checks against DNS
  rebinding, strict CSP, no CORS, no external assets, read-only endpoints for
  session list, report, findings and review state.
- `ad-web` (server-rendered HTML, no JavaScript, per ADR 0003): Ringkasan, Temuan + evidence panel, storage map, performance, journal
  view. Fonts and assets bundled. Scanline toggle, light theme, respects
  reduced-motion, 4.5:1 text contrast, full keyboard use.

Exit: security tests (wrong token, foreign Origin/Host, non-loopback bind refused),
UI checked in a browser at desktop and phone widths with synthetic sessions.

### Phase 3 — Core scanning (implemented 2026-12-19, see ADR 0004; 3-OS CI evidence pending)

- Port `ad-safety`, `ad-scan`, junk and duplicates, with their Go unit tests and
  `tests/safety`.
- Differential tests: Rust and Go scan the same synthetic trees (links, hardlinks,
  protected and cloud names, permission-denied folders, depth/size/time limits,
  cancellation) and produce equal normalized reports.

Exit: zero differences on the golden set; all ported safety tests pass on 3 OSes.

### Phase 4 — Remaining collectors, reports, session writes, CLI

Done 2026-12-20, evidence in [ADR 0006](../../../docs/adr/0006-reports-and-cli.md).

- Applications and performance per OS with fixed-argument probes. Performance keeps
  unknown values unknown (if `sysinfo` is used: two refreshes at least
  `MINIMUM_CPU_UPDATE_INTERVAL` apart; process CPU can exceed 100 % on multi-core).
- `ad-report` (Markdown escaping, CSV, share-safe) with golden byte comparison.
- `ad-session` writes: lock, atomic write, directory sync, review decisions,
  cancel. Go and Rust can alternate on the same session dir without corruption.
- `ad-cli` (`agent-doctor-rs`): every command and flag, Indonesian onboarding text,
  exit codes. `tests/acceptance` ported.

Exit: full parity suite green; Rust refuses `plan`/`apply` with a clear message.

### Phase 5 — Actions (highest risk)

- New plan `schema_version "2.0"` with a documented canonical encoding (for example
  RFC 8785 JSON canonicalization) for the approval hash. Rust refuses `1.0` plans;
  they expire within 15 minutes anyway, so no in-flight plan is migrated.
- Port fingerprinting, bundle digest, policies, expiry, scan age, retained duplicate
  checks, journal and replay locks. Keep the Foundation `trashItemAtURL` call with a
  file-reference URL and identity check; do not substitute a generic trash crate.
- Port every action test, the opt-in native Trash-and-restore test and the full
  scan → plan → apply → journal → replay cycle on synthetic files only.
- Independent review of the action crate before it is enabled.

Exit: all action tests pass, manual macOS run on synthetic targets recorded.

### Phase 6 — Retire Go (done 2026-12-20, see ADR 0010)

- Rust binary becomes `agent-doctor`; version bump (proposed `1.0.0`).
- Remove Go sources, `go.mod`, Go CI and release steps; reproducible Rust release
  archives with `SHA256SUMS`.
- Update `README.md`, `AGENTS.md` and `AGENTS.snippet.md` (the actions path moves
  from `internal/core/actions` to `crates/ad-actions`), `docs/*`, the product skill
  under `.agents/skills/agent-doctor-for-your-devices/`, `CONTRIBUTING.md`,
  `THIRD_PARTY_NOTICES.md`, `CITATION.cff`.

Exit: one Rust binary, docs consistent, previous Go sessions still load.

## UI track (stages U1–U4)

Added 2026-12-19 at the user's request: the UI should become the main way to
scan, review, decide and move files to Trash, with the CLI still available.
Security decisions are in [ADR 0005](../../../docs/adr/0005-ui-scan-and-actions.md)
(Proposed). Each stage is usable on its own and ships only after its checks pass.
Stage U0 is done: the read-only viewer (Phase 2), plus port 7878 and opening the
browser automatically.

| Stage | User can | Changes files on disk? | Needs |
| --- | --- | --- | --- |
| U1 Scan (done) | choose a folder, scan junk and duplicates, watch progress, cancel, see the saved report | No (only writes the private session) | Phase 3 (done); the `ad-session` save path (done) |
| U2 Review (done) | mark each finding with Go's four decisions, add a note, filter by decision, close the review | No (only review state) | Go-compatible review writes in `ad-session` (done) |
| U3 Plan | pick one finding and its exact path (and the kept copy for duplicates), see the full immutable plan and its hash | No (plan metadata only) | Phase 5 plan half; `AGENTS.md` change accepted |
| U4 Trash | approve that plan, move the file to Trash, see the Trash location, journal and status | Yes, macOS Trash only | Phase 5 complete and independently reviewed |

Applications and performance scans from the UI were added with Phase 4. On 2026-12-20
the user asked for a simpler UI with a checklist and "delete all"; it replaces the pages
of U2–U4 ([ADR 0009](../../../docs/adr/0009-simple-clean-up-flow.md)). Later, a separate
decision: Windows/Linux actions.

### U1 — Scan from the UI (implemented 2026-12-19, evidence in ADR 0005)

- `ad-server`:
  - `POST` support with the four checks in ADR 0005;
  - CSP `form-action 'self'`;
  - a scan form (path field plus buttons for Downloads, Desktop and Documents,
    feature choice, limits);
  - a progress page that reloads with meta refresh;
  - a Cancel route;
  - one scan at a time, on a worker thread with `Cancel`.
- Scan pipeline: `ad_scan::walk` → `ad_features::{junk, duplicates}` →
  `ad_decision::annotate` → the report envelope → `ad-session` atomic write.
  Reuse the code `agent-doctor-rs scan` will use; do not fork it.
- Scope errors reuse the `ad_safety::root` messages.
- Checks:
  - security tests: POST without Origin, foreign Origin, cross-site
    `Sec-Fetch-Site`, missing or wrong form token, a second scan while one runs,
    protected, `/` and `..` scopes, and an absent or unreadable folder;
  - a differential test showing that a UI scan of a synthetic tree equals the
    CLI scan;
  - cancelling leaves a PARTIAL report, or none, never a corrupt file;
  - a browser check at desktop and 375 px.

### U2 — Review decisions (implemented 2026-12-19, evidence in ADR 0005)

- Forms per finding (keep / compare / later, plus a note). The review state is
  written in the Go `*.review.json` format, so the CLI shows the same decisions.
- Checks: Go and Rust alternate writes on the same session folder; note text is
  escaped and treated as untrusted; the folder stays `0700` and files `0600`.

### U3 — Build a plan in the UI

- Only when started with `--enable-actions`; otherwise these routes return 404.
- Allowed targets are exactly the CLI's: the finding's recorded path, plus a
  kept copy for duplicates. Rejection reasons are shown verbatim.
- The plan page shows every field listed in ADR 0005 and nothing is changed.
- Checks: every CLI plan rejection case, through the UI; plans built from the
  UI and from the CLI are byte-identical for the same input.

### U4 — Approve and move to Trash

- An approval form bound to plan ID and hash, with "backups reviewed" and the
  first 8 hash characters typed, valid once, refused after expiry.
- It calls `ad_actions::apply`. The result page shows the outcome, the Trash
  location and the journal, with the STARTED/UNKNOWN guidance from `ACTIONS.md`.
- With `--enable-actions` the launch link is printed only, never auto-opened.
- Checks:
  - the full action test suite;
  - UI tests for expired, stale, changed-file, replayed-form and wrong-code
    approvals;
  - a manual macOS run on synthetic files recorded;
  - an independent review of the server's action routes before enabling.

## Risks

| Risk | Mitigation |
| --- | --- |
| Subtle safety regression in rooted access or identity checks | Phase 0 spike, ported safety tests, differential tests, actions last |
| Dependency sprawl versus today's zero-dependency stance | `cargo-deny`, minimal features, spike crates by dependency count |
| Session dir path or JSON drift breaks saved reviews | Golden round-trip tests, alternating Go/Rust writes in Phase 4 |
| Plan hash cannot match Go | New plan schema 2.0 with canonical encoding; refuse 1.0 |
| Loopback server becomes an attack surface | Token, Host/Origin checks, CSP, read-only API until Phase 5; for U1–U4 the ADR 0005 POST checks, `--enable-actions`, typed per-plan approval |
| Cross-compiling macOS targets from Linux is harder than with Go | Build macOS archives on macOS runners |
| Two implementations diverge during transition | Go feature freeze; new features only in Rust after Phase 3 |

## Open decisions

Settled in Phase 0 ([ADR 0001](../../../docs/adr/0001-rust-migration.md)): rooted
filesystem `cap-std`, HTTP server `tiny_http` (replaced by `axum` in Phase 2), CLI
parser `lexopt` (replaced by hand-written parsing in Phase 4), workspace at the repository root.

1. Language of this plan and the ADR (currently English, matching the repository).
2. ~~Version number for the first Rust-only release~~: `1.0.0`, as proposed (2026-12-20).
   It is one line in `Cargo.toml`.
3. ~~Accept ADR 0005 and the `AGENTS.md` wording change~~: accepted by the user on
   2026-12-20.
4. ~~Order~~: settled. The user started U1 before the rest of Phase 4
   (2026-12-19).
