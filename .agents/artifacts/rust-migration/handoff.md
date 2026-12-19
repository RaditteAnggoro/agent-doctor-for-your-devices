# Rust migration handoff — 2026-12-19

- Task: plan a long-term move of Agent Doctor from Go to Rust, including a retro
  phosphor web UI. See [plan.md](plan.md).
- Stage and authority: **plan only**. The user asked for the plan before any code.
  No phase is authorized yet.
- Code state: `main` at `0e814d9`, clean before this plan. Only
  `.agents/artifacts/rust-migration/` was added.
- Decisions: long-term Rust (user choice); Go stays the reference until Phase 6;
  UI ships early as a read-only viewer of Go-saved sessions; actions ported last;
  new features only in Rust after Phase 3.
- Evidence: line counts per package, session store contract, plan hash encoding,
  CI matrix and release workflow, as recorded in the plan's "Current state".
  Leptos CSR build (`trunk build --release`) and `sysinfo` CPU sampling rules were
  checked in their documentation; other crates are unverified spike candidates.
- UI reference: mockup with synthetic data at
  https://claude.ai/artifact/Q4ihR5UKnjwz3ZQx6EcwfU (uses Google Fonts only as a
  mockup; the product must bundle fonts).
- Verification: none run; this is a document change.
- Open decisions: see the plan's last section.
- Next action: when the user authorizes Phase 0, create the workspace skeleton,
  CI job, `deny.toml`, parity harness and ADR, then run the three spikes.
