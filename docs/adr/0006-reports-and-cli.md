# ADR 0006: Remaining collectors, reports and CLI in Rust

- Status: Accepted (2026-12-20), Phase 4.
- Context: [ADR 0001](0001-rust-migration.md) planned to port the applications and
  performance collectors, the report writers and the command line, with Go as the
  oracle. Session writes were already ported for the UI
  ([ADR 0005](0005-ui-scan-and-actions.md)).

## Decisions

### No new dependency

- **Flags are parsed by hand**, replacing the choice of `lexopt` in ADR 0001. The
  Go `flag` rules (`-x` and `--x` alike, `-x=v`, booleans only as `-x=false`, flags
  after positional IDs) are about 100 lines, and `lexopt` would have needed a layer
  of almost the same size on top.
- **`Info.plist` is read by a small tokenizer** that keeps only the top-level text
  keys it needs, instead of an XML crate.
- `rustix` gains its `fs` feature for disk capacity; the crate was already used.

### Reports are byte-identical to Go's

`ad-report` renders a JSON value with sorted keys, like Go, and reproduces Go's
JSON escapes, float text, CSV quoting and Markdown escaping. `parity report-diff`
saves 24 generated reports full of awkward values (formulas, control and invisible
characters, look-alike enumerations, limits of integers and floats) and compares
672 outputs with the Go CLI. A share-safe report also keeps the version string
`0.3.0-rust`, which Go's list does not know.

### The command line is compared side by side

`parity cli-diff` runs 63 cases with both binaries on the same synthetic files:
every command, argument refusals and whole onboarding conversations. It needs no
golden files, so CI runs it on Linux, macOS and Windows. This replaces the plan to
keep golden sets for Linux and Windows. The macOS golden files stay as a record of
Go's behaviour for when Go is removed.

### Intended differences from Go

| Difference | Why |
| --- | --- |
| Report times are UTC; Go writes file times with the local offset | Same instant, and the local zone needs no extra crate. Spotlight dates keep the offset `mdls` printed. |
| A malformed flag prints Go's error line and a pointer to `--help`, not Go's generated flag table | The table repeats the help text. The exit code is 64 in both. |
| Ctrl+C ends a question at once, and the second one ends a scan at once. The first one ends a scan with a partial report and exit code 130, as in Go | A scan of a folder that no longer answers could not be stopped otherwise. See [ADR 0007](0007-action-plans.md). |
| `plan`, `apply` and `action-status` check their arguments as Go does, then refuse with exit 3 | Actions are Phase 5. |
| The help text ends with a line that names the build | The binary is `agent-doctor-rs` until Phase 6. Both are gone since [ADR 0010](0010-retire-go.md). |
| The performance observation says which CPUs "this program may use" | Go's text names Go. Rust also honours a container's CPU quota in the count. |

### What the UI gains

The scan form offers all four features. Applications and Performance need no folder.
The form still refuses remote, container and subsystem environments; the CLI accepts
them with `--confirm-environment`.

## Verification (2026-12-20, macOS arm64)

159 Rust tests pass; fmt, clippy (macOS, Linux and Windows targets) and `cargo deny`
are clean. `check` 63/63 for Go and for Rust, `cli-diff` 63/63, `scan-diff` 12/12,
`report-diff` 672/672. Link refusals, changed files and exports that would overwrite
a file have their own tests. The scan form was checked in a browser at desktop width
and 375 px, including one scan of a synthetic folder.

CI run 50578484913 (commit `b639520`) passed on Linux, macOS and Windows: tests,
`scan-diff`, `cli-diff` and `report-diff` on each, and the six release targets
compile. `cli-diff` first found two Windows error texts that differed from Go's;
both were fixed there.

Not verified: the applications and performance collectors have ported unit tests with
synthetic input, but their results were not compared with Go's on a real device,
because tests here never scan one.

## Consequences

- Null and empty lists differ in Go's JSON. The side-by-side run found three places
  where the Rust scan wrote `null` for Go's `[]`; sessions the UI saved before this
  date have that small difference and still load in both.
- Phase 5 (actions) can start once the `AGENTS.md` change in ADR 0005 is accepted.
