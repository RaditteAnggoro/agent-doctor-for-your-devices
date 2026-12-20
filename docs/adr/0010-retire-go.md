# ADR 0010: The Go version is retired

- Status: Accepted (2026-12-20), Phase 6; the user started the phase.
- Context: [ADR 0001](0001-rust-migration.md) kept the Go CLI as the shipped product and
  the reference until the Rust version had every feature with the same results. The last
  comparison of both programs, at commit `6daf0e9`, showed that on Linux, macOS and
  Windows: 87 commands, 12 scanned folder trees and 672 report outputs.

## Decisions

### One program in Rust, version 1.0.0

`agent-doctor` is now the Rust program and `agent-doctor-ui` comes with it. The Go sources,
their tests, `go.mod` and the Go CI are removed; they stay in the Git history. All crates
share one version, which is also what `agent-doctor version` and every report show.

### Go's answers stay as records

The comparison needed the Go program. Its answers are now files in `tools/parity/golden`:

| Records | Written by | Compared on |
| --- | --- | --- |
| 13 scans of synthetic trees | Go 0.3.0 | every system, in `cargo test` |
| 24 generated reports in every format | Go 0.3.0 | every system, in `cargo test` |
| 87 commands with output, errors and exit codes | this version, after a comparison with Go's records | macOS, in CI |

Apart from the version, 76 of the 87 command records are the same as Go's. The other 11
differ as decided earlier: plan schema 2.0 (3), English help (1) and the guided scan in
English, with Go's Indonesian conversation unchanged behind `--lang id` (7).

A record must not depend on the system that made it. The tree for the entry limit has one
entry per folder, because every filesystem lists a folder in its own order. Windows tells no
file identity, so there the test checks that these fields are unknown and compares the rest.

### What only a Go test checked is now a Rust test

All 97 Go tests were matched with Rust tests before they were removed. The gaps were
closed, among them: several writers at once, a full disk, oversized probe output, a script
as a file name, and the session tests on Windows. A session saved by Go 0.3.0 is kept in
`crates/ad-session/tests/go-v0.3.0`; it must open and accept new decisions. Reports and
plans are checked against `schemas/`. That check found that the published plan schema still
said version 1.0; it says 2.0 now.

### Release archives

The same six systems as before, with both programs in each archive. On Linux they are
static (musl) and on Windows they need no Visual C++ runtime, so like the Go program they
run without anything else. Every target is built twice, in two folders, and the release
stops when the files differ. The archives include the licence texts of all packages, and on Linux
those of musl and libunwind. The
workflow still only prepares files; it does not tag or publish.

## What users notice

- The same commands, flags and exit codes. Sessions and review decisions keep working.
- The help, the guided scan and Markdown are in English unless `--lang id` is given.
- Plans made by the Go version are refused. They were valid for 15 minutes.
- Building from source needs Rust instead of Go.

## Limits

- There are no command records for Linux and Windows; there the unit tests, scans and
  reports are compared.
- The applications and performance collectors were never compared with Go on a real device.
- The programs are not signed.

## Review

A separate AI agent reviewed the change. It found that the first scan records could only
match on macOS, which the CI run confirmed, that the Linux archives lacked the musl notice,
and that a package with only a notice file would have passed the licence check. These are
fixed as described above.
