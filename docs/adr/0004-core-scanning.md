# ADR 0004: Core scanning in Rust

- Status: Accepted (2026-12-19), Phase 3.
- Context: [ADR 0001](0001-rust-migration.md) planned to port `internal/core/safety`,
  `internal/core/scanner`, `internal/features/junk` and
  `internal/features/duplicates`, with Go as the oracle until parity.

## Decisions

### Walk one directory handle at a time

`ad-scan` keeps Go's counters, warnings and their order, but goes further than
Go's `os.Root`. Every subdirectory is opened with `open_dir_nofollow` from its
parent's handle, and every name is looked up in that handle. Go resolves a
relative path from the root each time. As a result, a link swapped in mid-walk
cannot redirect any later lookup. `Entry::open` walks down the same way and
checks identity, size and modification time before any byte is read.

### Go's text where it reaches a report

Warnings carry paths in Go's `%q` form and OS errors in Go's form
(`lstat /x: no such file or directory`). `ad_safety::go_quote` follows
`strconv.Quote`. One difference remains: unassigned code points stay unescaped,
where Go would escape them.

### Dependencies

- `sha2` 0.11 (RustCrypto, MIT/Apache-2.0) gives SHA-256 identical to Go's
  `crypto/sha256`.
- `rustix` with its `process` feature supplies the effective user ID for the
  ownership rule. cap-std already depends on rustix, so this adds no new crate.
- `cargo deny` passes.

### File times are written in UTC for now

Settled in Phase 4: UTC is kept as an intended difference
([ADR 0006](0006-reports-and-cli.md)).

Go writes `File.modified` in the local zone of the machine. Rust writes the
same instant in UTC, and the differential runs Go with `TZ=UTC`. Phase 4 must
choose between matching Go's local offset (for example with `jiff`) and
documenting UTC as an intended change in report text.

## Evidence

- **Ported Go tests.** The tests from `safety`, `scanner`, `junk`,
  `duplicates` and `tests/safety` now live in the crates, together with extra
  cases:
  - stale replaced file
  - FIFO
  - symlink loop
  - permission-denied root and subfolder
  - empty-file groups
  - multi-chunk files
  - the identity-less cap
- **Differential runs.** `parity scan-diff` runs the Go CLI and the Rust crates
  on 12 synthetic trees. The trees cover links, loops, hardlinks, a pipe,
  protected and cloud names, exclusions, depth, entry budget, byte budgets on
  both the hashing and comparison boundaries, overlapping roots, and
  permission-denied paths with names that need quoting. All 12 results are
  identical field by field, including counters, warnings, digests, timestamps
  and decisions. It runs in CI on Linux, macOS and Windows.
- **Mutation testing.** Changing the depth check, the entry budget, the seen
  set, the hashing boundary or the comparison boundary makes `scan-diff` fail.
  The Windows-only identity cap is guarded by a unit test.

## Limitations

- Local runs were on macOS only. Linux and Windows have been type-checked with
  clippy but have not yet been run; the new CI job runs them.
- **Windows behaviour:**
  - File IDs are not available from a directory lookup, so the discovery check
    compares size, time and type, and duplicate aliases are found by opening
    files, as Go's `os.SameFile` does.
  - Every reparse point is skipped, which is stricter than Go.
- Mount boundaries and cancellation timing have unit-level checks only.
