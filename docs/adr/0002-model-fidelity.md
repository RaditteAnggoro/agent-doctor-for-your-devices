# ADR 0002: Lossless model of Go reports

- Status: Accepted (2026-12-19), Phase 1.
- Context: [ADR 0001](0001-rust-migration.md). Rust must read every report and
  review state the Go CLI saved, and later write the same JSON.

## Decision

- **Field-for-field structs.** `ad-model` mirrors `internal/core/findings` and the
  review state, in Go field order. Enum-like values stay strings so values from
  another version are kept rather than rejected.
- **nil versus empty.** Go writes a nil slice as `null` and an empty one as `[]`;
  reports use the difference ("not collected" against "nothing found").
  `ad_model::List<T>` keeps it. Slices tagged `omitempty` are plain `Vec`s.
- **Timestamps without a date crate.** `Timestamp` parses and writes Go's RFC 3339
  form, keeps the written UTC offset, and reproduces `IsZero`, `After` and
  `int64(Sub(...).Hours() / 24)` including Go's duration saturation. Civil-date
  conversion is checked for every day from year 0000 to 9999.
- **Exact floats.** `serde_json` is built with `float_roundtrip`, so floats parse
  exactly as Go's `strconv` does. A seeded property test found a last-digit change
  without it. Whole-number floats are written without a fraction, as Go does.
- **Protected-path rules live in `ad-model`.** `protected()` is pure string logic
  needed by both the decision rules and the scanners; `ad-safety` reuses it.
- **Decoding follows Go where Go writes it.** Missing fields take zero values and
  unknown fields are ignored. Rust is stricter on input the Go CLI never writes:
  case-insensitive keys, `null` for non-pointer fields, fractions over nine digits.

## Evidence

- Round trip of `examples/sample-findings.json` and of the report and review state
  the Go CLI saves in the parity fixture: every JSON value unchanged.
- The Go CLI annotates findings at scan time with the report timestamp, so its
  saved decisions are an oracle: Rust strips them, re-annotates, and must match
  field for field. A deliberately changed message fails both the unit test and
  the parity check.
- Seeded property tests: 20,000 timestamps across the full range and offsets;
  2,000 random reports mixing nil, empty and filled fields.

## Consequences

- Byte-identical JSON output (Go's HTML escaping, key order of exported maps,
  exponent spelling of floats) is a report-layer task in Phase 3, checked by the
  golden files.
- Windows path cleaning covers drive letters and UNC shares; device paths and
  Windows-specific cases get their full test set when Phase 3 runs on Windows.
