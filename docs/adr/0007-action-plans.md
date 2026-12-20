# ADR 0007: Action plans in Rust

- Status: Accepted (2026-12-20), Phase 5, plan half.
- Context: [ADR 0001](0001-rust-migration.md) left actions for last.
  [ADR 0005](0005-ui-scan-and-actions.md) splits them in the UI into a plan (U3) and
  the move to Trash (U4). This record covers plans only. Nothing in the Rust build
  can move a file yet: `apply` and `action-status` refuse with exit 3.

## Decisions

### Plan schema 2.0 with a canonical hash

Go hashes the bytes its JSON encoder happens to write, which another language cannot
promise to reproduce. A Rust plan has the same fields with `schema_version` `"2.0"`.
Its approval hash is the lowercase SHA-256 of the plan in
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical JSON, without the
`approval_hash` field. Integers a JSON number cannot hold exactly (beyond ±(2^53−1))
are refused. Unknown fields are refused when a plan is read, so nothing can be added
to a saved plan without it being noticed.

Rust refuses `1.0` plans and Go refuses `2.0` ones. Plans live 15 minutes, so none
needs migrating.

### One implementation for CLI and UI

`ad_actions::prepare` loads the stored scan, applies Go's checks in Go's order,
hashes the target again and saves `<plan>.plan.json` (`0600`, never overwritten).
`ad-cli` and `ad-server` both call it and hold no action rules. `workspace-rules`
refuses any other crate that depends on `ad-actions`.

### Deliberately stricter than Go

| Difference | Why |
| --- | --- |
| A `.git` entry that cannot be inspected refuses the plan | Go treats it as "no repository". |
| Every folder between the approved root and the target is opened by handle, and a link refuses the plan | Go checks paths, which can change between two checks. |
| The digest of an app bundle prefixes each part with its length and includes link targets | Two different bundles cannot produce the same input. |
| The Markdown output ends by saying this build cannot apply the plan | Go prints the `apply` command. |

## Verification (2026-12-20, macOS arm64)

- `ad-actions` has ports of Go's plan tests: exact target and hash, edits, expiry,
  changed, linked and replaced files, shared parent folders, read budget, retained
  copies, protected and repository paths, app policy. The hash is checked against a
  value computed separately in Python.
- `parity cli-diff` runs 20 new cases (83 in total) with both command lines. The
  harness maps the schema version, the hash and the last line; the rest is identical.
- App uninstall plans are tested on synthetic bundles only. They were not compared
  with Go on real applications, because that needs a scan of the device.
