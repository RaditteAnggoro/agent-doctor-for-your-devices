# ADR 0007: Action plans and apply in Rust

- Status: Accepted (2026-12-20), Phase 5. `apply` opened in the CLI by the user the same day.
- Context: [ADR 0001](0001-rust-migration.md) left actions for last.
  [ADR 0005](0005-ui-scan-and-actions.md) splits them in the UI into a plan (U3) and
  the move to Trash (U4). This record covers both halves in `ad-actions`. An item
  can be moved by `agent-doctor-rs apply` and, since stage U4, by approving a file plan
  in `agent-doctor-ui --enable-actions`.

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

### Applying a plan

`ad_actions::apply` keeps Go's order: exact approval hash, action lock, replay check,
scan lock, the whole selection built again from the saved scan and the disk, a synced
attempt marker and `STARTED` journal entry, one native call, then the result. The
journal has Go's format. `trashItemAtURL` gets a file-reference URL after the script
has compared `device:inode` with the plan. A plan is attempted at most once, and
anything unclear is `UNKNOWN`, never retried.

### Deliberately stricter than Go

| Difference | Why |
| --- | --- |
| A `.git` entry that cannot be inspected refuses the plan | Go treats it as "no repository". |
| Every folder between the approved root and the target is opened by handle, and a link refuses the plan | Go checks paths, which can change between two checks. |
| The digest of an app bundle prefixes each part with its length and includes link targets | Two different bundles cannot produce the same input. |
| A file already in a Trash folder is neither a target nor the copy that stays, and a scan does not suggest keeping it | Emptying the Trash would remove the last copy. |
| Target and kept copy get a last check of identity, size and time after the journal entry | Hashing a large copy can take minutes. |
| `COMPLETED` needs the planned identity at the reported Trash location; only a refused permission to read the Trash is excused, and the message says so | Go checks only that the original path is gone. |
| A running app is recognized by its bundle name; other than printable ASCII names are refused | `ps` can show a translocated path, and rewrites other characters. |
| Actions refuse root | Root-owned files would count as the user's own. |
| The native call may take 30 s and is not cancelled once started | Go stops it after 4 s, which only makes the result unknown. |
| A junk plan says when the file is also in a duplicate group | It could be the last copy. |

### Ctrl+C

Until 2026-12-20 Ctrl+C ended the Rust programs at once, which could leave `.lock-*` files
that refused every later action. Now it sets a flag, as in Go, and locks are released. The
same holds for `SIGTERM` and, when the output is a terminal, for closing that terminal.

- **`plan` and `apply`:** before the move the command stops with exit code 130 and changes
  nothing. A move that began is finished and journaled, also when Ctrl+C is pressed again.
- **Scans:** the report covers what was read, is saved with `--store`, and the exit code is
  130. A second Ctrl+C ends the process at once.
- **Questions and waiting for input:** the process ends at once, as before.
- **The UI:** no new request is taken, a scan stops, and the file that is being moved is
  finished. The terminal then says how many files moved.
- **Child programs** run in a process group of their own. Ctrl+C goes to every program in
  the terminal's group, so it would otherwise end `osascript` during the move and leave the
  result unknown.

`SIGKILL`, a crash or a power cut can still leave lock files. That fails safe: the journal
and the marker prevent a second attempt, and the error names the file and says when it may
be deleted.

This needs `signal-hook` 0.4.6 and its `signal-hook-registry` 1.4.9 (MIT or Apache-2.0),
downloaded with the user's permission. `unsafe` code stays forbidden in this workspace, and
the standard library has no signal handling. `ctrlc` would add more crates. The rest of
what they need, `libc` and `errno`, was already there.

## Verification (2026-12-20, macOS arm64)

- `ad-actions` has ports of Go's plan tests: exact target and hash, edits, expiry,
  changed, linked and replaced files, shared parent folders, read budget, retained
  copies, protected and repository paths, app policy. The hash is checked against a
  value computed separately in Python.
- `parity cli-diff` runs 24 new cases (87 in total) with both command lines, including
  `action-status` on a made-up journal. Two `apply` cases only
  check refusals. The harness maps the schema version, the hash and the program name in
  the last lines; the rest is identical.
- Apply is tested with a fake Trash: exact approval, changes before and after the
  journal entry, lost copies, expiry, unclear results, replay, interruption, locks,
  journal failures, and the uninstall branch under a synthetic `HOME`. The native
  script is run up to the line before the move.
- A separate AI agent, given the code but not our conclusions, reviewed the apply path.
  It found no way to move another item, pass without the hash or run a plan twice. It
  asked for the Trash rule, the stricter confirmation, the `ps` rule and more tests;
  all are in. Removing 24 protections one at a time made the tests fail each time.
- The opt-in native test moved one synthetic file and one synthetic bundle to the real
  macOS Trash and restored both with the same identity. macOS refused to let the program
  read the Trash back, so a normal `COMPLETED` carries the note that says so.
- The same opt-in switch runs the whole CLI cycle on one synthetic file: scan, plan, a
  refused wrong hash, apply, restore, and a replay that moves nothing.
- App uninstalls are tested on synthetic bundles only. They were not compared
  with Go on real applications, because that needs a scan of the device.
