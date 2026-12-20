# ADR 0009: One simple clean-up flow in the UI

- Status: Accepted (2026-12-20), on the user's request: scan, see what was found,
  delete some of it with a checklist or all of it, without IDs or other technical
  details, laid out for a desktop window.
- Context: the UI of [ADR 0005](0005-ui-scan-and-actions.md) showed everything the CLI
  knows: sessions, findings, evidence, review decisions, plans and hashes. Deleting one
  file took a finding page, a plan form, a plan page, a tick and 8 typed characters.
- Replaces in ADR 0005: the pages of U2 to U4, the single-file form, the typed code and
  the separate "backups reviewed" tick. Its `POST` checks, the `--enable-actions` flag
  and "the UI calls the same `ad-actions` code" stay.

## The flow

1. **Start** (`/`): one press on Downloads, Desktop or Documents starts a scan for old
   files and duplicates. Another folder can be typed; apps and performance are two links.
2. **Results** (`/s/{id}`): what could be deleted, largest first, with name, place, age
   and size. Nothing is ticked in advance. Two buttons: *Delete selected* and
   *Delete all*.
3. **Confirmation** (`/clean`): every exact file with its full path and, for a duplicate,
   the copy that stays. One button.
4. **Result** (`/clean`): what moved to the Trash, what was left alone and why.

Short work is finished before the answer, so a progress page appears only when something
takes longer than about 1.5 seconds. There is still no JavaScript.

IDs, evidence, hashes and limits are in *Full report* (`/s/{id}/report`, the Markdown
report as plain text) and in the CLI. Review decisions (`keep`, `review-later`, …) are
made in the CLI only.

## Decisions

### Many files, still one plan each

The action contract does not change. Each picked file gets its own immutable plan from
`ad_actions::prepare` and is carried out by `ad_actions::apply` with that plan's full
hash, a second check of identity and content, the native Trash and its own journal.
There is no batch plan and no second way to move a file.

### What one confirmation approves

It approves exactly the plans whose files are listed on that page. The page holds a
random single-use token for that list. The token stops working when it is used, when a
newer choice is made, when a plan expires (15 minutes) and when the server stops.
*Delete all* leads to the same page: no button on the results page moves anything.

`AGENTS.md` asked for "fresh per-plan user approval". This confirmation covers several
plans, so that safety rule needed the user's explicit acceptance. The user accepted it on
2026-12-20, after the first commit of this flow, and the rule now says so. It applies only
to a confirmation that the user gives in the UI. In the CLI, and whenever an agent acts for
the user, every plan still needs its own approval.

The text next to the delete buttons asks for files that are no longer needed or backed
up. It takes the place of the separate tick.

### One copy always stays

The server decides this, not the page. Files are compared by their identity on disk, so
two spellings of one path count as one file. From every group of identical files at least
one copy that still exists is kept, even when all of them are ticked, and each plan is
bound to the kept copy, which is checked again right before the move. A leftover that also
has copies is offered once, with its copies.

When only one copy of a group is left, the same scan never offers it, even if it is an old
leftover itself. After a new scan it is an ordinary file again.

### When something is unclear, stop

A file that changed or is refused is left alone and listed with the reason; the rest goes
on. After a result that is not certain nothing more is tried. That file is named on the
result, results and start pages for a day, also after a restart, because this comes from
the journals. It is not offered again from the same scan, so it cannot block the others.
When something stops the work before a move, such as a lock file that an interrupted run
left behind, the page says that nothing was tried and why.

### Limits

At most 500 files per confirmation, largest first; the page says how many remain. Refused
files do not count. Checking ends after 5 minutes, so that enough of the plans' 15 minutes
is left to read the list. One list at a time. Scans from the UI read at most 100,000
entries, 32 levels, 16 GiB and 5 minutes. Deleting needs a scan of the last 24 hours and an
open review session.

## Checks

- `ad-web`: the selection rules (one copy stays, no file twice, protected files never
  offered), every page in both languages without mixed words, untrusted text escaped, no
  IDs in the visible text, an unclear move never shown as done.
- `ad-server/tests/security.rs`, with a fake Trash behind the real action code: the
  `POST` checks on every new route; no route without the flag; nothing moves before the
  confirmation; wrong, old and reused tokens; every copy ticked; a second round after the
  first; files changed after the confirmation; four kinds of unclear result and what comes
  after them; a lock file; more than 500 files, also when the first 500 are refused;
  expired, stopped and failed checks; closed and old scans; Stop and a double click during
  a move.
- An independent review by a separate AI agent before the first commit. It found that a
  second round could delete the last copy of an old duplicate, that two spellings of one
  folder could do the same, and that one refused file or lock could block or mislead. These
  are fixed as described above, each with a test. The tests were then checked by breaking
  the code on purpose.
- A run in a real browser at 1440 × 900 with synthetic files and the real macOS Trash.

## Limits

- App bundles are deleted from the CLI only.
- The result page lasts until the next choice or until the server stops; the journals
  stay, see `action-status`.
- A narrow window shows one column; phones are not a target.
- A report with tens of thousands of findings can be larger than the 128 MiB that a session
  may have. It is saved but cannot be opened; scan a smaller folder.
