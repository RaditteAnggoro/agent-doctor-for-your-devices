# ADR 0005: Scan, review and Trash actions from the UI

- Status: **Accepted** (proposed 2026-12-19; the `AGENTS.md` change below was
  accepted by the user on 2026-12-20). Stages U1 (scan), U2 (review), U3 (plans) and
  U4 (Trash) are implemented; the evidence for each is below. They are in the
  [migration plan](../../.agents/artifacts/rust-migration/plan.md#ui-track-stages-u1u4).
- Since 2026-12-20 [ADR 0009](0009-simple-clean-up-flow.md) replaces the pages of U2 to
  U4, the form for one file, the typed code and the separate tick. The sections below
  describe what was built first.
- Context: [ADR 0003](0003-read-only-ui.md) made `agent-doctor-ui` a read-only
  viewer. The user wants to use the UI as the main way to work: choose a folder,
  scan, review findings, decide what to keep, move selected files to Trash, and
  read reports. The CLI stays available for everything.

## What does not change

These hold for every stage. A stage that cannot keep them does not ship.

- Scans stay read-only. Scan collectors never invoke actions.
- Actions keep the exact `plan`/`apply` contract of [ACTIONS.md](../ACTIONS.md):
  - one finding and one exact path per plan;
  - an immutable plan with a SHA-256 hash;
  - a separate, fresh approval of that plan;
  - revalidation of identity and content right before dispatch;
  - native macOS Trash only, with no permanent-delete or privilege-escalation
    fallback;
  - a private journal;
  - plans expire after 15 minutes, and source scans must be at most 24 hours old;
  - helper, system, security and VPN apps stay blocked.
- The UI calls the same `ad-actions` API as the CLI. `ad-server` contains no
  action logic of its own.
- Loopback only, no network request, no telemetry.
- The CLI keeps every command. The UI is a second way in, not a replacement.

## Decisions

### Forms without JavaScript

Mutating requests use plain HTML `POST` forms. The CSP keeps `script-src 'none'`
and changes `form-action` from `'none'` to `'self'`. Long scans show a progress
page that reloads itself with `<meta http-equiv="refresh">`; it needs no script.
Keeping JavaScript out keeps cross-site scripting from ever reaching the actions.

### Every POST carries four checks

A `POST` is refused unless all of these hold:

1. The `ad_ui` cookie is present (`SameSite=Strict`, as today).
2. `Origin` is **present** and names this server. For `GET`, Origin is only
   checked when present.
3. `Sec-Fetch-Site` is `same-origin` whenever it is present.
4. A per-session form token in a hidden field matches. It is compared in
   constant time and rotates whenever an action form is shown.

`Host` checks, no CORS, `no-store` and `frame-ancestors 'none'` stay as they are.

### Choosing what to scan

A browser cannot hand a native folder path to a page without script. The scan
form therefore offers two ways to choose:

- a text field for an absolute path;
- buttons for common folders (Downloads, Desktop, Documents).

The server resolves the choice through `ad_safety::root`. Protected, whole-volume,
cloud, link and parent-traversal scopes are rejected with the same messages the
CLI gives. Limits (depth, files, bytes) default to the CLI defaults.

### One scan at a time

Only one scan runs at a time. It runs on a worker thread with `ad_scan::Cancel`,
and a Cancel button sends a `POST`. The finished report is saved through the
Phase 4 `ad-session` write path (lock, atomic write, `0600`), so the CLI, the Go
binary and the UI all see it.

### Actions only when asked for, at every start

The UI shows plan and Trash controls only when it was started with
`--enable-actions`, matching the CLI flag. Without the flag, the action routes
return 404. Actions run on macOS only, the same as the CLI.

### Approval that proves the plan was read

The plan page shows the complete plan:

- the source scan and finding;
- the exact selected path, and the retained path for duplicates;
- the logical size;
- the consequences;
- the expiry time;
- the recovery route;
- the full hash.

To approve, the user ticks "backups reviewed" and types the first 8 characters
of the plan hash shown on the page. The approval form is bound to that plan ID
and hash and is valid once, until the plan expires. The server then calls
`ad_actions::apply` with the full hash, exactly like
`apply --plan ID --approve HASH`.

### Change to `AGENTS.md` needed before U3

The current rule says experimental actions belong only in
`internal/core/actions` "and the separately selected plan/apply CLI boundary".
The proposed wording:

> … belong only in `internal/core/actions` (Rust: `crates/ad-actions`) and the
> plan/apply boundary, reached either from the CLI or from `agent-doctor-ui`
> started with `--enable-actions`. Both use the same plan, approval, revalidation
> and journal code.

This is a change to a project safety rule, so it needed the user's explicit
acceptance. The user accepted this wording on 2026-12-20 and it is now in
`AGENTS.md`. The independent review before anything is moved (U4) still applies.

## Consequences

- The UI becomes an attack surface that can change files, not just read them.
  The local defences are:
  - loopback only;
  - one-time launch token;
  - Strict cookie;
  - a required Origin on POST;
  - form tokens;
  - the actions flag;
  - per-plan typed approval.

  A local process running as the same user can still drive the UI. That is the
  same trust boundary as the CLI.
- The auto-open trade-off in ADR 0003 matters more once actions exist. When
  started with `--enable-actions`, the launch link is printed only, never handed
  to an opener, so the token never appears in another process's arguments.
- More states to test: scan running, cancelled, failed, partial; plan expired,
  stale or blocked; apply STARTED, UNKNOWN, completed.

## U1 evidence (2026-12-19)

What shipped:

- `ad-session` save: Go's `.lock-<id>`, refusal of an existing ID, `0700` folders,
  and a `0600` temporary file that is synced, renamed into place and followed by
  a folder sync.
- `ad-platform`: probes and environment detection (port of `discovery`).
- `ad_features::run`: Go's checks, envelope and cancelled-feature results.
- `ad-server`: `/scan`, `/scan/status`, `/scan/cancel`.

Checks:

- `crates/ad-server/tests/security.rs` covers the four `POST` checks; refuses
  `Origin: null`, `Sec-Fetch-Site: none` on POST, a wrong content type, and
  oversized or malformed forms; allows POST only on the scan routes; rejects
  protected, missing, `..` and empty scopes, bad limits and no feature, with
  CLI messages; and runs a real end-to-end scan that leaves the folder
  untouched and writes a `0600` session.
- `parity scan-diff` now runs the UI pipeline. For all 12 synthetic trees the
  whole report matches Go, apart from elapsed time and version. A session saved
  by the Rust store loads unchanged through Go's `agent-doctor report --scan`.
- Browser check on synthetic folders at desktop and 375 px widths:
  - the form;
  - a scan that leads to its summary;
  - progress with Stop, which leaves a PARTIAL/CANCELLED report;
  - no console errors and no horizontal overflow.

Differences and limits:

- `Referrer-Policy` is `same-origin`, not `no-referrer`: with `no-referrer`,
  browsers send `Origin: null` on same-origin POSTs.
- The report `version` is `0.3.0-rust`. File modification times are written in
  UTC; Go writes local time. Both are valid RFC 3339, and the Phase 4 time-offset
  decision still applies.
- `display_timezone` comes from `date +%Z`; it is `UTC` where that probe is
  unavailable, including Windows.
- JSON is written by `serde_json`, which does not escape `<`, `>` and `&` as
  Go's encoder does. Go reads it unchanged, as the check above shows.
- Only junk and duplicates. Applications and performance wait for the Phase 4
  collectors.
- Progress shows elapsed time, not live counters.

## U2 evidence (2026-12-19)

What shipped:

- `ad-session`: `review` and `cancel`, ports of Go's `Store.Review` and
  `Store.Cancel`. They take the same `.lock-<id>`, run the same checks in the
  same order with the same messages, and write `<id>.review.json` atomically
  like `save`.
- `ad-server`: `POST /s/{id}/d/{finding}/review` and `POST /s/{id}/cancel`. The
  guard accepts POST only on those exact shapes with valid IDs, plus the U1
  scan routes. Both need the same four checks. Closing a session also needs a
  ticked confirmation, checked by the server too.
- `ad-web`:
  - every finding page has a form with Go's four decisions (`keep`,
    `review-later`, `skip`, `mark-reviewed`; the plan's "keep / compare /
    later" was shorthand) and a note;
  - feature pages filter by recorded decision as well as by state;
  - the summary page closes the review.

  A closed session shows no forms.

Checks:

- `ad-session` tests:
  - the review file is `0600` and Go-shaped;
  - a decision replaces only its own entry;
  - the report is never touched;
  - Go's refusals are reproduced: unknown decision, a note over 8192 bytes
    (8192 two-byte characters are accepted), bad ID, unknown finding, missing
    session, busy lock, linked state file, closed session;
  - cancel is idempotent.
- The `crates/ad-server/tests/security.rs` review test:
  - Origin, cookie and token are enforced;
  - CRLF in a note is stored as LF, and a `<script>` note is stored verbatim
    but shown escaped;
  - refusals write nothing;
  - malformed and extra-segment POST paths get 405;
  - closing needs the tick, and afterwards new decisions get 409;
  - only the report and its review file exist afterwards.
- `parity scan-diff` alternates Go and Rust on one session folder:
  - Rust records, and Go's `session resume` reads the identical state;
  - Go records a second decision, and Rust reads both;
  - Rust closes the review, and Go refuses a new decision with its own message.
- Browser check on synthetic folders:
  - scan, decide with a note containing markup, filter by decision, and close
    the review (the browser blocks the close without the tick);
  - the Go CLI then reads `CANCELLED` and refuses;
  - no console errors;
  - at 375 px the finding page now fits. A 64-character hash had widened the
    evidence column; the grid columns now use `minmax(0, 1fr)`.

Differences and limits:

- The form token is one random value per server run, not rotated per form.
  This is enough for these two routes, which change only review state.
  Rotation stays a requirement for the U3/U4 action forms.
- The note is limited by bytes on the server, as in Go. The browser's
  `maxlength` counts characters, so a long non-ASCII note is refused by the
  server rather than by the field.

## U3 evidence (2026-12-20)

What shipped, only with `--enable-actions` (the plan format is
[ADR 0007](0007-action-plans.md)):

- `POST /s/{id}/d/{finding}/plan` and `GET /plans/{id}`. Without the flag both
  return 404. No route can apply a plan.
- Finding pages for junk and exact duplicates have a plan form. It sends positions
  in the saved finding, never paths, and nothing is chosen in advance.
- Each form shown gets its own single-use token, bound to that finding, on top of
  the four `POST` checks. At most 32 are open at once.
- The plan page shows the target, the kept copy, consequences, recovery, source,
  expiry and the full hash.
- The launch link is only printed. Outside native macOS the program refuses to start
  with the flag (exit 3).

Checks:

- `security.rs`: 404 without the flag; the four checks; the token works once and only
  for its finding; missing tick, same copy, unknown copy and a path sent instead of a
  position are refused and save nothing; a changed file and a closed review are
  refused; the plan file is `0600` and both files keep their content.
- Browser check on synthetic files at desktop and 375 px: scan, form, plan page and a
  refusal. No horizontal overflow and no script on the page.

Limits:

- App uninstall plans are only in the CLI.
- Not every CLI refusal is repeated through the UI. Both call the same function, and
  the CLI cases are compared with Go.

## U4 evidence (2026-12-20)

What shipped, only with `--enable-actions`:

- `POST /plans/{id}/apply`. It needs the four `POST` checks, a single-use token bound
  to the plan ID and its full hash, the tick, and the first 8 hash characters typed in.
  The server then calls `ad_actions::apply` with the full hash, like the CLI.
- `GET /plans/{id}` shows the approval form while the plan is valid and was never
  attempted. Afterwards it shows the journal entry: both locations, times, counts and
  what to do when the result is `STARTED` or `UNKNOWN`. There is no retry button.
- A refused request says only that *this request* moved no file, because another tab may
  have carried the plan out. The page says that no file moved yet only when there is
  neither a journal entry nor an attempt marker. The moved counts are shown as unknown
  unless the result is `COMPLETED` or `NOT_DISPATCHED`.
- The move runs to its end and is journaled even if the browser is closed.

Checks (`security.rs`, with a fake Trash behind the real action code):

- each `POST` check, foreign, reused and missing tokens, wrong or partial codes, and a
  missing tick move nothing;
- a replaced, edited or expired plan, a changed target or kept copy, and a closed review
  are refused;
- a failed native call, a move whose helper did not answer, a crash, a result that cannot
  be recorded, and a lost or unreadable journal are shown as unclear and offer no form;
- two forms sent together, and a closed browser, still give one native call; a wrong code
  sent during or after the move does not claim that nothing moved.

`program.rs` runs the built program: plan pages exist only with `--enable-actions`, and
that flag opens no browser.

An independent review before opening found no way to move a file without full approval or
to carry out a plan twice. It did find pages that could deny a move that had happened
(a wrong code from a second tab, counts of 0 for an unclear result, a lost journal); those
are fixed and tested as listed above. One manual run on macOS used a synthetic file in a
real browser and the real Trash: plan, approval, result page and the back button worked,
and the file was then restored by hand.

Limits:

- App bundles are applied from the CLI only.
- There is no list of earlier plans; the result stays at the plan's address, and in
  `action-status`.
- Stopping the server with Ctrl+C during a move can leave lock files, as in the CLI
  ([ADR 0007](0007-action-plans.md)).

## Not decided here

- Selecting several findings and approving them together: decided in
  [ADR 0009](0009-simple-clean-up-flow.md). The CLI still takes one plan at a time.
- Restore from Trash, or emptying Trash. Neither exists in the CLI.
- Actions on Windows or Linux.
