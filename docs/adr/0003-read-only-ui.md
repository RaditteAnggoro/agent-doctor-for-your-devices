# ADR 0003: Read-only UI server and server-rendered pages

- Status: Accepted (2026-12-19), Phase 2.
- Context: [ADR 0001](0001-rust-migration.md) chose `tiny_http` behind a small
  interface, to be re-checked at Phase 2, and planned a Leptos (WebAssembly) UI.

## Decisions

### HTTP server: `axum` instead of `tiny_http`

The Phase 2 re-check found two 2026 CVEs against `tiny_http` up to 0.12.0
(request smuggling, header injection) with no upstream fix or maintainer
response; fixes exist only in a single-maintainer fork. Per ADR 0001 the server
moved to `axum` 0.8 (`http1`, `tokio` features only) on a current-thread `tokio`
runtime: 44 crates, all passing `cargo deny`. `getrandom` supplies token bytes.

### Pages rendered in Rust, no JavaScript (maintainer's choice)

Instead of Leptos, `ad-web` renders HTML from the model with pure functions. This
keeps the UI in Rust with zero extra dependencies and no WebAssembly toolchain,
and lets the CSP refuse all scripts (`script-src 'none'`). Charts are SVG built in
Rust; the CRT effect and light theme are CSS-only checkboxes. Fonts use the system
monospace stack, so nothing is downloaded or bundled.

### Security model of `agent-doctor-ui`

- Binds loopback only; `bind` refuses any other address.
- Prints a one-time link. Its random token is exchanged once for a random
  `HttpOnly; SameSite=Strict` cookie; every other path requires the cookie.
- Listens on port 7878 by default so the address stays the same between runs;
  if it is taken or reserved, it falls back to a free loopback port and says so.
  An explicit `--port` never falls back.
- *Revised 2026-12-19 (user request for easier access):* by default the binary
  also hands the link to the platform opener (`/usr/bin/open`, `xdg-open` with a
  desktop session, `%SystemRoot%\System32\rundll32.exe url.dll`), as one
  argument and never through a shell. Trade-off: for a moment the token is
  visible in the process list. A local user who races to use it first can only
  get a read-only view, and the real browser then shows "already used", so the
  theft is visible. `--no-open` restores the print-only behaviour for shared
  machines.
- `Host` (and any absolute-form authority) must be this server's loopback
  address or `localhost` with its port; a present `Origin` must be this server;
  a present `Sec-Fetch-Site` must be `same-origin` or `none`.
- `GET`/`HEAD` only. Strict CSP, `nosniff`, `no-referrer`, `DENY` framing,
  `no-store`, same-origin COOP/CORP, no CORS headers.
- Report text is untrusted: escaped everywhere, and bidirectional and zero-width
  characters are shown as visible `⟨U+XXXX⟩` codes.
- Sessions are read through `ad-session`, which never creates, locks or writes.

## Evidence

- `crates/ad-server/tests/security.rs` (real server, raw HTTP): non-loopback bind
  refused, preferred port used when free and replaced when taken, wrong/reused token, missing/forged cookie, foreign `Host`/`Origin`,
  cross-site fetch, non-GET methods, headers on every response including errors,
  path traversal in IDs and assets, HTML pages without scripts, no writes to the
  session folder.
- `crates/ad-web` tests: every page of the sample report renders; injected
  markup and a U+202E filename cannot produce tags, handlers or hidden text.
- Browser check on synthetic sessions at desktop and 375 px widths: launch link,
  summary, findings, evidence panel, light theme, keyboard order (skip link
  first, toggles reachable with Tab and Space), no console errors.

## Limitations

- [ADR 0005](0005-ui-scan-and-actions.md) extends this viewer:
  - **Stage U1** adds scanning from the UI. POST is allowed on `/scan` and
    `/scan/cancel`, with CSP `form-action 'self'` and
    `Referrer-Policy: same-origin`.
  - **Stage U2** adds review decisions and closing a session's review. POST is
    allowed on `/s/{id}/d/{finding}/review` and `/s/{id}/cancel`; these write
    only the review state.
  - Trash actions (U3–U4) are not implemented.

- The theme and CRT choices reset on each page; persisting them needs a small
  preference cookie.
- No request timeouts: acceptable for a single local user; revisit if the server
  ever accepts more than loopback.
- Identity checks while opening the session folder run on Unix; Windows relies
  on link-refusing opens until Phase 3 tests on a Windows runner.
