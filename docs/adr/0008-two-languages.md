# ADR 0008: English and Indonesian in the UI and reports

- Status: Accepted (2026-12-20), on the user's request: English is the main language,
  Indonesian an option, reports included.
- Context: the UI was written in Indonesian, the reports in English, and the guided scan
  of the Go CLI speaks Indonesian only.

## Decisions

### What is stored stays English

Saved reports, plans, review state and journals do not change with the language. Plan
hashes, share-safe export and the comparison with Go keep working, and one session can be
read in either language at any time.

### `ad-lang` translates only what this tool wrote

`ad-lang` is a pure crate with a catalog of every sentence and code the collectors,
decisions, plans and sessions can write. A text that is not in the catalog is shown as
recorded. Callers look up only fields that hold such sentences; file, app and process
names, paths, notes and messages of the operating system are never looked up, so an app
called "UNKNOWN" keeps its name. Values inside a sentence are moved over unchanged, and
escaping happens after the translation.

A test reads the sources of those crates and fails when a sentence has no Indonesian
version.

### Where the language comes from

| Place | Choice |
| --- | --- |
| `agent-doctor-ui` | `English` / `Indonesia` in the header; a cookie of this server remembers it for a year. Default English. |
| `agent-doctor-rs` | `--lang en\|id`, default `en`: Markdown reports, `report --summary`, `plan` and `scan --interactive` |

The language of the operating system is not read: the same command gives the same output
on every machine.

The two links are `GET` requests that set only this cookie and return to one of the
server's own pages. They need the sign-in like every other page.

### What stays English

JSON and CSV (data for other programs), error messages and `help` of the CLI, exit codes,
IDs, and the status words of a journal. The [beginner guide](../PANDUAN_PEMULA.md) stays
Indonesian.

### Difference from Go

`agent-doctor-rs scan --interactive` asks in English unless `--lang id` is given. With
`--lang id` the questions are Go's, word for word; `parity cli-diff` compares them.

## Checks

- English Markdown is still byte-identical to Go's (`report-diff`, `cli-diff`).
- Indonesian Markdown has the same headings, lists and tables, and no English sentence.
- Every UI page is rendered in both languages: the same forms and links, no mixed words.
- The language switch cannot redirect to another address and gives no access.

## Limits

- A saved report from another version may hold sentences the catalog does not know; they
  are shown in English.
- Adding a message means adding its Indonesian version, or the test fails.
