//! `agent-doctor-rs`: the Rust command line during the migration.
//!
//! Port of `internal/cli`: the same commands, flags, messages and exit codes as
//! the Go CLI (`docs/REPORTING.md`). Scans only read. `plan` saves a private plan
//! and changes no target; `apply` moves the one item of an approved plan to the
//! native Trash; `action-status` reads its journal. Ctrl+C ends a scan with a
//! partial report and an action before its move; a move that began is finished.

mod flags;
mod onboarding;
mod reviewer;

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ad_actions::Refusal;
use ad_features::run::{self, PRODUCT, Request, VERSION};
use ad_lang::Lang;
use ad_model::{Report, ReviewState, Timestamp};
use ad_platform::Interrupt;
use ad_report::text;
use ad_safety::{go_path_error, go_quote, no_symlink};
use ad_scan::Cancel;
use ad_session::SessionStore;
use cap_std::fs::{Dir, OpenOptions};
use serde::Serialize;
use serde_json::Value;

use flags::{Flags, duration};

const SUCCESS: u8 = 0;
const FAILED: u8 = 1;
const PARTIAL: u8 = 2;
const UNSUPPORTED: u8 = 3;
const PERMISSION_DENIED: u8 = 4;
const INVALID: u8 = 64;
const INTERRUPTED: u8 = 130;

/// The Go CLI's help, with its two Indonesian lines in English; the binary takes the name `agent-doctor` in Phase 6.
const HELP: &str = "\
Agent Doctor For Your Devices — Scan first. Understand everything. Decide yourself.
Scans are read-only. Experimental action plans require separate exact-target approval.

Want a guided start? Run agent-doctor scan --interactive.
The name and symptom questions can be skipped with Enter or skip.

agent-doctor doctor | version | about
agent-doctor scan --interactive
agent-doctor scan --all --read-only --scope DIR [--scope DIR] [--store]
agent-doctor scan --feature junk|duplicates --scope DIR
agent-doctor scan --feature performance|applications
agent-doctor report --scan ID [--summary] [--feature NAME] [--format markdown|json|csv]
agent-doctor inspect|explain|reveal FINDING --scan ID
agent-doctor review FINDING --scan ID --decision keep|review-later|skip|mark-reviewed [--note TEXT]
agent-doctor session list|resume ID|cancel ID
agent-doctor export --scan ID --format markdown|json|csv --output FILE [--share-safe]
agent-doctor plan --enable-actions --scan ID --finding ID --action trash|uninstall --target PATH --backup-reviewed [--keep PATH] [--bundle-only]
agent-doctor apply --enable-actions --plan ID --approve SHA256
agent-doctor action-status --plan ID

Session commands require a scan saved using --store. --data-dir DIR selects session storage.
Scan limits: --max-files 10000 --max-depth 12 --max-bytes 1073741824 --timeout 30s.
--sample-duration 3s sets CPU observation (1s..30s).
--exclude DIR is repeatable. CSV requires one --feature. --store explicitly writes private local reports.
Remote/container/WSL/Crostini scans require --confirm-environment after doctor review.
Reveal provides containing-folder paths for manual navigation; it never launches files.
Exit codes: 0 success, 1 internal/storage error, 2 partial, 3 unsupported,
4 permission denied, 64 invalid arguments, 130 interrupted.
";
const HELP_NOTE: &str = "\
Language: --lang en|id (default en) for Markdown reports, plans and scan --interactive; JSON, CSV and errors stay in English.
Rust migration build: run it as agent-doctor-rs; it and the Go build refuse each other's plans.
";

/// What ends a command early: the exit code and Go's error text (empty: none).
#[derive(Debug)]
struct Failure(u8, String);

type Outcome = Result<u8, Failure>;

fn fail<T>(code: u8, why: impl ToString) -> Result<T, Failure> {
    Err(Failure(code, why.to_string()))
}

trait OrFail<T> {
    /// Turns any error into a [`Failure`] with this exit code.
    fn or_fail(self, code: u8) -> Result<T, Failure>;
}

impl<T, E: ToString> OrFail<T> for Result<T, E> {
    fn or_fail(self, code: u8) -> Result<T, Failure> {
        self.map_err(|e| Failure(code, e.to_string()))
    }
}

/// The three standard streams, so tests can run commands in-process.
struct Io<'a> {
    input: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    /// `out` is a terminal: long Markdown reports are previewed.
    terminal: bool,
    /// For Markdown and the guided scan; set from `--lang`.
    lang: Lang,
    interrupt: Interrupt,
}

impl Io<'_> {
    fn say(&mut self, line: &str) -> Result<(), Failure> {
        writeln!(self.out, "{line}").or_fail(FAILED)
    }

    /// Progress text. A closed stderr never stops a command.
    fn note(&mut self, line: &str) {
        let _ = writeln!(self.err, "{line}");
        let _ = self.err.flush();
    }

    fn json<T: Serialize>(&mut self, value: &T) -> Result<(), Failure> {
        let json = ad_report::json(value).or_fail(FAILED)?;
        self.out.write_all(json.as_bytes()).or_fail(FAILED)
    }

    /// Prints a report. On a terminal, Markdown shows at most 20 findings per
    /// feature; saved reports and redirected output stay complete.
    fn report(
        &mut self,
        report: &Report,
        format: &str,
        feature: &str,
        share: bool,
        code: u8,
    ) -> Result<(), Failure> {
        let preview = (self.terminal && format == "markdown").then(|| preview(report));
        let report = preview.as_ref().unwrap_or(report);
        let rendered =
            ad_report::render_in(self.lang, report, format, feature, share).or_fail(code)?;
        self.out.write_all(rendered.as_bytes()).or_fail(code)
    }
}

fn preview(report: &Report) -> Report {
    const SHOWN: usize = 20;
    let mut report = report.clone();
    for result in report.results.iter_mut() {
        let total = result.findings.len();
        if total > SHOWN {
            result.findings = result.findings.iter().take(SHOWN).cloned().collect();
            result.warnings.push(format!("Terminal preview: first 20 of {total} findings. Use report/export for the stored complete inventory, or redirect scan output to a file."));
        }
    }
    report
}

/// Runs one command and returns its exit code.
fn run_cli(args: &[String], io: &mut Io<'_>) -> u8 {
    let code = match command(args, io) {
        Ok(code) => code,
        Err(Failure(code, why)) => {
            if !why.is_empty() {
                io.note(&format!("Error: {}", text(&why)));
            }
            code
        }
    };
    if io.out.flush().is_err() && code == SUCCESS {
        return FAILED;
    }
    code
}

fn help(io: &mut Io<'_>) -> Outcome {
    write!(io.out, "{HELP}{HELP_NOTE}").or_fail(FAILED)?;
    Ok(SUCCESS)
}

fn command(args: &[String], io: &mut Io<'_>) -> Outcome {
    let Some((command, rest)) = args.split_first() else {
        return help(io);
    };
    match command.as_str() {
        "--help" | "help" => return help(io),
        "version" => {
            io.say(VERSION)?;
            return Ok(SUCCESS);
        }
        "about" => {
            io.say(&format!(
                "{PRODUCT} {VERSION}\nOriginal creator: Raditte Anggoro\nMIT license (original work), 2026\nSource: https://github.com/RaditteAnggoro/agent-doctor-for-your-devices\nagent-doctor-for-your-devices:raditte-anggoro:2026\nNo telemetry or network calls."
            ))?;
            return Ok(SUCCESS);
        }
        "doctor" if rest.is_empty() => {
            io.json(&ad_platform::detect())?;
            return Ok(SUCCESS);
        }
        "doctor" => return fail(INVALID, "doctor accepts no flags"),
        _ => {}
    }
    let mut flags = match flags::parse(rest) {
        Ok(flags) => flags,
        Err(flags::Stop::Help) => return help(io),
        Err(flags::Stop::Invalid(why)) => {
            io.note(&text(&why));
            io.note("Run with --help for every command and flag.");
            return Ok(INVALID);
        }
    };
    let Some(lang) = Lang::parse(&flags.lang) else {
        return fail(INVALID, "--lang must be en or id");
    };
    io.lang = lang;
    if command == "scan" {
        return scan(&mut flags, io);
    }
    let dir = if flags.data_dir.is_empty() {
        ad_session::default_dir().or_fail(FAILED)?
    } else {
        PathBuf::from(&flags.data_dir)
    };
    let store = SessionStore::new(dir);
    match command.as_str() {
        "plan" | "apply" | "action-status" => action(command, &store, &flags, io),
        "session" => session(&store, &flags, io),
        _ => saved(command, &store, &flags, io),
    }
}

fn scan(flags: &mut Flags, io: &mut Io<'_>) -> Outcome {
    if !flags.positional.is_empty() {
        return fail(INVALID, "unexpected scan arguments");
    }
    let env = ad_platform::detect();
    if flags.interactive
        && let Err(stop) = onboarding::onboard(io.lang, io.input, io.err, &env, flags)
    {
        return stopped(stop, io);
    }
    let features = if flags.all {
        ad_model::FEATURES.map(str::to_owned).to_vec()
    } else {
        flags.feature.split(',').map(str::to_owned).collect()
    };
    let request = Request {
        roots: flags.scope.clone(),
        exclusions: flags.exclude.clone(),
        features,
        max_files: flags.max_files,
        max_depth: flags.max_depth,
        max_bytes: flags.max_bytes,
        timeout: duration(flags.timeout),
        sample: duration(flags.sample_duration),
        confirm_environment: flags.confirm_environment,
    };
    let checked = run::check(&request, &env).or_fail(INVALID)?;
    if !matches!(flags.format.as_str(), "markdown" | "json" | "csv") {
        return fail(INVALID, "unknown format");
    }
    let single = match checked.features.as_slice() {
        [feature] => feature.clone(),
        _ => String::new(),
    };
    if flags.format == "csv" && single.is_empty() {
        return fail(INVALID, "CSV requires a single --feature");
    }
    if flags.interactive {
        if let Err(stop) = onboarding::summary(io.lang, io.err, &env, &checked, flags) {
            return stopped(stop, io);
        }
        if !onboarding::read_answer(io.input).is_ok_and(|a| onboarding::affirmative(&a)) {
            return stopped(onboarding::Stop::Cancelled, io);
        }
    }
    let Some(id) = run::new_scan_id() else {
        return fail(FAILED, "the operating system random source failed");
    };
    let held = io.interrupt.hold_once().or_fail(FAILED)?;
    io.note(if flags.interactive {
        io.lang.pick(
            "Starting the check with those choices. The result appears when it is done.",
            "Sip, aku mulai cek sesuai pilihan tadi. Hasilnya muncul setelah selesai.",
        )
    } else {
        "Scanning the selected execution environment in read-only mode; limits and exclusions apply."
    });
    let cancel = Cancel::with_flag(io.interrupt.flag(), checked.timeout);
    let zone = ad_platform::zone_abbreviation();
    let report = run::scan(&cancel, &checked, env, zone, id);
    let out_of_time = cancel.is_done();
    if flags.store {
        let dir = if flags.data_dir.is_empty() {
            ad_session::default_dir().or_fail(FAILED)?
        } else {
            PathBuf::from(&flags.data_dir)
        };
        SessionStore::new(dir).save(&report).or_fail(FAILED)?;
        io.note(&format!(
            "Saved local report {} (exact paths may be sensitive).",
            report.scan_id
        ));
    }
    drop(held);
    io.report(&report, &flags.format, &single, flags.share_safe, FAILED)?;
    Ok(if io.interrupt.asked() {
        INTERRUPTED
    } else if out_of_time {
        PARTIAL
    } else {
        coverage_code(&report)
    })
}

/// Ends an interactive scan that never started.
fn stopped(stop: onboarding::Stop, io: &mut Io<'_>) -> Outcome {
    match stop {
        onboarding::Stop::Cancelled => {
            io.note(io.lang.pick(
                "OK, we stop here. 0 files removed, 0 apps uninstalled, 0 processes stopped.",
                "Oke, kita berhenti di sini. 0 file dihapus, 0 aplikasi di-uninstall, 0 proses dihentikan.",
            ));
            Ok(INTERRUPTED)
        }
        onboarding::Stop::Refused(why) => fail(INVALID, why),
    }
}

/// The exit code for incomplete collection. `PARTIAL` wins over the others,
/// which keep the first one seen.
fn coverage_code(report: &Report) -> u8 {
    let mut code = SUCCESS;
    for result in report.results.iter() {
        let own = match result.coverage.status.as_str() {
            "COMPLETED" | "SKIPPED" => continue,
            "PERMISSION_DENIED" => PERMISSION_DENIED,
            "UNSUPPORTED" => UNSUPPORTED,
            _ => PARTIAL,
        };
        if code == SUCCESS || own == PARTIAL {
            code = own;
        }
    }
    code
}

/// Action commands: `plan` selects and saves, and changes no target. `apply` needs
/// that plan's hash. `action-status` reads the journal.
fn action(command: &str, store: &SessionStore, flags: &Flags, io: &mut Io<'_>) -> Outcome {
    if flags.share_safe {
        return fail(
            INVALID,
            "action plans and journals require exact private targets; use share-safe export for scan reports instead",
        );
    }
    if !matches!(flags.format.as_str(), "markdown" | "json") {
        return fail(INVALID, "action output supports markdown or json");
    }
    if !flags.positional.is_empty() {
        return fail(INVALID, "use action flags without positional arguments");
    }
    if !(1..=600_000_000_000).contains(&flags.timeout) {
        return fail(INVALID, "action timeout must be 0..10m");
    }
    if command == "action-status" {
        if flags.plan.is_empty() {
            return fail(INVALID, "--plan is required");
        }
    } else if !flags.enable_actions {
        return fail(
            INVALID,
            "experimental actions require --enable-actions; scans remain read-only",
        );
    }
    let interrupt = io.interrupt.clone();
    let refused = |e: Refusal| {
        let code = match e {
            // Always before a move, and before a plan is saved.
            Refusal::Invalid(_) if interrupt.asked() => {
                return Failure(INTERRUPTED, "interrupted; nothing was changed".into());
            }
            Refusal::Invalid(_) => INVALID,
            Refusal::Storage(_) => FAILED,
            Refusal::Unsupported(_) => UNSUPPORTED,
        };
        Failure(code, e.to_string())
    };
    if command == "action-status" {
        io.json(&ad_actions::status(store, &flags.plan).map_err(refused)?)?;
        return Ok(SUCCESS);
    }
    if command == "apply" {
        return apply(store, flags, io, refused);
    }
    let lang = io.lang;
    let options = ad_actions::Options {
        action: flags.action.clone(),
        target: flags.target.clone(),
        retain: flags.keep.clone(),
        backup_reviewed: flags.backup_reviewed,
        bundle_only: flags.bundle_only,
        max_read_bytes: flags.max_bytes,
    };
    let held = io.interrupt.hold();
    let plan = ad_actions::prepare(
        store,
        &ad_platform::detect(),
        &flags.scan,
        &flags.finding,
        &options,
        &Cancel::with_flag(io.interrupt.flag(), duration(flags.timeout)),
    )
    .map_err(refused)?;
    drop(held);
    if flags.format == "json" {
        io.json(&plan)?;
        return Ok(SUCCESS);
    }
    io.say(&format!(
        "{plan} {}\n{action}: {}\n{target}: {}\n{source}: {} / {}\n{size}: {} {physical}\n{expires}: {}",
        plan.id,
        plan.action,
        text(&plan.target.path),
        plan.scan_id,
        plan.finding_id,
        plan.target.logical_bytes,
        plan.expires.to_rfc3339_utc(), plan = lang.pick("Experimental action plan", "Rencana tindakan eksperimental"), action = lang.pick("Action", "Tindakan"), target = lang.pick("Exact target", "Target persis"), source = lang.pick("Source finding", "Asal temuan"), size = lang.pick("Logical bytes", "Byte logis"), physical = lang.pick("(physical recovery unknown)", "(ruang fisik yang kembali tidak diketahui)"), expires = lang.pick("Expires", "Berlaku sampai")))?;
    if let Some(retain) = &plan.retain {
        io.say(&format!(
            "{retain}: {}",
            text(&retain.path),
            retain = lang.pick("Retain", "Tetap disimpan")
        ))?;
    }
    for consequence in &plan.consequences {
        io.say(&format!("- {}", text(&lang.sentence(consequence))))?;
    }
    io.say(&format!(
        "{recovery}: {}",
        text(&lang.sentence(&plan.recovery)),
        recovery = lang.pick("Recovery", "Pemulihan")
    ))?;
    io.say(&format!(
        "{review}\nagent-doctor-rs apply --enable-actions --plan {} --approve {}\n{same}",
        plan.id,
        plan.approval_hash,
        review = lang.pick(
            "No target changed. Review the entire plan, then explicitly approve its hash using:",
            "Belum ada target yang berubah. Baca seluruh rencana, lalu setujui hash-nya dengan:"
        ),
        same = lang.pick(
            "Use the same --data-dir as this plan when overriding the default storage.",
            "Pakai --data-dir yang sama dengan rencana ini kalau memakai lokasi selain bawaan."
        )
    ))?;
    Ok(SUCCESS)
}

fn apply(
    store: &SessionStore,
    flags: &Flags,
    io: &mut Io<'_>,
    refused: impl Fn(Refusal) -> Failure,
) -> Outcome {
    let held = io.interrupt.hold();
    let applied = ad_actions::apply(
        store,
        &ad_platform::detect(),
        &flags.plan,
        &flags.approve,
        &Cancel::with_flag(io.interrupt.flag(), duration(flags.timeout)),
    )
    .map_err(refused)?;
    drop(held);
    io.json(&applied.outcome)?;
    match (applied.replayed, applied.outcome.status.as_str()) {
        (true, "COMPLETED") => {
            io.note("Previously recorded completed outcome; no new native action dispatched.");
            Ok(SUCCESS)
        }
        (true, _) => fail(
            PARTIAL,
            "prior attempt is incomplete or uncertain; no automatic retry",
        ),
        (false, "COMPLETED") => Ok(SUCCESS),
        (false, _) => Ok(PARTIAL),
    }
}

fn session(store: &SessionStore, flags: &Flags, io: &mut Io<'_>) -> Outcome {
    let words: Vec<&str> = flags.positional.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] => fail(INVALID, "session requires list, resume ID or cancel ID"),
        ["list"] => {
            for id in store.list().or_fail(FAILED)? {
                io.say(&id)?;
            }
            Ok(SUCCESS)
        }
        ["resume", id] => resume(store, id, flags, io),
        ["cancel", id] => {
            let _held = io.interrupt.hold();
            store.cancel(id).or_fail(FAILED)?;
            io.say("Review session cancelled; report retained. No source items changed.")?;
            Ok(SUCCESS)
        }
        ["list" | "resume" | "cancel", ..] => Ok(INVALID),
        _ => fail(INVALID, "unknown session subcommand"),
    }
}

fn resume(store: &SessionStore, id: &str, flags: &Flags, io: &mut Io<'_>) -> Outcome {
    #[derive(Serialize)]
    struct Resumed {
        report: Value,
        review_state: ReviewState,
    }
    if !matches!(flags.format.as_str(), "markdown" | "json") {
        return fail(
            INVALID,
            "session resume supports markdown or json; use report for CSV",
        );
    }
    let report = store.load(id).or_fail(FAILED)?;
    let mut state = store.state(&report.scan_id).or_fail(FAILED)?;
    if flags.share_safe {
        state.scan_id = "redacted-scan".into();
        for decision in state.decisions.values_mut() {
            decision.note = "[REDACTED]".into();
            decision.updated_at = Timestamp::default();
        }
    }
    if flags.format == "json" {
        io.json(&Resumed {
            report: ad_report::value(&report, &flags.feature, flags.share_safe).or_fail(FAILED)?,
            review_state: state,
        })?;
    } else {
        io.report(
            &report,
            "markdown",
            &flags.feature,
            flags.share_safe,
            FAILED,
        )?;
        io.json(&state)?;
    }
    Ok(SUCCESS)
}

/// Commands that read one saved scan.
fn saved(command: &str, store: &SessionStore, flags: &Flags, io: &mut Io<'_>) -> Outcome {
    if flags.scan.is_empty() {
        return fail(INVALID, "--scan is required");
    }
    let report = store.load(&flags.scan).or_fail(FAILED)?;
    let (feature, share) = (flags.feature.as_str(), flags.share_safe);
    match command {
        "report" if !flags.positional.is_empty() => Ok(INVALID),
        "report" if flags.summary && share => {
            io.report(&report, "markdown", feature, true, FAILED)?;
            Ok(SUCCESS)
        }
        "report" if flags.summary => {
            for r in report.results.iter() {
                if feature.is_empty() || r.feature == feature {
                    io.say(&format!(
                        "{}: {}; {support} {}; {} {found}; {} {closed}",
                        text(io.lang.status(&r.feature)),
                        text(io.lang.status(&r.coverage.status)),
                        text(io.lang.status(&r.support)),
                        r.findings.len(),
                        r.coverage.inaccessible,
                        support = io.lang.pick("support", "dukungan"),
                        found = io.lang.pick("findings", "temuan"),
                        closed = io.lang.pick("inaccessible", "tidak bisa dibuka")
                    ))?;
                }
            }
            io.say(io.lang.pick(
                "0 files removed, 0 apps uninstalled, 0 processes stopped.",
                "0 file dihapus, 0 aplikasi dicopot, 0 proses dihentikan.",
            ))?;
            Ok(SUCCESS)
        }
        "report" => {
            io.report(&report, &flags.format, feature, share, INVALID)?;
            Ok(SUCCESS)
        }
        "export" => {
            if !flags.positional.is_empty() || flags.output.is_empty() {
                return fail(INVALID, "export requires --output FILE");
            }
            // Rendered first, so an argument error cannot leave a file behind.
            let body = ad_report::render_in(io.lang, &report, &flags.format, feature, share)
                .or_fail(FAILED)?;
            write_new(&flags.output, &body).or_fail(FAILED)?;
            io.say(&format!("Report exported to {}", text(&flags.output)))?;
            Ok(SUCCESS)
        }
        "inspect" | "explain" | "reveal" | "review" => {
            let [id] = flags.positional.as_slice() else {
                return fail(INVALID, "one finding ID is required");
            };
            match command {
                "review" => {
                    let _held = io.interrupt.hold();
                    store
                        .review(&flags.scan, id, &flags.decision, &flags.note)
                        .or_fail(INVALID)?;
                    io.say("Review decision saved; no source items changed.")?;
                }
                "reveal" => {
                    for folder in reviewer::reveal(&report, id).or_fail(FAILED)? {
                        io.say(&format!(
                            "Navigate manually to containing folder: {}",
                            go_quote(&folder)
                        ))?;
                    }
                }
                "inspect" => io.json(&reviewer::inspect(&report, id).or_fail(FAILED)?)?,
                _ => io.json(reviewer::find(&report, id).or_fail(INVALID)?)?,
            }
            Ok(SUCCESS)
        }
        _ => fail(INVALID, "unknown command; see --help"),
    }
}

/// Creates a private file that must not exist yet, below a link-free folder.
fn write_new(path: &str, body: &str) -> Result<(), String> {
    let path = ad_safety::absolute(path).map_err(|e| e.to_string())?;
    let (Some(parent), Some(name)) = (Path::new(&path).parent(), Path::new(&path).file_name())
    else {
        return Err("export requires --output FILE".into());
    };
    no_symlink(&parent.to_string_lossy()).map_err(|e| e.to_string())?;
    let shown = name.to_string_lossy();
    let wrong = |e: &io::Error| match e.kind() {
        // Go's rooted open uses this text on Windows too.
        io::ErrorKind::AlreadyExists => format!("openat {shown}: file exists"),
        _ => go_path_error("openat", &shown, e),
    };
    let dir = Dir::open_ambient_dir(parent, cap_std::ambient_authority()).map_err(|e| wrong(&e))?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = dir.open_with(name, &options).map_err(|e| wrong(&e))?;
    file.write_all(body.as_bytes()).map_err(|e| wrong(&e))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let interrupt = match Interrupt::listen() {
        Ok(interrupt) => interrupt,
        Err(e) => {
            eprintln!("cannot handle Ctrl+C: {e}");
            return ExitCode::from(FAILED);
        }
    };
    let stdout = io::stdout();
    let terminal = stdout.is_terminal();
    let code = run_cli(
        &args,
        &mut Io {
            input: &mut io::stdin().lock(),
            out: &mut stdout.lock(),
            err: &mut io::stderr(),
            terminal,
            lang: Lang::En,
            interrupt,
        },
    );
    ExitCode::from(code)
}

#[cfg(test)]
mod tests;
