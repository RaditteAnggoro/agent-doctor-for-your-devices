//! Command-line flags with the semantics of Go's `flag` package: `-x` and `--x`
//! are the same, values follow as `-x v` or `-x=v`, booleans take only `-x=v`,
//! and a repeated flag keeps the last value. Flags may follow positional IDs.

use std::time::Duration;

use ad_safety::go_quote;

/// Every flag of every command, as in the Go CLI: one flag set for all. `lang` is
/// the only addition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flags {
    pub scan: String,
    pub data_dir: String,
    pub format: String,
    /// `en` or `id`, checked by the caller.
    pub lang: String,
    pub feature: String,
    pub all: bool,
    pub interactive: bool,
    pub store: bool,
    pub read_only: bool,
    pub confirm_environment: bool,
    pub summary: bool,
    pub share_safe: bool,
    pub output: String,
    pub decision: String,
    pub note: String,
    pub max_files: i64,
    pub max_depth: i64,
    pub max_bytes: i64,
    /// Nanoseconds, like Go's `time.Duration`.
    pub timeout: i64,
    pub sample_duration: i64,
    pub enable_actions: bool,
    pub backup_reviewed: bool,
    pub bundle_only: bool,
    pub finding: String,
    pub action: String,
    pub target: String,
    pub keep: String,
    pub plan: String,
    pub approve: String,
    pub scope: Vec<String>,
    pub exclude: Vec<String>,
    pub positional: Vec<String>,
}

impl Default for Flags {
    fn default() -> Self {
        let text = String::new;
        Self {
            scan: text(),
            data_dir: text(),
            format: "markdown".into(),
            lang: "en".into(),
            feature: text(),
            all: false,
            interactive: false,
            store: false,
            read_only: true,
            confirm_environment: false,
            summary: false,
            share_safe: false,
            output: text(),
            decision: text(),
            note: text(),
            max_files: 10_000,
            max_depth: 12,
            max_bytes: 1 << 30,
            timeout: 30 * SECOND,
            sample_duration: 3 * SECOND,
            enable_actions: false,
            backup_reviewed: false,
            bundle_only: false,
            finding: text(),
            action: text(),
            target: text(),
            keep: text(),
            plan: text(),
            approve: text(),
            scope: Vec::new(),
            exclude: Vec::new(),
            positional: Vec::new(),
        }
    }
}

/// Why parsing stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    Help,
    Invalid(String),
}

enum Slot<'a> {
    Text(&'a mut String),
    List(&'a mut Vec<String>),
    Bool(&'a mut bool),
    Int(&'a mut i64),
    Time(&'a mut i64),
}

impl Flags {
    fn slot(&mut self, name: &str) -> Option<Slot<'_>> {
        Some(match name {
            "scan" => Slot::Text(&mut self.scan),
            "data-dir" => Slot::Text(&mut self.data_dir),
            "format" => Slot::Text(&mut self.format),
            "lang" => Slot::Text(&mut self.lang),
            "feature" => Slot::Text(&mut self.feature),
            "output" => Slot::Text(&mut self.output),
            "decision" => Slot::Text(&mut self.decision),
            "note" => Slot::Text(&mut self.note),
            "finding" => Slot::Text(&mut self.finding),
            "action" => Slot::Text(&mut self.action),
            "target" => Slot::Text(&mut self.target),
            "keep" => Slot::Text(&mut self.keep),
            "plan" => Slot::Text(&mut self.plan),
            "approve" => Slot::Text(&mut self.approve),
            "scope" => Slot::List(&mut self.scope),
            "exclude" => Slot::List(&mut self.exclude),
            "all" => Slot::Bool(&mut self.all),
            "interactive" => Slot::Bool(&mut self.interactive),
            "store" => Slot::Bool(&mut self.store),
            "read-only" => Slot::Bool(&mut self.read_only),
            "confirm-environment" => Slot::Bool(&mut self.confirm_environment),
            "summary" => Slot::Bool(&mut self.summary),
            "share-safe" => Slot::Bool(&mut self.share_safe),
            "enable-actions" => Slot::Bool(&mut self.enable_actions),
            "backup-reviewed" => Slot::Bool(&mut self.backup_reviewed),
            "bundle-only" => Slot::Bool(&mut self.bundle_only),
            "max-files" => Slot::Int(&mut self.max_files),
            "max-depth" => Slot::Int(&mut self.max_depth),
            "max-bytes" => Slot::Int(&mut self.max_bytes),
            "timeout" => Slot::Time(&mut self.timeout),
            "sample-duration" => Slot::Time(&mut self.sample_duration),
            _ => return None,
        })
    }

    /// Go's `reorder`: flags first, so they may follow positional IDs; everything
    /// after `--` is positional.
    fn reorder(&mut self, args: &[String]) -> Vec<String> {
        let (mut flags, mut positional) = (Vec::new(), Vec::new());
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if arg == "--" {
                positional.extend(args.cloned());
                break;
            }
            if !arg.starts_with('-') {
                positional.push(arg.clone());
                continue;
            }
            flags.push(arg.clone());
            let name = arg.trim_start_matches('-');
            let switch = name == "help" || matches!(self.slot(name), Some(Slot::Bool(_)));
            if !arg.contains('=') && !switch {
                flags.extend(args.next().cloned());
            }
        }
        flags.extend(positional);
        flags
    }

    fn set(&mut self, name: &str, inline: Option<&str>, next: Option<String>) -> Result<(), Stop> {
        let invalid = Stop::Invalid;
        let wrong = |value: &str, why: &str| {
            invalid(format!(
                "invalid value {} for flag -{name}: {why}",
                go_quote(value)
            ))
        };
        let Some(slot) = self.slot(name) else {
            return Err(if matches!(name, "help" | "h") {
                Stop::Help
            } else {
                invalid(format!("flag provided but not defined: -{name}"))
            });
        };
        if let Slot::Bool(flag) = slot {
            *flag = match inline.unwrap_or("true") {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
                "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
                other => {
                    return Err(invalid(format!(
                        "invalid boolean value {} for -{name}: parse error",
                        go_quote(other)
                    )));
                }
            };
            return Ok(());
        }
        let Some(value) = inline.map(str::to_owned).or(next) else {
            return Err(invalid(format!("flag needs an argument: -{name}")));
        };
        match slot {
            Slot::Text(text) => *text = value,
            Slot::List(list) => list.push(value),
            Slot::Int(number) => {
                use std::num::IntErrorKind::{NegOverflow, PosOverflow};
                *number = value.parse().map_err(|e: std::num::ParseIntError| {
                    let range = matches!(e.kind(), PosOverflow | NegOverflow);
                    wrong(
                        &value,
                        if range {
                            "value out of range"
                        } else {
                            "parse error"
                        },
                    )
                })?;
            }
            Slot::Time(time) => {
                *time = parse_duration(&value).ok_or_else(|| wrong(&value, "parse error"))?;
            }
            Slot::Bool(_) => {}
        }
        Ok(())
    }
}

/// Parses everything after the command name.
pub fn parse(args: &[String]) -> Result<Flags, Stop> {
    let mut flags = Flags::default();
    let mut args = flags.reorder(args).into_iter().peekable();
    while let Some(arg) = args.next_if(|a| a.len() > 1 && a.starts_with('-')) {
        let name = arg.strip_prefix("--").unwrap_or(&arg[1..]);
        if name.is_empty() {
            break;
        }
        if name.starts_with(['-', '=']) {
            return Err(Stop::Invalid(format!("bad flag syntax: {arg}")));
        }
        let (name, inline) = match name.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (name, None),
        };
        let takes_next =
            inline.is_none() && !matches!(flags.slot(name), None | Some(Slot::Bool(_)));
        let next = if takes_next { args.next() } else { None };
        flags.set(name, inline, next)?;
    }
    flags.positional = args.collect();
    Ok(flags)
}

const SECOND: i64 = 1_000_000_000;
const UNITS: [(&str, i64); 8] = [
    ("ns", 1),
    ("us", 1_000),
    ("µs", 1_000),
    ("μs", 1_000),
    ("ms", 1_000_000),
    ("s", SECOND),
    ("m", 60 * SECOND),
    ("h", 3_600 * SECOND),
];

/// Go's `time.ParseDuration`, in nanoseconds: `1h1m1.5s`, `-2s`, `0`.
fn parse_duration(text: &str) -> Option<i64> {
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: i128 = 0;
    while !rest.is_empty() {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let (number, tail) = rest.split_at(end);
        let end = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(end);
        let unit = UNITS.iter().find(|(name, _)| *name == unit)?.1;
        let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
        if (whole.is_empty() && fraction.is_empty()) || fraction.contains('.') {
            return None;
        }
        let whole: i64 = if whole.is_empty() {
            0
        } else {
            whole.parse().ok()?
        };
        // Digits past 18 are far below one nanosecond.
        let fraction = &fraction[..fraction.len().min(18)];
        let part = if fraction.is_empty() {
            0
        } else {
            let scale = 10i128.pow(u32::try_from(fraction.len()).ok()?);
            fraction.parse::<i128>().ok()? * i128::from(unit) / scale
        };
        total += i128::from(whole) * i128::from(unit) + part;
        if total > i128::from(i64::MAX) {
            return None;
        }
        rest = tail;
    }
    i64::try_from(if negative { -total } else { total }).ok()
}

/// A duration for the scan; zero, which every limit check refuses, if negative.
pub fn duration(nanos: i64) -> Duration {
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(0))
}

/// Go's `Duration.String` for the durations a scan accepts (1ns to 10m).
pub fn show_duration(d: Duration) -> String {
    let nanos = d.as_nanos();
    let decimal = |unit: u128| {
        let digits = unit.ilog10() as usize;
        let fraction = format!("{:0digits$}", nanos % unit);
        let fraction = fraction.trim_end_matches('0');
        let dot = if unit == 1 || fraction.is_empty() {
            ""
        } else {
            "."
        };
        (
            nanos / unit,
            if unit == 1 {
                String::new()
            } else {
                format!("{dot}{fraction}")
            },
        )
    };
    match nanos {
        0 => "0s".into(),
        1..1_000 => format!("{nanos}ns"),
        1_000..1_000_000 => {
            let (n, f) = decimal(1_000);
            format!("{n}{f}µs")
        }
        1_000_000..1_000_000_000 => {
            let (n, f) = decimal(1_000_000);
            format!("{n}{f}ms")
        }
        _ => {
            let (total, f) = decimal(1_000_000_000);
            let (hours, minutes, seconds) = (total / 3600, total / 60 % 60, total % 60);
            match (hours, minutes) {
                (0, 0) => format!("{seconds}{f}s"),
                (0, _) => format!("{minutes}m{seconds}{f}s"),
                _ => format!("{hours}h{minutes}m{seconds}{f}s"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(line: &str) -> Result<Flags, Stop> {
        parse(
            &line
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
    }

    fn refused(line: &str) -> String {
        match run(line) {
            Err(Stop::Invalid(why)) => why,
            other => panic!("{line}: {other:?}"),
        }
    }

    #[test]
    fn flags_follow_go_rules() {
        let f = run("D-1 -scan=abc --max-files 5 --all --store=false x --scope a -scope b -- --y")
            .unwrap_or_default();
        assert_eq!((f.scan.as_str(), f.max_files, f.all), ("abc", 5, true));
        assert!(!f.store && f.read_only);
        assert_eq!(f.scope, ["a", "b"]);
        assert_eq!(f.positional, ["D-1", "x", "--y"]);
        assert_eq!(run("--note -x").unwrap_or_default().note, "-x");
        assert_eq!(run("-h"), Err(Stop::Help));
        assert_eq!(run("--help"), Err(Stop::Help));
    }

    #[test]
    fn refusals_use_go_texts() {
        for (line, want) in [
            ("--bogus", "flag provided but not defined: -bogus"),
            (
                "--max-files x",
                "invalid value \"x\" for flag -max-files: parse error",
            ),
            (
                "--max-files 99999999999999999999",
                "invalid value \"99999999999999999999\" for flag -max-files: value out of range",
            ),
            (
                "--all=maybe",
                "invalid boolean value \"maybe\" for -all: parse error",
            ),
            (
                "--timeout 5",
                "invalid value \"5\" for flag -timeout: parse error",
            ),
            ("--scan", "flag needs an argument: -scan"),
            ("---x", "bad flag syntax: ---x"),
        ] {
            assert_eq!(refused(line), want);
        }
    }

    #[test]
    fn durations_match_go() {
        for (text, nanos, shown) in [
            ("30s", 30 * SECOND, "30s"),
            ("1h1m1.5s", 3661 * SECOND + SECOND / 2, "1h1m1.5s"),
            ("1.5ms", 1_500_000, "1.5ms"),
            (".5s", SECOND / 2, "500ms"),
            ("90s", 90 * SECOND, "1m30s"),
            ("2us", 2_000, "2µs"),
            ("7ns", 7, "7ns"),
            ("10m", 600 * SECOND, "10m0s"),
        ] {
            assert_eq!(parse_duration(text), Some(nanos), "{text}");
            assert_eq!(show_duration(duration(nanos)), shown);
        }
        assert_eq!(parse_duration("-2s"), Some(-2 * SECOND));
        for bad in ["", "-", "5", "s", "1x", "1..5s", ".s", "99999999999h"] {
            assert_eq!(parse_duration(bad), None, "{bad}");
        }
    }
}
