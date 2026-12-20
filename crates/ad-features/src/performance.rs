//! Bounded process and capacity samples (Go's `internal/features/performance`).
//!
//! Two cumulative CPU samples, resident memory, memory and disk capacity and
//! user-level startup file names. Process arguments are never read and no
//! process is ever stopped.

mod memory;

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use ad_model::{Coverage, Environment, FeatureResult, Finding, List, Performance};
use ad_safety::open_metadata_directory;
use ad_scan::Cancel;
use serde::Deserialize;

use crate::{Runner, json_rows, native_run, strings};

/// Go's `DefaultSampleDuration`.
pub const DEFAULT_SAMPLE: Duration = Duration::from_secs(3);
const MAX_PROCESSES: usize = 25;
const MAX_STARTUP: usize = 100;

/// Whether Go accepts this CPU observation window.
pub fn valid_sample(duration: Duration) -> bool {
    (Duration::from_secs(1)..=Duration::from_secs(30)).contains(&duration)
}

#[derive(Clone, Debug, PartialEq)]
struct Process {
    pid: i64,
    name: String,
    owner: String,
    rss: i64,
    /// Cumulative CPU seconds in a sample; percent of one core in a result.
    cpu: f64,
}

/// Go's `performance.CollectWithDuration`.
pub fn collect(cancel: &Cancel, env: &Environment, duration: Duration) -> FeatureResult {
    let mut r = FeatureResult {
        feature: "performance".into(),
        support: "PARTIAL".into(),
        coverage: Coverage {
            status: "PARTIAL".into(),
            ..Coverage::default()
        },
        findings: List::empty(),
        warnings: List::empty(),
        errors: List::empty(),
        observations: List::empty(),
        collection_method:
            "bounded native metadata; two cumulative CPU samples; no process arguments".into(),
    };
    if !valid_sample(duration) {
        r.coverage.status = "FAILED".into();
        r.errors
            .push("sample duration must be between 1s and 30s".into());
        return r;
    }
    if cancel.is_done() {
        r.coverage.status = "CANCELLED".into();
        r.warnings.push("Cancelled before collection.".into());
        return r;
    }
    if !matches!(env.os.as_str(), "darwin" | "linux" | "windows") {
        r.support = "UNSUPPORTED".into();
        r.coverage.status = "UNSUPPORTED".into();
        r.warnings
            .push("No performance adapter for this OS.".into());
        return r;
    }
    let run: Runner<'_> = &native_run;
    let sampled = sample(
        cancel,
        &env.os,
        run,
        &|| cancel.wait(duration),
        &Instant::now,
    );
    let (processes, seconds) = sampled.unwrap_or_else(|(why, seconds)| {
        r.errors.push(format!("Process samples unavailable: {why}"));
        (Vec::new(), seconds)
    });
    if cancel.is_done() {
        r.coverage.status = "CANCELLED".into();
        r.warnings.push("Cancelled during sampling.".into());
        return r;
    }
    add_processes(&mut r, processes, seconds);
    let capacity = capacity(cancel, &mut r, &env.os, run);
    r.findings.push(capacity);
    startup(cancel, &mut r, &env.os, ad_platform::home().as_deref());
    r.observations.push(format!("CPU samples separated by {seconds:.3} seconds; CPU is delta cumulative process time / actual elapsed time, 100% = one logical core. Short/coarse native counters may show zero."));
    r.observations.push(
        "Unknown app dependencies and a busy sample do not justify stopping a process.".into(),
    );
    // Go says "the Go-visible execution environment" here.
    r.observations.push("Logical CPU count describes the CPUs this program may use, not guaranteed physical host capacity. Disk capacity covers the current working-directory filesystem only.".into());
    for (i, f) in r.findings.iter_mut().enumerate() {
        f.id = format!("P-{:06}", i + 1);
    }
    for limitation in &env.limitations {
        r.warnings.push(limitation.clone());
    }
    if cancel.is_done() {
        r.coverage.status = "CANCELLED".into();
        r.warnings.push("Cancelled during system or startup metadata collection; retained findings are incomplete.".into());
    }
    r
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The largest processes by resident memory, then by PID.
fn add_processes(r: &mut FeatureResult, mut processes: Vec<Process>, seconds: f64) {
    processes.sort_by(|a, b| b.rss.cmp(&a.rss).then(a.pid.cmp(&b.pid)));
    r.coverage.visited = count(processes.len());
    if processes.len() > MAX_PROCESSES {
        r.coverage.skipped = count(processes.len() - MAX_PROCESSES);
        processes.truncate(MAX_PROCESSES);
        r.warnings.push("Process report contains the 25 largest visible RSS/working-set samples only; it is not a complete ranking by CPU.".into());
    }
    for p in processes {
        r.findings.push(process_finding(p, seconds));
    }
}

fn logical_cpus() -> i64 {
    std::thread::available_parallelism().map_or(0, |n| count(n.get()))
}

fn finding(title: String) -> Finding {
    Finding {
        feature: "performance".into(),
        title,
        paths: List::nil(),
        risk: "UNKNOWN".into(),
        confidence: "MEDIUM".into(),
        recommendation: "INSPECT".into(),
        ..Finding::default()
    }
}

fn process_finding(p: Process, seconds: f64) -> Finding {
    Finding {
        why_flagged: "Visible process resource sample; inclusion is not evidence of a persistent problem.".into(),
        evidence: strings(&["Measured resident memory / Windows working set; cumulative CPU sampled twice; no command-line arguments collected."]),
        limitations: strings(&[
            "Short observation window; shared memory can be counted in multiple RSS values.",
            "PID reuse, process exits and native counter resolution can limit CPU measurements.",
        ]),
        possible_consequences: "Stopping a process manually may interrupt work or dependent services.".into(),
        manual_inspection: format!("Identify the owning app and whether it is in active use; observe it for longer before drawing conclusions. {}", procedure("")),
        performance: Some(Performance {
            logical_cpus: logical_cpus(),
            pid: Some(p.pid),
            process_name: Some(p.name.clone()),
            cpu_percent: Some(p.cpu),
            cpu_semantics: "100% = one logical core; delta cumulative CPU seconds / actual elapsed seconds. Counter precision is OS dependent.".into(),
            rss_bytes: Some(p.rss),
            observation_seconds: seconds,
            owner: Some(p.owner),
            running: Some(true),
            dependency_notes: "Unknown; ask the user before any manual process action.".into(),
            observed_impact: "One short sample; no sustained problem established.".into(),
            ..Performance::default()
        }),
        ..finding(format!("Observed process: {}", p.name))
    }
}

/// Memory and disk capacity of this execution environment.
fn capacity(cancel: &Cancel, r: &mut FeatureResult, os: &str, run: Runner<'_>) -> Finding {
    let mut p = Performance {
        logical_cpus: logical_cpus(),
        memory_pressure_reason: "Pressure classification is not collected by this adapter; free memory and swap amount alone do not establish pressure.".into(),
        cpu_semantics: "Not applicable to system metadata.".into(),
        observed_impact: "Capacity observations are not a diagnosis of workload health.".into(),
        dependency_notes: "System services and container limits may affect these observations.".into(),
        ..Performance::default()
    };
    match os {
        "linux" => {
            if let Ok(info) = ad_platform::read_small("/proc/meminfo", 64 << 10) {
                memory::linux(&mut p, &String::from_utf8_lossy(&info));
            }
        }
        "darwin" => {
            for warning in memory::darwin(cancel, &mut p, run) {
                r.warnings.push(warning.into());
            }
            r.observations.push("macOS free bytes and compressor occupancy are page counts from vm_stat multiplied by its reported page size; free bytes are not available/reclaimable memory. Swap amount comes from sysctl vm.swapusage display units and may be rounded; it is not a swap rate.".into());
        }
        _ => {
            let script = "$ErrorActionPreference='Stop'; Get-CimInstance Win32_OperatingSystem | Select-Object TotalVisibleMemorySize,FreePhysicalMemory | ConvertTo-Json -Compress";
            let args = ["-NoProfile", "-NonInteractive", "-Command", script];
            if let Ok(out) = run(cancel, "powershell", &args) {
                let (total, available) = memory::windows(&out);
                p.memory_total_bytes = total;
                p.memory_available_bytes = available;
                p.memory_free_bytes = available;
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        (p.disk_total_bytes, p.disk_available_bytes) = ad_platform::disk(&cwd);
    }
    Finding {
        why_flagged: "Baseline capacity metadata for interpreting process samples.".into(),
        evidence: strings(&[
            "Nullable metrics are unmeasured, unsupported or inaccessible; disk capacity is the current working-directory filesystem only.",
        ]),
        limitations: strings(&[
            "Memory pressure is not inferred from free memory or a swap amount; available memory, startup enablement and host-level metrics may be unavailable.",
            "Container /proc and filesystem values may reflect host-wide rather than cgroup limits; they are not ChromeOS or Windows host measurements.",
        ]),
        possible_consequences: "No settings or processes were changed.".into(),
        manual_inspection: procedure(os).into(),
        performance: Some(p),
        ..finding("System capacity in this execution environment".into())
    }
}

/// Two process samples around `wait` (which returns `false` if it was cut
/// short). On failure: the reason and the elapsed seconds, as in Go.
fn sample(
    cancel: &Cancel,
    os: &str,
    run: Runner<'_>,
    wait: &dyn Fn() -> bool,
    now: &dyn Fn() -> Instant,
) -> Result<(Vec<Process>, f64), (String, f64)> {
    let first = probe(cancel, os, run).map_err(|e| (e, 0.0))?;
    let start = now();
    if !wait() {
        return Err(("context canceled".into(), 0.0));
    }
    let second = probe(cancel, os, run);
    let elapsed = now().saturating_duration_since(start).as_secs_f64();
    if elapsed <= 0.0 {
        return Err(("observation interval was not measurable".into(), 0.0));
    }
    let second = second.map_err(|e| (e, elapsed))?;
    let before: HashMap<i64, &Process> = first.iter().map(|p| (p.pid, p)).collect();
    let processes = second
        .into_iter()
        .filter_map(|mut p| {
            // A reused PID shows a different name or a smaller counter.
            let old = before
                .get(&p.pid)
                .filter(|old| old.name == p.name && p.cpu >= old.cpu)?;
            p.cpu = (p.cpu - old.cpu) / elapsed * 100.0;
            p.cpu.is_finite().then_some(p)
        })
        .collect();
    Ok((processes, elapsed))
}

fn probe(cancel: &Cancel, os: &str, run: Runner<'_>) -> Result<Vec<Process>, String> {
    if os == "windows" {
        let script = "$ErrorActionPreference='Stop'; @(Get-Process | Where-Object {$null -ne $_.CPU} | Select-Object Id,ProcessName,CPU,WorkingSet64) | ConvertTo-Json -Compress";
        let args = ["-NoProfile", "-NonInteractive", "-Command", script];
        let out = run(cancel, "powershell", &args).map_err(|e| e.to_string())?;
        return parse_windows(&String::from_utf8_lossy(&out)).map_err(|e| e.to_string());
    }
    // `comm`, unlike `args` or `command`, holds only the executable's identity.
    let out =
        run(cancel, "ps", &["-axo", "pid=,uid=,rss=,time=,comm="]).map_err(|e| e.to_string())?;
    Ok(parse_ps(&String::from_utf8_lossy(&out)))
}

fn parse_ps(out: &str) -> Vec<Process> {
    out.split('\n')
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [pid, uid, rss, time, name @ ..] = fields.as_slice() else {
                return None;
            };
            let pid = pid.parse().ok().filter(|pid| *pid > 0)?;
            let rss: i64 = rss.parse().ok().filter(|rss| *rss >= 0)?;
            (!name.is_empty()).then_some(())?;
            Some(Process {
                pid,
                name: name.join(" "),
                owner: (*uid).into(),
                rss: rss.checked_mul(1024)?,
                cpu: cpu_time(time)?,
            })
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Row {
    id: i64,
    process_name: Option<String>,
    #[serde(rename = "CPU")]
    cpu: Option<f64>,
    working_set64: Option<i64>,
}

fn parse_windows(out: &str) -> serde_json::Result<Vec<Process>> {
    let rows: Vec<Row> = json_rows(out)?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(Process {
                pid: Some(row.id).filter(|id| *id > 0)?,
                name: row.process_name.unwrap_or_default(),
                owner: "unknown".into(),
                rss: Some(row.working_set64.unwrap_or(0)).filter(|n| *n >= 0)?,
                cpu: row.cpu.filter(|c| *c >= 0.0 && c.is_finite())?,
            })
        })
        .collect())
}

/// Seconds in `ps` CPU time: `[days-][hours:]minutes:seconds`.
fn cpu_time(text: &str) -> Option<f64> {
    let number = |s: &str| s.parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0);
    let (days, clock) = match text.split_once('-') {
        Some((days, clock)) => (number(days)?, clock),
        None => (0.0, text),
    };
    let fields: Vec<&str> = clock.split(':').collect();
    if !(2..=3).contains(&fields.len()) {
        return None;
    }
    let mut seconds = 0.0;
    for field in fields {
        seconds = seconds * 60.0 + number(field)?;
    }
    Some(days * 86_400.0 + seconds).filter(|total| total.is_finite())
}

fn procedure(os: &str) -> &'static str {
    match os {
        "darwin" => {
            "Use Activity Monitor to compare CPU and Memory over time; inspect Login Items in System Settings."
        }
        "windows" => {
            "Use Task Manager Processes/Startup apps and Settings; review dependencies before changing anything."
        }
        "linux" => {
            "Compare with your system monitor over time; inspect your desktop Startup Applications and systemd user service settings."
        }
        _ => {
            "Use your OS system monitor to compare CPU and memory over time; keep all processes running while reviewing."
        }
    }
}

/// Names of user-level startup files; their contents are never opened.
fn startup(cancel: &Cancel, r: &mut FeatureResult, os: &str, home: Option<&Path>) {
    let Some(home) = home else { return };
    let roots = match os {
        "darwin" => vec![home.join("Library").join("LaunchAgents")],
        "linux" => vec![
            home.join(".config").join("autostart"),
            home.join(".config").join("systemd").join("user"),
        ],
        _ => {
            r.warnings.push(
                "Windows startup inventory is not implemented; use Task Manager Startup apps."
                    .into(),
            );
            return;
        }
    };
    let mut found = 0;
    for dir in roots {
        match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_dir() => {}
            _ => {
                r.warnings
                    .push("Startup metadata directory inaccessible or linked.".into());
                continue;
            }
        }
        let entries = open_metadata_directory(&dir).and_then(|root| root.entries());
        let Ok(entries) = entries else {
            r.coverage.inaccessible += 1;
            continue;
        };
        for entry in entries {
            if found >= MAX_STARTUP || cancel.is_done() {
                break;
            }
            let Ok(entry) = entry else { break };
            let skip = entry
                .file_type()
                .map_or(true, |t| t.is_symlink() || t.is_dir());
            if skip {
                continue;
            }
            found += 1;
            r.findings.push(startup_finding(
                os,
                &dir,
                &entry.file_name().to_string_lossy(),
            ));
        }
    }
    r.warnings.push("Startup review is limited to at most 100 user-level metadata filenames, with no enablement or dependency analysis.".into());
}

fn startup_finding(os: &str, dir: &Path, name: &str) -> Finding {
    let path = dir.join(name).to_string_lossy().into_owned();
    Finding {
        paths: vec![path.clone()].into(),
        why_flagged: "Startup metadata exists; enabled/running state is not established.".into(),
        evidence: strings(&[
            "Filename and source directory only; configuration contents and command arguments were not read.",
        ]),
        limitations: strings(&[
            "Not a complete startup inventory; symlinks, system entries and nested units are omitted.",
        ]),
        possible_consequences:
            "Changing startup entries could affect dependent applications or services.".into(),
        manual_inspection: format!(
            "Confirm in OS settings whether this startup entry is enabled and still needed; filename presence does not measure startup cost. {}",
            procedure(os)
        ),
        performance: Some(Performance {
            startup_source: Some(path),
            cpu_semantics: "Not measured for startup references.".into(),
            dependency_notes: "Unknown; no unit or plist contents are parsed.".into(),
            observed_impact: "Presence only; no startup performance impact measured.".into(),
            ..Performance::default()
        }),
        ..finding(format!("Startup metadata reference: {name}"))
    }
}

#[cfg(test)]
mod tests;
