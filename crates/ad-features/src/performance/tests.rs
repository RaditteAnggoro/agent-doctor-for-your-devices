//! Go's `performance_test.go` with fake probes and clocks; no process is read.

use std::cell::{Cell, RefCell};
use std::io;
use std::time::{Duration, Instant};

use ad_model::{Environment, FeatureResult, Performance};
use ad_scan::Cancel;

use super::{
    DEFAULT_SAMPLE, Process, add_processes, collect, cpu_time, memory, parse_windows,
    process_finding, sample, startup,
};
use crate::test_dir::TempDir;

fn denied() -> io::Error {
    io::Error::other("permission denied")
}

/// A clock that reads `elapsed` later on its second call.
fn clock(elapsed: Duration) -> impl Fn() -> Instant {
    let start = Instant::now();
    let calls = Cell::new(0u32);
    move || {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            start
        } else {
            start + elapsed
        }
    }
}

/// Answers the first probe with `first` and later ones with `second`.
fn turns(
    first: &'static str,
    second: &'static str,
) -> impl Fn(&Cancel, &str, &[&str]) -> io::Result<Vec<u8>> {
    let calls = Cell::new(0u32);
    move |_, name, args| {
        assert_eq!(
            (name, args),
            ("ps", ["-axo", "pid=,uid=,rss=,time=,comm="].as_slice())
        );
        calls.set(calls.get() + 1);
        Ok(if calls.get() == 1 { first } else { second }.into())
    }
}

#[test]
fn sample_reports_the_measured_delta_and_no_arguments() {
    let run = turns(
        "42 501 1024 0:01.00 editor with spaces\n",
        "42 501 2048 0:01.10 editor with spaces\n",
    );
    let (mut processes, elapsed) = sample(
        &Cancel::new(),
        "darwin",
        &run,
        &|| true,
        &clock(Duration::from_millis(3250)),
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(processes.len(), 1);
    let p = processes.remove(0);
    assert_eq!((p.rss, p.name.as_str()), (2_097_152, "editor with spaces"));
    assert!((elapsed - 3.25).abs() < 1e-9);
    assert!((p.cpu - 0.10 / elapsed * 100.0).abs() < 1e-8, "{}", p.cpu);
    let f = process_finding(p, elapsed);
    let perf = f.performance.unwrap_or_default();
    assert!(perf.cpu_percent.is_some());
    assert!((perf.observation_seconds - elapsed).abs() < 1e-12);
    assert_eq!(f.recommendation, "INSPECT");
}

#[test]
fn cancelled_failed_and_unmeasurable_samples_stay_unavailable() {
    let run = turns("42 501 1 0:01 app\n", "42 501 1 0:01 app\n");
    let three = Duration::from_secs(3);
    let probes = Cell::new(0u32);
    let counted = |cancel: &Cancel, name: &str, args: &[&str]| {
        probes.set(probes.get() + 1);
        run(cancel, name, args)
    };
    let stopped = sample(&Cancel::new(), "linux", &counted, &|| false, &clock(three));
    assert_eq!(probes.get(), 1, "nothing is probed after stopping");
    assert_eq!(stopped.err().map(|e| e.0), Some("context canceled".into()));
    let failed = sample(
        &Cancel::new(),
        "linux",
        &|_, _, _| Err(denied()),
        &|| true,
        &clock(three),
    );
    assert_eq!(failed.err().map(|e| e.0), Some("permission denied".into()));
    let instant = sample(
        &Cancel::new(),
        "linux",
        &run,
        &|| true,
        &clock(Duration::ZERO),
    );
    assert!(instant.is_err());
}

#[test]
fn a_reused_pid_is_not_compared() {
    for (first, second) in [
        ("42 501 1 0:10 a\n", "42 501 1 0:11 b\n"),
        ("42 501 1 0:10 a\n", "42 501 1 0:01 a\n"),
        ("", "42 501 1 0:01 a\n"),
    ] {
        let got = sample(
            &Cancel::new(),
            "linux",
            &turns(first, second),
            &|| true,
            &clock(Duration::from_secs(3)),
        );
        assert!(got.is_ok_and(|(p, _)| p.is_empty()), "{first}{second}");
    }
}

#[test]
fn cpu_time_matches_go() {
    for (text, want) in [
        ("01:30.50", 90.5),
        ("01:02:03", 3723.0),
        ("2-01:02:03", 176_523.0),
    ] {
        assert_eq!(cpu_time(text), Some(want), "{text}");
    }
    for bad in [
        "invalid",
        "NaN-01:00",
        "-1-01:00",
        "Inf-01:00",
        "1e308-01:00",
        "5",
        "1:2:3:4",
        "1:-2",
    ] {
        assert_eq!(cpu_time(bad), None, "{bad}");
    }
}

#[test]
fn only_the_largest_processes_are_reported() {
    let processes: Vec<Process> = (1..=30)
        .map(|pid| Process {
            pid,
            name: format!("p{pid}"),
            owner: "501".into(),
            rss: if pid <= 2 { 9000 } else { pid },
            cpu: 0.0,
        })
        .collect();
    let mut r = FeatureResult::default();
    add_processes(&mut r, processes, 3.0);
    assert_eq!((r.coverage.visited, r.coverage.skipped), (30, 5));
    assert_eq!(r.findings.len(), 25);
    let titles: Vec<&str> = r
        .findings
        .iter()
        .take(3)
        .map(|f| f.title.as_str())
        .collect();
    assert_eq!(
        titles,
        [
            "Observed process: p1",
            "Observed process: p2",
            "Observed process: p30"
        ]
    );
}

#[test]
fn a_single_windows_process_record_is_read() {
    let one = parse_windows(r#"{"Id":42,"ProcessName":"App","CPU":2.5,"WorkingSet64":2048}"#)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((one.len(), one[0].rss), (1, 2048));
    let many = parse_windows(
        r#"[{"Id":0,"ProcessName":"Idle","CPU":1,"WorkingSet64":1},{"Id":7,"ProcessName":"x","CPU":null,"WorkingSet64":1}]"#,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(many.is_empty());
}

#[test]
fn invalid_windows_and_cancellation_never_probe_the_device() {
    let env = Environment {
        os: "darwin".into(),
        ..Environment::default()
    };
    for ms in [0, 500, 31_000] {
        let r = collect(&Cancel::new(), &env, Duration::from_millis(ms));
        assert_eq!(r.coverage.status, "FAILED");
        assert_eq!((r.findings.len(), r.errors.len()), (0, 1));
    }
    assert_eq!(DEFAULT_SAMPLE, Duration::from_secs(3));
    let cancel = Cancel::new();
    cancel.cancel();
    let r = collect(&cancel, &env, DEFAULT_SAMPLE);
    assert_eq!(r.coverage.status, "CANCELLED");
    assert!(r.findings.is_empty());
    let other = Environment {
        os: "plan9".into(),
        ..Environment::default()
    };
    assert_eq!(
        collect(&Cancel::new(), &other, DEFAULT_SAMPLE).support,
        "UNSUPPORTED"
    );
}

#[test]
fn linux_memory_keeps_missing_values_unknown() {
    let mut p = Performance::default();
    memory::linux(
        &mut p,
        "MemTotal: 1024 kB\nMemFree: 999 kB\nSwapTotal: 10 kB\nSwapFree: 3 kB\n",
    );
    assert_eq!(p.memory_total_bytes, Some(1_048_576));
    assert_eq!(p.memory_free_bytes, Some(999 * 1024));
    assert_eq!(p.memory_available_bytes, None);
    assert_eq!(p.swap_used_bytes, Some(7168));
    let mut p = Performance::default();
    memory::linux(&mut p, "SwapTotal: 10 kB\n");
    assert_eq!(p.swap_used_bytes, None);
}

#[test]
fn vm_stat_uses_the_reported_page_size() {
    for page in [4096i64, 16384] {
        let out = format!(
            "Mach Virtual Memory Statistics: (page size of {page} bytes)\nPages free: 17.\nPages stored in compressor: 800.\nPages occupied by compressor: 3.\n"
        );
        assert_eq!(memory::vm_stat(&out), (Some(17 * page), Some(3 * page)));
    }
    let header = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n";
    assert_eq!(
        memory::vm_stat(&format!("{header}Pages free: 0.\n")),
        (Some(0), None)
    );
    for bad in [
        "bad header\nPages free: 1.\n".to_owned(),
        "Mach Virtual Memory Statistics: (page size of 0 bytes)\nPages free: 1.\n".into(),
        format!("{header}Pages free: 9223372036854775807.\n"),
    ] {
        assert_eq!(memory::vm_stat(&bad), (None, None), "{bad}");
    }
}

#[test]
fn swap_usage_reads_exact_binary_units() {
    for (text, want) in [
        (
            "total = 2048.00M used = 512.25M free = 1535.75M (encrypted)",
            537_133_056,
        ),
        ("total = 0.00M used = 0.00M free = 0.00M", 0),
        ("total = 4G used = 1.5G free = 2.5G", 1_610_612_736),
        ("used = 1234", 1234),
    ] {
        assert_eq!(memory::swap_usage(text), Some(want), "{text}");
    }
    for bad in [
        "",
        "total = 512M",
        "used = unknown",
        "used = -1M",
        "used = NaN",
        "used = 99999999999999999999T",
        "used = 1,2M",
        "used = 1e3M",
        "used = .M",
        "used = 1.2.3M",
        "used = M",
    ] {
        assert_eq!(memory::swap_usage(bad), None, "{bad}");
    }
}

#[test]
fn darwin_memory_does_not_claim_pressure() {
    let calls = RefCell::new(Vec::new());
    let run = |_: &Cancel, name: &str, args: &[&str]| {
        let call = format!("{name} {}", args.join(" "));
        let out = match call.as_str() {
            "sysctl -n hw.memsize" => "8589934592\n",
            "vm_stat " => {
                "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free: 12.\nPages occupied by compressor: 20.\n"
            }
            "sysctl -n vm.swapusage" => "total = 2048M used = 128M free = 1920M\n",
            other => panic!("unexpected probe {other:?}"),
        };
        calls.borrow_mut().push(call);
        Ok(out.into())
    };
    let mut p = Performance::default();
    let warnings = memory::darwin(&Cancel::new(), &mut p, &run);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(calls.borrow().len(), 3);
    assert_eq!(
        (
            p.memory_total_bytes,
            p.memory_free_bytes,
            p.memory_compressed_bytes,
            p.swap_used_bytes
        ),
        (
            Some(8_589_934_592),
            Some(196_608),
            Some(327_680),
            Some(134_217_728)
        )
    );
    assert_eq!(
        (p.memory_available_bytes, p.memory_pressure_level.as_ref()),
        (None, None)
    );
    assert!(!p.memory_pressure_reason.is_empty());

    let mut p = Performance::default();
    let warnings = memory::darwin(&Cancel::new(), &mut p, &|_, _, _| Err(denied()));
    assert_eq!(warnings.len(), 3);
    assert_eq!((p.memory_total_bytes, p.swap_used_bytes), (None, None));
    assert_eq!(
        (p.memory_free_bytes, p.memory_compressed_bytes),
        (None, None)
    );
}

#[test]
fn windows_memory_keeps_missing_values_unknown() {
    for (json, want) in [
        (
            r#"{"TotalVisibleMemorySize":1024}"#,
            (Some(1_048_576), None),
        ),
        (
            r#"{"TotalVisibleMemorySize":1024,"FreePhysicalMemory":0}"#,
            (Some(1_048_576), Some(0)),
        ),
        (
            r#"{"TotalVisibleMemorySize":1,"FreePhysicalMemory":2}"#,
            (Some(1024), None),
        ),
        ("not json", (None, None)),
    ] {
        assert_eq!(memory::windows(json.as_bytes()), want, "{json}");
    }
}

#[test]
fn startup_lists_names_without_reading_files() {
    let home = TempDir::new("startup");
    home.file("Library/LaunchAgents/com.example.agent.plist", "<secret>");
    home.file("Library/LaunchAgents/nested/inner.plist", "x");
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        home.0.join("Library"),
        home.0.join("Library/LaunchAgents/link"),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut r = FeatureResult::default();
    startup(&Cancel::new(), &mut r, "darwin", Some(&home.0));
    assert_eq!(r.findings.len(), 1);
    let f = &r.findings[0];
    assert_eq!(
        f.title,
        "Startup metadata reference: com.example.agent.plist"
    );
    assert!(!format!("{f:?}").contains("<secret>"));
    assert_eq!(r.warnings.len(), 1);

    let mut r = FeatureResult::default();
    startup(&Cancel::new(), &mut r, "linux", Some(&home.0));
    assert_eq!((r.findings.len(), r.coverage.inaccessible), (0, 0));
}
