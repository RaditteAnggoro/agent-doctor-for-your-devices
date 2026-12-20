//! Randomized round-trip properties with a fixed seed (no extra dependency):
//! JSON → model → JSON keeps every value, for timestamps across the whole Go
//! range and for reports mixing nil, empty and filled fields.

use ad_model::{
    Application, Decision, Duplicate, FeatureResult, File, Finding, Junk, List, Performance,
    Report, Timestamp,
};
use serde_json::Value;

/// xorshift64*: deterministic, so a failure reproduces exactly.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self) -> bool {
        self.next() & 1 == 1
    }
    fn int(&mut self) -> i64 {
        // Mix small values, zero and the extremes.
        match self.below(4) {
            0 => 0,
            1 => i64::try_from(self.below(10_000)).unwrap_or(0),
            2 => i64::MAX,
            _ => -i64::try_from(self.below(1 << 40)).unwrap_or(0),
        }
    }
    fn text(&mut self) -> String {
        const WORDS: [&str; 6] = [
            "",
            "a",
            "Ünïcødé ✓",
            "quote\"back\\slash",
            "<html>&",
            "/x/y.tmp",
        ];
        WORDS[usize::try_from(self.below(6)).unwrap_or(0)].to_owned()
    }
    fn list(&mut self) -> List<String> {
        match self.below(3) {
            0 => List::nil(),
            1 => List::empty(),
            _ => (0..self.below(3) + 1).map(|_| self.text()).collect(),
        }
    }
    fn opt<T>(&mut self, make: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.chance() {
            Some(make(self))
        } else {
            None
        }
    }
    fn float(&mut self) -> f64 {
        match self.below(3) {
            0 => 0.0,
            #[allow(clippy::cast_precision_loss)]
            1 => self.below(1000) as f64,
            #[allow(clippy::cast_precision_loss)]
            _ => self.below(1_000_000) as f64 / 997.0,
        }
    }
    fn timestamp(&mut self) -> Timestamp {
        let first = -62_167_219_200; // 0000-01-01T00:00:00Z
        let last = 253_402_300_799; // 9999-12-31T23:59:59Z
        let span = u64::try_from(last - first).unwrap_or(1);
        let offset = (i32::try_from(self.below(47)).unwrap_or(0) - 23) * 3600
            + i32::try_from(self.below(4)).unwrap_or(0) * 15 * 60;
        let nanos = match self.below(3) {
            0 => 0,
            1 => u32::try_from(self.below(1000)).unwrap_or(0) * 1_000_000,
            _ => u32::try_from(self.below(1_000_000_000)).unwrap_or(0),
        };
        let unix = first + i64::try_from(self.below(span)).unwrap_or(0);
        // Skip the rare instant whose local date leaves 0000–9999 at this offset.
        Timestamp::from_unix(unix, nanos, offset)
            .or_else(|_| Timestamp::from_unix(unix, nanos, 0))
            .unwrap_or_default()
    }
}

fn file(r: &mut Rng) -> File {
    File {
        path: r.text(),
        size: r.int(),
        modified: r.timestamp(),
        device: r.text(),
        identity: r.text(),
        hardlink: r.opt(Rng::chance),
        symlink: r.chance(),
        sparse: r.opt(Rng::chance),
        clone: r.opt(Rng::chance),
        cloud: r.chance(),
    }
}

fn finding(r: &mut Rng) -> Finding {
    Finding {
        id: r.text(),
        paths: r.list(),
        evidence: r.list(),
        limitations: r.list(),
        decision: r.opt(|r| Decision {
            state: r.text(),
            reasons: r.list(),
            missing_evidence: r.list(),
            questions: r.list(),
            potential_logical_bytes: r.opt(Rng::int),
            ..Decision::default()
        }),
        junk: r.opt(|r| Junk {
            file: file(r),
            last_accessed: r.opt(Rng::timestamp),
            owning_app: r.opt(Rng::text),
            active_use_hints: r.list(),
            ..Junk::default()
        }),
        performance: r.opt(|r| Performance {
            logical_cpus: r.int(),
            memory_free_bytes: r.opt(Rng::int),
            memory_pressure_level: r.opt(Rng::text),
            memory_pressure_reason: r.text(),
            pid: r.opt(Rng::int),
            cpu_percent: r.opt(Rng::float),
            observation_seconds: r.float(),
            running: r.opt(Rng::chance),
            ..Performance::default()
        }),
        application: r.opt(|r| Application {
            bundle_id: r.opt(Rng::text),
            size_entries: r.int(),
            size_limitations: r.list().to_vec(),
            bundle_modified_at: r.opt(Rng::timestamp),
            related_apps: r.list().to_vec(),
            last_usage: r.opt(Rng::timestamp),
            related_services: r.list(),
            ..Application::default()
        }),
        duplicate: r.opt(|r| Duplicate {
            members: (0..r.below(3)).map(|_| file(r)).collect(),
            physical_reclaimable_bytes: r.opt(Rng::int),
            ..Duplicate::default()
        }),
        ..Finding::default()
    }
}

fn report(r: &mut Rng) -> Report {
    Report {
        timestamp: r.timestamp(),
        elapsed_seconds: r.float(),
        selected_features: r.list(),
        accuracy_notes: r.list(),
        results: (0..r.below(3))
            .map(|_| FeatureResult {
                findings: match r.below(3) {
                    0 => List::nil(),
                    _ => (0..r.below(3)).map(|_| finding(r)).collect(),
                },
                warnings: r.list(),
                errors: r.list(),
                observations: r.list(),
                ..FeatureResult::default()
            })
            .collect(),
        ..Report::default()
    }
}

#[test]
fn timestamps_round_trip_across_the_go_range() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..20_000 {
        let t = r.timestamp();
        let text = t.to_rfc3339_nano();
        assert_eq!(Timestamp::parse(&text), Ok(t), "{text}");
    }
}

#[test]
fn random_reports_round_trip_through_json() -> Result<(), serde_json::Error> {
    let mut r = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..2_000 {
        let original = report(&mut r);
        let text = serde_json::to_string(&original)?;
        let value: Value = serde_json::from_str(&text)?;
        let back: Report = serde_json::from_value(value.clone())?;
        assert_eq!(back, original);
        assert_eq!(serde_json::to_value(&back)?, value);
    }
    Ok(())
}

#[test]
fn unknown_fields_are_ignored_like_go() -> Result<(), serde_json::Error> {
    let report: Report = serde_json::from_str(
        r#"{"scan_id": "scan-x", "added_later": {"nested": [1, 2]},
            "results": [{"feature": "junk", "new_flag": true}]}"#,
    )?;
    assert_eq!(report.scan_id, "scan-x");
    assert_eq!(report.results[0].feature, "junk");
    Ok(())
}
