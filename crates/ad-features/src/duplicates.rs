//! Exact-duplicate groups (Go's `internal/features/duplicates`): size buckets,
//! hardlink aliases removed, sequential streaming SHA-256, then a full byte
//! comparison against the first member. Every read is charged to one byte
//! budget and checks cancellation; a file that changed is left out.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Read;

use ad_model::{Duplicate, FeatureResult, File, Finding, List};
use ad_scan::{Cancel, Entry, Inventory};
use sha2::{Digest, Sha256};

const BUFFER: usize = 64 * 1024;
const MAX_WARNINGS: usize = 50;
const UNKNOWN_IDENTITY_CAP: usize = 1024;

/// Why a budgeted read stopped early.
enum Stop {
    Cancelled,
    Budget,
    Io,
}

/// Go's `budgetReader`: every read checks cancellation and is charged to the
/// shared byte budget.
struct Budget<'a> {
    cancel: &'a Cancel,
    remaining: i64,
    read: &'a mut i64,
}

impl Budget<'_> {
    /// One `Read` call of at most `buf.len()` bytes; `Ok(0)` is end of file.
    fn read(&mut self, file: &mut cap_std::fs::File, buf: &mut [u8]) -> Result<usize, Stop> {
        if self.cancel.is_done() {
            return Err(Stop::Cancelled);
        }
        if self.remaining <= 0 {
            return Err(Stop::Budget);
        }
        let cap = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = file.read(&mut buf[..cap]).map_err(|_| Stop::Io)?;
        let counted = i64::try_from(n).unwrap_or(i64::MAX);
        self.remaining -= counted;
        *self.read += counted;
        Ok(n)
    }

    /// Go's `io.ReadFull` through the budget: fills `buf` or fails.
    fn read_full(&mut self, file: &mut cap_std::fs::File, buf: &mut [u8]) -> Result<(), Stop> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.read(file, &mut buf[filled..])? {
                0 => return Err(Stop::Io),
                n => filled += n,
            }
        }
        Ok(())
    }
}

struct Collector<'a> {
    cancel: &'a Cancel,
    result: FeatureResult,
    remaining: i64,
}

impl Collector<'_> {
    fn fail(&mut self, message: &str) {
        self.result.coverage.status = "PARTIAL".into();
        self.result.support = "PARTIAL".into();
        if self.result.warnings.len() < MAX_WARNINGS {
            self.result.warnings.push(message.to_owned());
        }
    }

    fn cancelled(&mut self) -> bool {
        let done = self.cancel.is_done();
        if done {
            self.result.coverage.status = "CANCELLED".into();
            self.result.support = "PARTIAL".into();
        }
        done
    }

    fn budget(&mut self) -> Budget<'_> {
        Budget {
            cancel: self.cancel,
            remaining: self.remaining,
            read: &mut self.result.coverage.bytes_read,
        }
    }

    /// Streams `size` bytes into SHA-256; `None` if short, cut off or changed.
    fn hash(&mut self, entry: &Entry, mut file: cap_std::fs::File) -> Option<String> {
        let size = entry.file.size;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; BUFFER];
        let mut left = size;
        let mut budget = self.budget();
        let mut ok = true;
        while left > 0 {
            let want = usize::try_from(left).unwrap_or(usize::MAX).min(BUFFER);
            match budget.read(&mut file, &mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    left -= i64::try_from(n).unwrap_or(i64::MAX);
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        self.remaining = budget.remaining;
        let valid = entry.unchanged(&file);
        if !ok || left != 0 || !valid {
            return None;
        }
        let mut digest = String::with_capacity(64);
        for byte in hasher.finalize() {
            let _ = write!(digest, "{byte:02x}");
        }
        Some(digest)
    }

    /// Full byte comparison of `member` against `reference`.
    fn same_bytes(
        &mut self,
        reference: &Entry,
        a: &mut cap_std::fs::File,
        member: &Entry,
        b: &mut cap_std::fs::File,
    ) -> bool {
        let mut left = member.file.size;
        let (mut aa, mut bb) = (vec![0u8; BUFFER], vec![0u8; BUFFER]);
        let mut budget = self.budget();
        let mut equal = true;
        while left > 0 {
            let size = usize::try_from(left).unwrap_or(usize::MAX).min(BUFFER);
            let ra = budget.read_full(a, &mut aa[..size]);
            let rb = budget.read_full(b, &mut bb[..size]);
            if ra.is_err() || rb.is_err() || aa[..size] != bb[..size] {
                equal = false;
                break;
            }
            left -= i64::try_from(size).unwrap_or(i64::MAX);
        }
        self.remaining = budget.remaining;
        let valid = reference.unchanged(a) && member.unchanged(b);
        equal && valid
    }
}

fn finding(number: usize, digest: &str, verified: &[&Entry]) -> Finding {
    let members: Vec<File> = verified.iter().map(|e| e.file.clone()).collect();
    let paths: Vec<String> = members.iter().map(|f| f.path.clone()).collect();
    let redundant = i64::try_from(members.len() - 1)
        .unwrap_or(i64::MAX)
        .saturating_mul(members[0].size);
    let strings =
        |items: &[&str]| -> List<String> { items.iter().map(|s| (*s).to_owned()).collect() };
    // Go suggests the first path even if it lies in the Trash.
    let live = paths.iter().find(|p| !ad_safety::in_trash(p));
    let suggested_retain = live.unwrap_or(&paths[0]).clone();
    let retain_reason = if suggested_retain == paths[0] {
        "Lexicographically first path is a neutral review starting point; no preference based on unknown file purpose."
    } else {
        "Lexicographically first path outside the Trash is a neutral review starting point; no preference based on unknown file purpose."
    };
    Finding {
        id: format!("D-{number:06}"),
        feature: "duplicates".into(),
        title: "Exact content group".into(),
        paths: paths.clone().into(),
        risk: "MODERATE".into(),
        confidence: "HIGH".into(),
        recommendation: "INSPECT".into(),
        why_flagged: "Full streaming SHA-256 and byte comparison matched distinct files at collection time.".into(),
        evidence: vec![format!("SHA-256: {digest}"), format!("{} distinct files", members.len())].into(),
        limitations: strings(&[
            "Physical savings unknown: sparse allocation, clones and snapshots may share storage.",
            "Known cloud/library paths are excluded; other sync or backup locations may be unrecognized.",
            "Concurrent writers can change files after this observation.",
        ]),
        possible_consequences: "Copies may be intentional backups or needed by different applications. Manual removal can propagate through sync.".into(),
        manual_inspection: "Compare every path and its role in backups or applications. Keep all files in this tool; use the OS UI only after your own decision.".into(),
        duplicate: Some(Duplicate {
            match_type: "EXACT_CONTENT".into(),
            hash_algorithm: "SHA-256".into(),
            digest: digest.to_owned(),
            members: members.into(),
            suggested_retain,
            retain_reason: retain_reason.into(),
            logical_redundant_bytes: redundant,
            backup_warning: "Backup and unrecognized sync ownership are unknown. Retain all files until reviewed.".into(),
            ..Duplicate::default()
        }),
        ..Finding::default()
    }
}

/// Go's `duplicates.Collect`, with `max_bytes` as the hash-and-compare budget.
pub fn collect(cancel: &Cancel, inv: &Inventory, max_bytes: i64) -> FeatureResult {
    let mut c = Collector {
        cancel,
        result: FeatureResult {
            feature: "duplicates".into(),
            support: "SUPPORTED".into(),
            coverage: inv.coverage.clone(),
            findings: List::from(Vec::new()),
            warnings: inv.warnings.clone().into(),
            collection_method: "size grouping, sequential streaming SHA-256, full byte comparison; bounded 128KiB buffers".into(),
            ..FeatureResult::default()
        },
        remaining: max_bytes,
    };
    c.result.coverage.bytes_read = 0;
    // `None`: cancelled part-way; Go returns at once, without the final checks.
    if find_groups(&mut c, inv).is_some() {
        if cancel.is_done() {
            c.result.coverage.status = "CANCELLED".into();
            c.result.support = "PARTIAL".into();
        }
        if inv.coverage.status != "COMPLETED" {
            c.result.support = "PARTIAL".into();
        }
    }
    c.result
}

/// `None` when cancelled part-way (the result is already marked).
fn find_groups<'e>(c: &mut Collector<'_>, inv: &'e Inventory) -> Option<()> {
    let mut sizes: BTreeMap<i64, Vec<&'e Entry>> = BTreeMap::new();
    for entry in &inv.entries {
        sizes.entry(entry.file.size).or_default().push(entry);
    }
    let mut groups: HashMap<String, Vec<&'e Entry>> = HashMap::new();
    for bucket in sizes.values().filter(|b| b.len() >= 2) {
        let mut unique: Vec<&Entry> = Vec::new();
        let mut identities: HashSet<&str> = HashSet::new();
        let mut unknown_keys: Vec<Option<(u64, u64)>> = Vec::new();
        let mut unknown_count = 0;
        for &entry in bucket {
            if c.cancelled() {
                return None;
            }
            let same = if entry.file.identity.is_empty() {
                // No identity from metadata (Windows): compare file IDs, bounded.
                if unknown_count >= UNKNOWN_IDENTITY_CAP {
                    c.fail("identity-unavailable size bucket capped at 1024 members");
                    c.result.coverage.skipped += 1;
                    continue;
                }
                unknown_count += 1;
                let key = entry.file_key();
                let mut same = false;
                for seen in &unknown_keys {
                    if c.cancelled() {
                        return None;
                    }
                    if key.is_some() && *seen == key {
                        same = true;
                        break;
                    }
                }
                if !same {
                    unknown_keys.push(key);
                }
                same
            } else {
                !identities.insert(entry.file.identity.as_str())
            };
            if same {
                c.result.coverage.skipped += 1;
                continue;
            }
            unique.push(entry);
        }
        if unique.len() < 2 {
            continue;
        }
        for entry in unique {
            if c.cancelled() {
                return None;
            }
            if entry.file.size > c.remaining {
                c.fail("byte budget reached; unhashed files excluded from exact groups");
                continue;
            }
            let Ok(file) = entry.open() else {
                c.fail(&format!(
                    "file unavailable or changed: {}",
                    ad_safety::go_quote(&entry.file.path)
                ));
                c.result.coverage.inaccessible += 1;
                continue;
            };
            match c.hash(entry, file) {
                Some(digest) => groups.entry(digest).or_default().push(entry),
                None => c.fail("incomplete or changed file excluded"),
            }
        }
    }
    let mut digests: Vec<&String> = groups
        .iter()
        .filter(|(_, es)| es.len() > 1)
        .map(|(d, _)| d)
        .collect();
    digests.sort();
    for digest in digests {
        let mut members = groups[digest].clone();
        members.sort_by(|a, b| a.file.path.cmp(&b.file.path));
        let reference = members[0];
        let mut verified = vec![reference];
        for &member in &members[1..] {
            if c.cancelled() {
                return None;
            }
            if member.file.size > c.remaining / 2 {
                c.fail("byte-comparison budget reached; group member omitted");
                continue;
            }
            let Ok(mut a) = reference.open() else {
                c.fail("reference file changed");
                continue;
            };
            let Ok(mut b) = member.open() else {
                c.fail("member file changed");
                continue;
            };
            if c.same_bytes(reference, &mut a, member, &mut b) {
                verified.push(member);
            } else {
                c.fail("changed or unequal file excluded after verification");
            }
        }
        if verified.len() < 2 {
            continue;
        }
        let number = c.result.findings.len() + 1;
        c.result.findings.push(finding(number, digest, &verified));
    }
    Some(())
}

#[cfg(test)]
mod tests;
