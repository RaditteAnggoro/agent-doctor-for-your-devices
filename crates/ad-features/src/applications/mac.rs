//! macOS app bundles: bounded sizes, launch dates and running state (Go's
//! `mac_evidence.go`). Bundle files are measured by metadata only; the one file
//! read is a bounded `Contents/Info.plist`.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ad_model::{FeatureResult, Timestamp, clean_path};
use ad_safety::{identity, is_link_cap, open_metadata_directory};
use ad_scan::Cancel;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, Metadata, OpenOptions};

use super::{App, MAX_APPS, plist, text};
use crate::Runner;

const MAX_BUNDLE_ENTRIES: i64 = 10_000;
const MAX_ALL_BUNDLE_ENTRIES: i64 = 50_000;
const MAX_BUNDLE_DEPTH: u32 = 48;
const MAX_PLIST_BYTES: u64 = 256 << 10;
const SHARED_BUDGET: Duration = Duration::from_secs(8);
const SPOTLIGHT_BUDGET: Duration = Duration::from_millis(500);

const SIZE_METHOD: &str = "Sum of regular-file logical stat sizes in bundle; symlinks excluded, hardlinks counted once when file ID available; bounded to 10000 entries/bundle, 50000 entries/shared, depth 48 and 8s shared time. PARTIAL is a lower bound; no physical recovery estimate.";
const OUT_OF_TIME: &str = "Shared bundle measurement time budget or cancellation reached; measured bytes are a lower bound.";
const OUT_OF_ENTRIES: &str =
    "Bundle or shared entry budget reached; measured bytes are a lower bound.";

pub(super) fn default_roots() -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Applications"),
    ];
    roots.extend(ad_platform::home().map(|home| home.join("Applications")));
    roots
}

/// The result of [`measure`] (Go's `sizeMeasurement`).
#[derive(Debug, Default)]
pub(super) struct Size {
    pub bytes: i64,
    pub entries: i64,
    pub status: &'static str,
    pub limitations: Vec<String>,
    pub symlinks: i64,
}

struct Measure<'a> {
    cancel: &'a Cancel,
    budget: &'a mut i64,
    device: String,
    seen: HashSet<String>,
    size: Size,
}

impl Measure<'_> {
    fn note(&mut self, message: &str) {
        self.size.status = "PARTIAL";
        if !self.size.limitations.iter().any(|l| l == message) {
            self.size.limitations.push(message.into());
        }
    }

    /// Notes the limit that stops the measurement, if one was reached.
    fn exhausted(&mut self) -> bool {
        if self.cancel.is_done() {
            self.note(OUT_OF_TIME);
            return true;
        }
        if self.size.entries >= MAX_BUNDLE_ENTRIES || *self.budget <= 0 {
            self.note(OUT_OF_ENTRIES);
            return true;
        }
        false
    }

    fn enter(&mut self, parent: &Dir, name: &OsStr, expected: &Metadata, depth: u32) {
        if self.exhausted() {
            return;
        }
        let Ok(dir) = parent.open_dir_nofollow(name) else {
            self.note("Directory inaccessible; measured bytes are a lower bound.");
            return;
        };
        let same = dir
            .dir_metadata()
            .is_ok_and(|opened| same_file(expected, &opened));
        if !same {
            self.note("Directory identity changed during measurement.");
            return;
        }
        self.read(&dir, depth);
    }

    fn read(&mut self, dir: &Dir, depth: u32) {
        let Ok(entries) = dir.entries() else {
            self.note("Directory inaccessible; measured bytes are a lower bound.");
            return;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.note("Directory enumeration failed; measured bytes are a lower bound.");
                return;
            };
            if self.exhausted() {
                return;
            }
            self.size.entries += 1;
            *self.budget -= 1;
            let name = entry.file_name();
            let Ok(meta) = dir.symlink_metadata(&name) else {
                self.note("Some entries became inaccessible; measured bytes are a lower bound.");
                continue;
            };
            if is_link_cap(&meta) {
                self.size.symlinks += 1;
                continue;
            }
            let id = identity(&meta);
            if id.as_ref().map(|i| i.device.as_str()) != Some(self.device.as_str()) {
                self.note("Nested filesystem skipped; measured bytes are a lower bound.");
                continue;
            }
            if meta.is_dir() {
                if depth >= MAX_BUNDLE_DEPTH {
                    self.note("Bundle depth limit reached; measured bytes are a lower bound.");
                } else {
                    self.enter(dir, &name, &meta, depth + 1);
                }
                continue;
            }
            if !meta.is_file() || id.is_some_and(|i| !self.seen.insert(i.id)) {
                continue;
            }
            let total = i64::try_from(meta.len())
                .ok()
                .and_then(|len| self.size.bytes.checked_add(len));
            match total {
                Some(total) => self.size.bytes = total,
                None => self.note("Invalid or overflowing logical size excluded."),
            }
        }
    }
}

/// Go's `measureBundle`: directory entries and stat metadata only. Files are
/// never opened, links never followed and other devices never entered.
pub(super) fn measure(cancel: &Cancel, root: &Dir, budget: &mut i64) -> Size {
    let unknown = |why: &str| Size {
        status: "UNKNOWN",
        limitations: vec![why.into()],
        ..Size::default()
    };
    let Ok(meta) = root.dir_metadata() else {
        return unknown("Bundle metadata inaccessible.");
    };
    let Some(id) = identity(&meta) else {
        return unknown(
            "File identity is unavailable on this platform; a unique logical bundle footprint cannot be measured.",
        );
    };
    let mut m = Measure {
        cancel,
        budget,
        device: id.device,
        seen: HashSet::new(),
        size: Size {
            status: "COMPLETED",
            ..Size::default()
        },
    };
    if !m.exhausted() {
        m.read(root, 0);
    }
    let mut size = m.size;
    // Symlinks are excluded by the definition of this regular-file measurement;
    // their targets may already be counted under their real version directories.
    if size.symlinks > 0 {
        size.limitations.push(format!(
            "{} symlink/irregular entries excluded from this defined regular-file footprint.",
            size.symlinks
        ));
    }
    size.limitations.push("Logical regular-file bytes only: symlinks and directory metadata excluded, hardlinks counted once when identity is available; external app data/caches and physical APFS allocation are not measured.".into());
    if size.status == "PARTIAL" && size.entries == 0 {
        size.status = "UNKNOWN";
    }
    size
}

/// Go's `os.SameFile`. Without identities (Windows) two folders count as the
/// same only by kind; macOS evidence is not collected there.
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    match (identity(a), identity(b)) {
        (Some(a), Some(b)) => a.id == b.id,
        (None, None) => a.is_dir() == b.is_dir(),
        _ => false,
    }
}

fn modified(meta: &Metadata) -> Option<std::time::SystemTime> {
    meta.modified()
        .ok()
        .map(cap_std::time::SystemTime::into_std)
}

struct Inventory<'a> {
    cancel: &'a Cancel,
    size: Cancel,
    metadata: Cancel,
    budget: i64,
    /// `None` when the process list could not be read.
    processes: Option<Vec<String>>,
    run: Runner<'a>,
    now: &'a Timestamp,
    apps: Vec<App>,
}

/// Go's `macAppsFromRoots`: immediate `.app` children of `roots`.
pub(super) fn apps_from_roots(
    cancel: &Cancel,
    r: &mut FeatureResult,
    roots: &[PathBuf],
    run: Runner<'_>,
    now: &Timestamp,
) -> Vec<App> {
    let (size, metadata) = (cancel.child(SHARED_BUDGET), cancel.child(SHARED_BUDGET));
    let processes = text(run(cancel, "ps", &["-axo", "comm="]))
        .ok()
        .map(|out| out.split('\n').map(|p| p.trim().to_owned()).collect());
    let mut inventory = Inventory {
        cancel,
        size,
        metadata,
        budget: MAX_ALL_BUNDLE_ENTRIES,
        processes,
        run,
        now,
        apps: Vec::new(),
    };
    for dir in roots {
        if cancel.is_done() {
            break;
        }
        match open_metadata_directory(dir) {
            Ok(root) => inventory.folder(r, dir, &root),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                r.coverage.inaccessible += 1;
                r.warnings.push(format!(
                    "App metadata directory inaccessible or linked: {}",
                    dir.display()
                ));
            }
        }
    }
    let mut apps = inventory.apps;
    attach_related_hints(&mut apps);
    r.warnings.push("macOS inventory covers immediate .app children only. Sizes are bounded logical bundle footprints, excluding external app data and caches. Spotlight timestamps are LaunchServices open signals, not comprehensive usage history; missing values do not establish disuse.".into());
    apps
}

impl Inventory<'_> {
    fn folder(&mut self, r: &mut FeatureResult, dir: &Path, root: &Dir) {
        let Ok(entries) = root.entries() else {
            r.coverage.inaccessible += 1;
            return;
        };
        for entry in entries {
            if self.apps.len() >= MAX_APPS || self.cancel.is_done() {
                return;
            }
            let Ok(entry) = entry else {
                r.coverage.inaccessible += 1;
                r.warnings
                    .push("App directory enumeration was incomplete.".into());
                return;
            };
            let name = entry.file_name();
            let is_app = name.to_string_lossy().to_lowercase().ends_with(".app");
            if !is_app || !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            match self.bundle(dir, root, &name) {
                Some(app) => self.apps.push(app),
                None => r.coverage.inaccessible += 1,
            }
        }
    }

    /// Evidence for one bundle, or `None` if it cannot be opened as checked.
    fn bundle(&mut self, dir: &Path, root: &Dir, name: &OsStr) -> Option<App> {
        let expected = root.symlink_metadata(name).ok()?;
        if !expected.is_dir() || is_link_cap(&expected) {
            return None;
        }
        let bundle = root.open_dir_nofollow(name).ok()?;
        let opened = bundle.dir_metadata().ok()?;
        if !same_file(&expected, &opened) {
            return None;
        }
        let shown = name.to_string_lossy();
        // The caller checked for a four-byte `.app` ending in any case.
        let stem = shown.get(..shown.len() - 4).unwrap_or(&shown);
        let location = dir.join(name).to_string_lossy().into_owned();
        let mut a = App {
            name: stem.to_owned(),
            source: "macOS app bundle",
            size_method: SIZE_METHOD,
            ..App::default()
        };
        a.details.bundle_modified_at = modified(&opened).map(Timestamp::from_system_time);
        a.details.system_app = Some(clean_path(&location).starts_with("/System/Applications/"));
        a.location = location;
        a.details.app_role = role_hint(&a.name).into();
        let mut values = read_plist(&bundle).unwrap_or_default();
        a.version = values
            .remove("CFBundleShortVersionString")
            .unwrap_or_default();
        if let Some(name) = values
            .remove("CFBundleDisplayName")
            .filter(|n| !n.is_empty())
        {
            a.name = name;
        }
        a.details.bundle_id = values
            .remove("CFBundleIdentifier")
            .filter(|id| !id.is_empty());

        let size = measure(&self.size, &bundle, &mut self.budget);
        a.size = (size.status != "UNKNOWN").then_some(size.bytes);
        a.details.size_status = size.status.into();
        a.details.size_entries = size.entries;
        a.details.size_limitations = size.limitations;
        drop(bundle);

        apply_running(&mut a, self.processes.as_deref());
        self.spotlight(&mut a);

        // Re-check the inventory path after native metadata collection. A changed
        // bundle cannot safely inherit measurements gathered under the old identity.
        let unchanged = root.symlink_metadata(name).is_ok_and(|after| {
            same_file(&expected, &after) && modified(&after) == modified(&expected)
        });
        if !unchanged {
            a.size = None;
            let d = &mut a.details;
            d.size_status = "UNKNOWN".into();
            d.size_limitations.push("Bundle identity or modification time changed during collection; rescan before review.".into());
            d.last_usage = None;
            d.usage_status = "UNKNOWN".into();
            d.usage_reason =
                "Bundle changed during collection; Spotlight evidence was discarded.".into();
            d.running = None;
            d.running_reason =
                "Bundle changed during collection; running association is unknown.".into();
        }
        Some(a)
    }

    fn spotlight(&self, a: &mut App) {
        if self.metadata.is_done() {
            let d = &mut a.details;
            d.usage_status = "UNKNOWN".into();
            d.usage_provenance = "Spotlight kMDItemLastUsedDate (not collected)".into();
            d.usage_reason =
                "Shared Spotlight metadata time budget reached; no usage conclusion.".into();
            return;
        }
        let probe = self.metadata.child(SPOTLIGHT_BUDGET);
        let out = text((self.run)(
            &probe,
            "mdls",
            &[
                "-name",
                "kMDItemLastUsedDate",
                "-name",
                "kMDItemVersion",
                "-name",
                "kMDItemCFBundleIdentifier",
                "--",
                &a.location,
            ],
        ));
        apply_spotlight(a, out.ok().as_deref(), self.now);
    }
}

/// The bundle's `Info.plist` strings, through link-refusing handles, only if it
/// is a bounded regular file that did not change while it was read.
fn read_plist(bundle: &Dir) -> Option<BTreeMap<String, String>> {
    const NAME: &str = "Info.plist";
    let contents = bundle.open_dir_nofollow("Contents").ok()?;
    let expected = contents.symlink_metadata(NAME).ok()?;
    if !expected.is_file() || is_link_cap(&expected) {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let mut file = contents.open_with(NAME, &options).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || !same_file(&expected, &opened) {
        return None;
    }
    let mut data = Vec::new();
    (&mut file)
        .take(MAX_PLIST_BYTES + 1)
        .read_to_end(&mut data)
        .ok()?;
    let after = file.metadata().ok()?;
    if data.len() as u64 > MAX_PLIST_BYTES
        || after.len() != opened.len()
        || modified(&after) != modified(&opened)
    {
        return None;
    }
    Some(plist::strings(&data))
}

pub(super) fn role_hint(name: &str) -> &'static str {
    let n = name.to_lowercase();
    if n.contains("uninstaller") || n.ends_with(" uninstall") {
        "UNINSTALLER"
    } else if ["helper", "systemextensions", "system extensions"]
        .iter()
        .any(|hint| n.contains(hint))
    {
        "HELPER"
    } else {
        "MAIN"
    }
}

/// `processes` are executable paths; `None` means the list was unavailable.
pub(super) fn apply_running(a: &mut App, processes: Option<&[String]>) {
    let inside = format!("{}/", a.location);
    a.details.running = processes.map(|list| list.iter().any(|p| p.starts_with(&inside)));
    a.details.running_reason = match a.details.running {
        None => "Process comm metadata unavailable; running state unknown.",
        Some(true) => "A visible process executable path was inside this bundle in the comm-only snapshot.",
        Some(false) => "No visible process executable path matched this bundle in one comm-only snapshot; detached helpers or permission-hidden processes may be missed.",
    }
    .into();
}

/// `output` is what `mdls` printed; `None` means it failed or ran out of time.
pub(super) fn apply_spotlight(a: &mut App, output: Option<&str>, now: &Timestamp) {
    a.details.last_usage = None;
    a.details.usage_status = "UNKNOWN".into();
    a.details.usage_provenance =
        "Spotlight kMDItemLastUsedDate: LaunchServices open signal, not complete activity history"
            .into();
    let Some(output) = output else {
        a.details.usage_reason =
            "Spotlight metadata unavailable, inaccessible or timed out; no usage conclusion."
                .into();
        return;
    };
    let mut values = spotlight_values(output);
    if a.version.is_empty() {
        a.version = values.remove("kMDItemVersion").unwrap_or_default();
    }
    if a.details.bundle_id.is_none() {
        a.details.bundle_id = values
            .remove("kMDItemCFBundleIdentifier")
            .filter(|id| !id.is_empty());
    }
    let raw = values
        .remove("kMDItemLastUsedDate")
        .filter(|raw| !raw.is_empty());
    let Some(raw) = raw else {
        a.details.usage_reason = "No last-used value in Spotlight (not indexed, excluded or never recorded); this is not proof the app was never used.".into();
        return;
    };
    let used = spotlight_time(&raw).filter(|used| !used.is_zero() && !used.is_after(now));
    if used.is_none() {
        a.details.usage_reason =
            "Spotlight last-used value is invalid or in the future; timestamp omitted.".into();
        return;
    }
    a.details.last_usage = used;
    a.details.usage_status = "AVAILABLE".into();
    a.details.usage_reason = "Last observed LaunchServices open metadata only. Activity after launch or launches outside LaunchServices may not update it; ask the user whether the app is still needed.".into();
}

/// `2026-10-20 10:30:00 +0000`, as `mdls` prints it.
fn spotlight_time(raw: &str) -> Option<Timestamp> {
    let mut parts = raw.split(' ');
    let (date, clock, offset) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || offset.len() != 5 || !offset.is_ascii() {
        return None;
    }
    let (hours, minutes) = offset.split_at(3);
    Timestamp::parse(&format!("{date}T{clock}{hours}:{minutes}")).ok()
}

fn spotlight_values(output: &str) -> BTreeMap<&str, String> {
    let mut values = BTreeMap::new();
    for line in output.split('\n') {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if !matches!(
            key,
            "kMDItemLastUsedDate" | "kMDItemVersion" | "kMDItemCFBundleIdentifier"
        ) || matches!(value, "(null)" | "null" | "")
        {
            continue;
        }
        let value = if value.starts_with('"') {
            unquote(value)
        } else {
            Some(value.to_owned())
        };
        if let Some(value) = value {
            values.insert(key, value);
        }
    }
    values
}

/// A double-quoted value with `\"`, `\\` and `\uXXXX` escapes. Anything else that
/// is escaped is refused, so it stays unknown rather than being misread.
fn unquote(value: &str) -> Option<String> {
    let inner = value.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next()? {
                c @ ('"' | '\\') => out.push(c),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if hex.len() != 4 {
                        return None;
                    }
                    out.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    Some(out)
}

/// Go's `attachRelatedHints`: up to 20 apps sharing the first two parts of a
/// bundle ID of at least three parts.
pub(super) fn attach_related_hints(apps: &mut [App]) {
    const MAX_RELATED: usize = 20;
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, app) in apps.iter().enumerate() {
        if let Some(namespace) = namespace(app) {
            groups.entry(namespace).or_default().push(i);
        }
    }
    let names: Vec<String> = apps.iter().map(|a| a.name.clone()).collect();
    for members in groups.values() {
        for &i in members {
            let mut related: Vec<String> = members
                .iter()
                .filter(|&&j| j != i)
                .take(MAX_RELATED)
                .map(|&j| {
                    format!(
                        "{} (shared bundle-ID namespace hint; dependency not proven)",
                        names[j]
                    )
                })
                .collect();
            related.sort();
            apps[i].details.related_apps = related;
        }
    }
}

fn namespace(app: &App) -> Option<String> {
    let id = app.details.bundle_id.as_deref()?;
    let parts: Vec<&str> = id.split('.').collect();
    (parts.len() >= 3).then(|| parts[..2].join("."))
}
