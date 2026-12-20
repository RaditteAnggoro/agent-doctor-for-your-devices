//! Building, hashing and validating a plan (Go's `Build`, `Hash`, `Validate`).

use std::path::Path;
use std::time::{Duration, SystemTime};

use ad_model::{File, Fingerprint, PLAN_SCHEMA, Plan, Report, Timestamp};
use ad_safety::{absolute, excluded, within};
use ad_scan::Cancel;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::fingerprint::{fingerprint, hex};
use crate::policy;

/// Largest read budget for one plan: 64 GiB.
pub const MAX_READ_BYTES: i64 = 64 << 30;
const LIFETIME: Duration = Duration::from_secs(15 * 60);
const MAX_SCAN_AGE: Duration = Duration::from_secs(24 * 3600);
const RECOVERY: &str = "Restore the item manually from OS Trash to the original target path. Do not empty Trash; subscriptions and external app data are retained. No permanent deletion fallback exists.";

/// The user's explicit choices for one plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// `trash` or `uninstall`.
    pub action: String,
    /// The exact path to move, as recorded in the finding.
    pub target: String,
    /// For a duplicate: the exact path of the copy that stays.
    pub retain: String,
    pub backup_reviewed: bool,
    pub bundle_only: bool,
    pub max_read_bytes: i64,
}

fn nanos(d: Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

/// The hash a user approves: lowercase SHA-256 of the plan without its
/// `approval_hash` member, encoded as RFC 8785 (JCS) JSON.
///
/// `serde_json` writes JCS for this type: object members are sorted (all names
/// are ASCII), there is no white space, strings use only the escapes JCS asks
/// for, and the numbers are integers. JCS numbers are doubles, so an integer a
/// double cannot hold exactly is refused.
pub fn approval_hash(plan: &Plan) -> Result<String, String> {
    fn exact(value: &Value) -> bool {
        const LIMIT: i64 = (1 << 53) - 1;
        match value {
            Value::Number(n) => n.as_i64().is_some_and(|n| (-LIMIT..=LIMIT).contains(&n)),
            Value::Array(items) => items.iter().all(exact),
            Value::Object(members) => members.values().all(exact),
            _ => true,
        }
    }
    let mut value = serde_json::to_value(plan).map_err(|e| e.to_string())?;
    if let Some(members) = value.as_object_mut() {
        members.remove("approval_hash");
    }
    if !exact(&value) {
        return Err("action plan holds a number outside the exact range".into());
    }
    let canonical = serde_json::to_string(&value).map_err(|e| e.to_string())?;
    Ok(hex(Sha256::digest(canonical.as_bytes())))
}

fn plan_id(id: &str) -> bool {
    id.strip_prefix("plan-").is_some_and(|hex| {
        hex.len() == 24
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Go's `Validate`: the plan is complete, untouched, for this OS, and not expired.
pub fn validate(plan: &Plan, now: SystemTime) -> Result<(), String> {
    let refuse = |why: &str| Err(why.to_owned());
    if plan.schema_version != PLAN_SCHEMA
        || !plan_id(&plan.id)
        || plan.scan_id.is_empty()
        || plan.finding_id.is_empty()
    {
        return refuse("invalid action plan identity");
    }
    let uninstall = plan.action == "UNINSTALL_APP_BUNDLE";
    if plan.os != ad_platform::go_os() || !(uninstall || plan.action == "TRASH_FILE") {
        return refuse("plan action or operating system mismatch");
    }
    if plan.created.is_zero()
        || plan.expires.nanos_since(&plan.created) != nanos(LIFETIME)
        || crate::expired(plan, now)
    {
        return refuse("plan expired or clock is inconsistent; create and review a fresh plan");
    }
    if !plan.backup_reviewed || !(1..=MAX_READ_BYTES).contains(&plan.max_read_bytes) {
        return refuse("backup review or read budget missing");
    }
    if plan.target.directory != uninstall
        || plan.target.identity.is_empty()
        || plan.target.device.is_empty()
    {
        return refuse("target type or file identity is missing");
    }
    if uninstall && !plan.bundle_only {
        return refuse("bundle-only uninstall acknowledgement is missing");
    }
    if approval_hash(plan).as_ref() != Ok(&plan.approval_hash) {
        return refuse("action plan content changed; approval hash does not match");
    }
    if plan.target.path == plan.approved_root
        || !Path::new(&plan.target.path).is_absolute()
        || !within(&plan.approved_root, &plan.target.path)
    {
        return refuse("target outside approved action root");
    }
    Ok(())
}

/// Go's `matchesScan`: still the file the scan recorded, and one whose link count
/// was measured as safe. No scanner sets `cloud`: cloud folders are recognized by
/// name in the policy.
fn matches_scan(now: &Fingerprint, scan: &File) -> bool {
    !scan.identity.is_empty()
        && now.identity == scan.identity
        && now.device == scan.device
        && now.size == scan.size
        && now.modified.same_instant(&scan.modified)
        && !scan.symlink
        && !scan.cloud
        && scan.hardlink == Some(false)
}

/// What one kind of action adds to the plan.
struct Selection {
    action: &'static str,
    approved_root: String,
    target: Fingerprint,
    retain: Option<Fingerprint>,
    consequences: Vec<String>,
}

/// Go's `Build`: a plan for one finding of `report`, checked against the disk as
/// it is now. Reads only.
pub fn build(
    cancel: &Cancel,
    report: &Report,
    finding_id: &str,
    options: &Options,
    now: SystemTime,
) -> Result<Plan, String> {
    let refuse = |why: &str| Err(why.to_owned());
    if !options.backup_reviewed {
        return refuse("review backup/retention needs, then explicitly pass --backup-reviewed");
    }
    if !(1..=MAX_READ_BYTES).contains(&options.max_read_bytes) {
        return refuse("action read budget must be 1 byte..64GiB");
    }
    let created = Timestamp::from_system_time(now);
    if report.timestamp.is_zero()
        || report.timestamp.is_after(&created)
        || created.nanos_since(&report.timestamp) > nanos(MAX_SCAN_AGE)
    {
        return refuse(
            "scan is older than 24 hours or clock differs; rescan before planning actions",
        );
    }
    let env = &report.environment;
    if env.os != ad_platform::go_os() || env.kind != "native" || env.remote {
        return refuse(
            "execution requires a confirmed native local environment; subsystem/remote actions are unavailable",
        );
    }
    if !cfg!(any(target_os = "macos", target_os = "linux")) {
        return refuse(
            "UNSUPPORTED: safe native Trash execution is not available on this platform",
        );
    }
    let finding = report
        .finding(finding_id)
        .ok_or("finding is not in this scan")?;
    if options.target.is_empty() {
        return refuse("an exact --target path is required");
    }
    let target =
        absolute(&options.target).map_err(|_| "an exact --target path is required".to_owned())?;
    let chosen = match options.action.as_str() {
        "trash" => trash(cancel, report, finding, &target, options)?,
        "uninstall" => uninstall(cancel, finding, &target, options)?,
        _ => return refuse("action must be trash or uninstall"),
    };
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).map_err(|_| "the operating system random source failed")?;
    let mut plan = Plan {
        schema_version: PLAN_SCHEMA.into(),
        id: format!("plan-{}", hex(random)),
        scan_id: report.scan_id.clone(),
        finding_id: finding_id.to_owned(),
        action: chosen.action.into(),
        os: ad_platform::go_os().into(),
        created,
        expires: Timestamp::from_system_time(now + LIFETIME),
        target: chosen.target,
        retain: chosen.retain,
        approved_root: chosen.approved_root,
        max_read_bytes: options.max_read_bytes,
        backup_reviewed: true,
        bundle_only: options.bundle_only,
        consequences: chosen.consequences,
        recovery: RECOVERY.into(),
        approval_hash: String::new(),
    };
    plan.approval_hash = approval_hash(&plan)?;
    validate(&plan, now)?;
    Ok(plan)
}

fn trash(
    cancel: &Cancel,
    report: &Report,
    finding: &ad_model::Finding,
    target: &str,
    options: &Options,
) -> Result<Selection, String> {
    let refuse = |why: &str| Err(why.to_owned());
    let duplicate = finding.duplicate.as_ref();
    if finding.junk.is_none() && duplicate.is_none() {
        return refuse("Trash plans require a junk file or an exact duplicate member");
    }
    if duplicate.is_some_and(|d| {
        d.match_type != "EXACT_CONTENT" || d.hash_algorithm != "SHA-256" || d.digest.len() != 64
    }) {
        return refuse("duplicate member lacks exact content verification");
    }
    let member = |path: &str| duplicate.and_then(|d| d.members.iter().find(|m| m.path == path));
    let junk = finding.junk.as_ref().map(|j| &j.file);
    let Some(expected) = member(target).or(junk.filter(|f| f.path == target)) else {
        return refuse("target is not a file recorded in this finding");
    };
    let scope = &report.scope;
    let root_of = |path: &str| {
        scope
            .roots
            .iter()
            .find(|root| within(root, path) && *root != path)
            .cloned()
    };
    let Some(approved_root) = root_of(target).filter(|_| !excluded(target, &scope.exclusions))
    else {
        return refuse("target is outside scope or excluded");
    };
    policy::file(target)?;
    let max = options.max_read_bytes;
    let selected = fingerprint(cancel, target, &approved_root, false, max)?;
    if !matches_scan(&selected, expected) {
        return refuse("target changed since scan; rescan");
    }
    let retain = match duplicate {
        None => None,
        Some(duplicate) => {
            let keep = absolute(&options.retain)
                .ok()
                .filter(|keep| !options.retain.is_empty() && keep != target);
            let Some(keep) = keep else {
                return refuse("duplicate action requires a different exact --keep member path");
            };
            let Some(recorded) = member(&keep).filter(|_| !excluded(&keep, &scope.exclusions))
            else {
                return refuse("retained member is not approved in this group");
            };
            let Some(keep_root) = root_of(&keep) else {
                return refuse("retained member outside approved roots");
            };
            policy::file(&keep)?;
            let other = fingerprint(cancel, &keep, &keep_root, false, max)?;
            if !matches_scan(&other, recorded)
                || other.sha256 != selected.sha256
                || selected.sha256 != duplicate.digest
                || other.identity == selected.identity
            {
                return refuse("retained/selected content or identity changed; rescan");
            }
            Some(other)
        }
    };
    let mut consequences = vec![
        finding.possible_consequences.clone(),
        "Only this exact regular file is moved to OS Trash; other files remain. Physical space is not promised while Trash retains it.".into(),
        "Backup retention was acknowledged by the user; the tool did not create a backup.".into(),
    ];
    // Not in Go: a junk finding can name the last copy of a file whose other
    // copies were moved earlier.
    let copied = |f: &ad_model::Finding| {
        let members = f.duplicate.iter().flat_map(|d| d.members.iter());
        members.into_iter().any(|m| m.path == target)
    };
    if duplicate.is_none()
        && report
            .results
            .iter()
            .flat_map(|r| r.findings.iter())
            .any(copied)
    {
        consequences.push("This file is also in an exact duplicate group of this scan. This plan does not check that another copy still exists.".into());
    }
    Ok(Selection {
        action: "TRASH_FILE",
        approved_root,
        target: selected,
        retain,
        consequences,
    })
}

fn uninstall(
    cancel: &Cancel,
    finding: &ad_model::Finding,
    target: &str,
    options: &Options,
) -> Result<Selection, String> {
    let refuse = |why: &str| Err(why.to_owned());
    if !cfg!(target_os = "macos") {
        return refuse(
            "UNSUPPORTED: application uninstall execution currently supports eligible macOS bundles only; use the package manager/vendor UI elsewhere",
        );
    }
    let Some(app) = finding
        .application
        .as_ref()
        .filter(|a| a.location.as_deref() == Some(target))
    else {
        return refuse("target must equal the application's recorded installation location");
    };
    if app.app_role != "MAIN"
        || app.system_app != Some(false)
        || app.running != Some(false)
        || !app.related_apps.is_empty()
    {
        return refuse(
            "system/helper/running/related or unknown app requires vendor/manual review; no bundle action",
        );
    }
    if !options.bundle_only {
        return refuse(
            "review vendor instructions, confirm no dedicated uninstaller is needed, and explicitly pass --bundle-only",
        );
    }
    let parent = Path::new(target).parent();
    let personal = ad_platform::home().map(|home| home.join("Applications"));
    let Some(parent) = parent.filter(|parent| {
        *parent == Path::new("/Applications") || Some(*parent) == personal.as_deref()
    }) else {
        return refuse("only immediate user Application bundles are eligible");
    };
    let approved_root = parent.to_string_lossy().into_owned();
    policy::app(target)?;
    let selected = fingerprint(cancel, target, &approved_root, true, options.max_read_bytes)?;
    if !app
        .bundle_modified_at
        .is_some_and(|at| at.same_instant(&selected.modified))
    {
        return refuse("bundle metadata changed or lacks recorded modification time; rescan");
    }
    Ok(Selection {
        action: "UNINSTALL_APP_BUNDLE",
        approved_root,
        target: selected,
        retain: None,
        consequences: vec![
            "This is a bundle-only uninstall: the selected .app moves to Trash. External documents, preferences, caches, login items and subscriptions are retained.".into(),
            "A dedicated vendor uninstaller may be required for integrations; use it manually instead of this action if applicable.".into(),
            "Restore the app from Trash if needed; no process is stopped and no administrator access is requested.".into(),
        ],
    })
}
