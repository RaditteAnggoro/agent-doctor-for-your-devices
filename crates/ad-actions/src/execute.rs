//! Applying one approved plan (Go's `Execute` and the `apply` command).
//!
//! Order matters here: approval, locks, journal replay check, full revalidation,
//! a synced attempt marker and `STARTED` journal entry, a last look at the files,
//! one native call, then the result. A plan is attempted at most once. Anything
//! unclear after the native call is `UNKNOWN`, and nothing is retried.

use std::io::ErrorKind;
use std::path::Path;
use std::time::SystemTime;

use ad_model::{ActionOutcome, Environment, Fingerprint, Plan, Report, Timestamp};
use ad_scan::Cancel;
use ad_session::{SessionError, SessionStore};

use crate::fingerprint::{identity_at, untouched};
use crate::plan::{Options, build, validate};
use crate::{Refusal, load, local, storage};

/// What an action needs from the system; tests use a fake one.
pub(crate) trait Backend {
    fn available(&self) -> Result<(), Refusal>;
    /// Executable paths of the visible processes, one per line.
    fn processes(&self, stop: &dyn Fn() -> bool) -> Result<String, String>;
    /// Moves exactly this item to the Trash and returns where it went.
    fn trash(&self, target: &Fingerprint) -> Result<String, String>;
}

/// The recorded outcome of a plan.
#[derive(Clone, Debug, PartialEq)]
pub struct Applied {
    pub outcome: ActionOutcome,
    /// The plan had been attempted before: nothing was dispatched now.
    pub replayed: bool,
}

pub(crate) fn apply_with(
    backend: &dyn Backend,
    store: &SessionStore,
    env: &Environment,
    plan_id: &str,
    approval: &str,
    cancel: &Cancel,
) -> Result<Applied, Refusal> {
    let invalid = |why: &str| Err(Refusal::Invalid(why.into()));
    local(env)?;
    if plan_id.is_empty() || approval.is_empty() {
        return invalid(
            "apply requires the reviewed --plan ID and its exact --approve SHA-256 hash",
        );
    }
    let plan = load(store, plan_id)?;
    if plan.approval_hash != approval {
        return invalid("approval or saved plan hash mismatch");
    }
    let _actions = store.lock_actions().map_err(storage)?;
    match store.load_outcome::<ActionOutcome>(&plan.id) {
        Ok(prior) => {
            if prior.plan_id != plan.id || prior.approval_hash != plan.approval_hash {
                return Err(storage("action journal does not match this plan"));
            }
            return Ok(Applied {
                outcome: prior,
                replayed: true,
            });
        }
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(storage(e)),
    }
    // Held until the result is saved, so the review cannot be closed meanwhile.
    let _scan = store.lock_scan(&plan.scan_id).map_err(storage)?;
    let report = store.load(&plan.scan_id).map_err(storage)?;
    if store.state(&plan.scan_id).map_err(storage)?.status == "CANCELLED" {
        return invalid("review session cancelled; action rejected");
    }
    let outcome = execute(backend, cancel, &plan, &report, approval, &mut |started| {
        store.claim_action(&plan.id, &plan.approval_hash)?;
        store.save_outcome(&plan.id, started)
    })?;
    if let Err(e) = store.save_outcome(&plan.id, &outcome) {
        return Err(storage(format!(
            "native operation may have occurred but final journal could not be saved; inspect original and Trash, no retry: {e} (status {}, original {:?}, Trash {:?})",
            outcome.status, outcome.target, outcome.trash_location
        )));
    }
    Ok(Applied {
        outcome,
        replayed: false,
    })
}

/// Go's `Execute`. `journal` must durably record `STARTED`; if it fails, nothing
/// is dispatched.
pub(crate) fn execute(
    backend: &dyn Backend,
    cancel: &Cancel,
    plan: &Plan,
    report: &Report,
    approval: &str,
    journal: &mut dyn FnMut(&ActionOutcome) -> Result<(), SessionError>,
) -> Result<ActionOutcome, Refusal> {
    let invalid = |why: &str| Err(Refusal::Invalid(why.into()));
    let valid_now = || validate(plan, SystemTime::now());
    valid_now().map_err(Refusal::Invalid)?;
    if plan.approval_hash != approval {
        return invalid("explicit approval hash does not match the displayed plan");
    }
    backend.available()?;

    // The same selection, made again from the saved scan and the disk as it is now.
    let uninstall = plan.action == "UNINSTALL_APP_BUNDLE";
    let options = Options {
        action: if uninstall { "uninstall" } else { "trash" }.into(),
        target: plan.target.path.clone(),
        retain: plan
            .retain
            .as_ref()
            .map(|r| r.path.clone())
            .unwrap_or_default(),
        backup_reviewed: plan.backup_reviewed,
        bundle_only: plan.bundle_only,
        max_read_bytes: plan.max_read_bytes,
    };
    let fresh = build(
        cancel,
        report,
        &plan.finding_id,
        &options,
        SystemTime::now(),
    )
    .map_err(Refusal::Invalid)?;
    if plan.scan_id != report.scan_id
        || plan.action != fresh.action
        || plan.approved_root != fresh.approved_root
        || plan.target != fresh.target
        || plan.retain != fresh.retain
        || plan.consequences != fresh.consequences
        || plan.recovery != fresh.recovery
    {
        return invalid("selection or target fingerprint changed; create a fresh plan");
    }
    if uninstall {
        let list = backend.processes(&|| cancel.is_done());
        match list.as_deref().map(|list| running(list, &plan.target.path)) {
            Ok(Some(false)) => {}
            Ok(Some(true)) => {
                return invalid(
                    "application is running; save work and close it manually before creating a fresh plan",
                );
            }
            Ok(None) | Err(_) => {
                return invalid("cannot establish current running state; uninstall blocked");
            }
        }
    }
    if cancel.is_done() {
        return invalid("context deadline exceeded");
    }
    valid_now().map_err(Refusal::Invalid)?;

    let mut out = ActionOutcome {
        plan_id: plan.id.clone(),
        approval_hash: plan.approval_hash.clone(),
        status: "STARTED".into(),
        action: plan.action.clone(),
        target: plan.target.path.clone(),
        started: Timestamp::from_system_time(SystemTime::now()),
        message: "Native Trash operation started; an interrupted result must be inspected before any retry.".into(),
        ..ActionOutcome::default()
    };
    journal(&out).map_err(|e| {
        Refusal::Storage(format!(
            "cannot persist start journal; no native action dispatched: {e}"
        ))
    })?;

    let finish = |mut out: ActionOutcome, status: &str, message: String| {
        status.clone_into(&mut out.status);
        out.finished = Timestamp::from_system_time(SystemTime::now());
        out.message = message;
        out
    };
    // Hashing a large copy can take minutes, so both files get one last look.
    let blocked = if let Err(why) = valid_now() {
        Some(why)
    } else if cancel.is_done() {
        Some("Cancelled before native dispatch".to_owned())
    } else if !untouched(&plan.target) || !plan.retain.as_ref().is_none_or(untouched) {
        Some("Selected or retained item changed before native dispatch; create a fresh plan".into())
    } else {
        None
    };
    if let Some(why) = blocked {
        return Ok(finish(out, "NOT_DISPATCHED", why));
    }

    match backend.trash(&plan.target) {
        Err(e) => {
            return Ok(finish(
                out,
                "UNKNOWN",
                format!(
                    "Native operation returned an error; no permanent-deletion fallback or automatic retry. Inspect original path and Trash. {e}"
                ),
            ));
        }
        Ok(destination) => out.trash_location = destination,
    }
    let gone = std::fs::symlink_metadata(&plan.target.path)
        .is_err_and(|e| e.kind() == ErrorKind::NotFound);
    if !gone {
        return Ok(finish(out, "UNKNOWN", "Native call returned but original path is still present or inaccessible; inspect both locations. No retry was attempted.".into()));
    }
    // macOS can refuse to let a program read the Trash. Nothing else is excused.
    let mut message = String::from(
        "Selected item moved to native OS Trash. Restore manually from Trash to the recorded original path if needed; do not empty Trash.",
    );
    match identity_at(Path::new(&out.trash_location)) {
        Ok(found) if found == plan.target.identity => {}
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            message.push_str(" The item in Trash could not be read back to confirm it.");
        }
        Ok(_) | Err(_) => {
            return Ok(finish(out, "UNKNOWN", "Native call returned but the item at the reported Trash location could not be confirmed as the planned one; inspect both locations. No retry was attempted.".into()));
        }
    }
    if uninstall {
        out.app_bundles_trashed = 1;
        message.push_str(" Bundle-only uninstall; external app data, integrations and subscriptions were not removed.");
    } else {
        out.files_trashed = 1;
    }
    Ok(finish(out, "COMPLETED", message))
}

/// Whether a process runs from a bundle with this name. Go compares the exact
/// path; the name alone also catches a translocated or differently spelled path.
/// `None` if it cannot be told: `ps` rewrites anything but printable ASCII.
pub(crate) fn running(processes: &str, app: &str) -> Option<bool> {
    let name = Path::new(app).file_name()?.to_str()?;
    if !name.bytes().all(|b| (b' '..=b'~').contains(&b)) || processes.trim().is_empty() {
        return None;
    }
    let inside = format!("/{}/", name.to_ascii_lowercase());
    Some(
        processes
            .lines()
            .any(|line| line.to_ascii_lowercase().contains(&inside)),
    )
}
