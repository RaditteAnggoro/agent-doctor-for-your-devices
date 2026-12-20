//! Experimental single-target Trash plans (port of `internal/core/actions`).
//!
//! [`prepare`] selects one exact file or app bundle from a saved scan, checks it
//! again, and saves an immutable private plan. [`apply`] carries out one plan
//! whose hash the user approved: it checks everything once more, journals the
//! attempt, and moves that one item to the native Trash. Nothing here deletes
//! permanently, retries, or asks for more privileges. The CLI and
//! `agent-doctor-ui` both go through these functions, so they cannot differ.
//!
//! See ADR 0005 (UI) and ADR 0007.

mod execute;
mod fingerprint;
mod native;
mod plan;
mod policy;

use std::fmt;
use std::time::SystemTime;

use ad_model::{ActionOutcome, Environment, PLAN_SCHEMA, Plan, Timestamp};
use ad_scan::Cancel;
use ad_session::SessionStore;

pub use execute::Applied;
/// For tests of callers: everything in [`apply`] except the real Trash.
#[doc(hidden)]
pub use execute::{Backend, apply_with};
pub use plan::{MAX_READ_BYTES, Options, approval_hash, build, validate};

/// Why an action was refused. The text is Go's; the kind decides the exit code
/// or HTTP status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The request, the scan or the target does not qualify.
    Invalid(String),
    /// A saved scan or plan could not be read or written.
    Storage(String),
    /// This platform or build has no such action.
    Unsupported(String),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(why) | Self::Storage(why) | Self::Unsupported(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Refusal {}

fn storage(e: impl fmt::Display) -> Refusal {
    Refusal::Storage(e.to_string())
}

/// Plans are only useful where a verified native Trash exists (Go's
/// `Native().Available()`).
pub fn native_trash() -> Result<(), Refusal> {
    if cfg!(target_os = "macos") && ad_platform::tool("osascript").is_some() {
        return Ok(());
    }
    Err(Refusal::Unsupported(
        "UNSUPPORTED: no verified native Trash backend available; use OS/vendor UI manually".into(),
    ))
}

/// Whether the rules for places, such as protected or project folders, allow a file
/// at `path`. Only for showing choices: [`prepare`] and [`apply`] check again.
pub fn accepts_place(path: &str) -> bool {
    policy::file(path).is_ok()
}

/// Actions are for the device in front of the user.
fn local(env: &Environment) -> Result<(), Refusal> {
    if env.kind != "native" || env.remote {
        return Err(Refusal::Invalid(
            "actions require current native local execution; SSH/subsystem/container execution is unavailable".into(),
        ));
    }
    // Not in Go: as root, every root-owned file would count as the user's own.
    if ad_safety::superuser() {
        return Err(Refusal::Invalid(
            "actions refuse administrator (root) rights; run them as the user who owns the files"
                .into(),
        ));
    }
    Ok(())
}

/// Moves the one item of a saved plan to the native Trash, if `approval` is that
/// plan's hash. A plan that was attempted before returns its recorded outcome and
/// dispatches nothing.
pub fn apply(
    store: &SessionStore,
    env: &Environment,
    plan_id: &str,
    approval: &str,
    cancel: &Cancel,
) -> Result<Applied, Refusal> {
    execute::apply_with(&native::Native, store, env, plan_id, approval, cancel)
}

/// The journal entry of an attempted plan. Reads only.
pub fn status(store: &SessionStore, plan_id: &str) -> Result<ActionOutcome, Refusal> {
    store.load_outcome(plan_id).map_err(storage)
}

/// What is recorded about this plan: `None` if there is no entry, which is also so
/// when an attempt could not record itself: see [`attempted`]. An entry
/// that cannot be read, or belongs to another plan, is an error. Reads only.
pub fn journal(store: &SessionStore, plan: &Plan) -> Result<Option<ActionOutcome>, Refusal> {
    match store.load_outcome::<ActionOutcome>(&plan.id) {
        Ok(prior) if prior.plan_id != plan.id || prior.approval_hash != plan.approval_hash => {
            Err(storage("action journal does not match this plan"))
        }
        Ok(prior) => Ok(Some(prior)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(storage(e)),
    }
}

/// Whether carrying out this plan was ever started, journal or not. A marker that
/// cannot be checked counts as started.
pub fn attempted(store: &SessionStore, plan: &Plan) -> bool {
    store.attempted(&plan.id).unwrap_or(true)
}

/// Moves whose result is not certain: the process ended during the move, or the
/// system did not confirm it. Entries that cannot be read are left out.
pub fn unsettled(store: &SessionStore) -> Vec<ActionOutcome> {
    let ids = store.outcomes().unwrap_or_default();
    ids.iter()
        .filter_map(|id| store.load_outcome::<ActionOutcome>(id).ok())
        .filter(|outcome| !matches!(outcome.status.as_str(), "COMPLETED" | "NOT_DISPATCHED"))
        .collect()
}

/// Builds and saves a plan for one finding of a saved scan, with Go's checks in
/// Go's order. The target is read, never changed.
pub fn prepare(
    store: &SessionStore,
    env: &Environment,
    scan_id: &str,
    finding_id: &str,
    options: &Options,
    cancel: &Cancel,
) -> Result<Plan, Refusal> {
    let invalid = |why: &str| Err(Refusal::Invalid(why.into()));
    local(env)?;
    if scan_id.is_empty() || finding_id.is_empty() {
        return invalid("plan requires --scan and --finding");
    }
    let report = store.load(scan_id).map_err(storage)?;
    if store.state(scan_id).map_err(storage)?.status == "CANCELLED" {
        return invalid("cancelled review session cannot create action plans");
    }
    let plan =
        build(cancel, &report, finding_id, options, SystemTime::now()).map_err(Refusal::Invalid)?;
    native_trash()?;
    store.save_plan(&plan.id, &plan).map_err(storage)?;
    Ok(plan)
}

/// A saved plan whose content still matches its ID and hash. It may have
/// expired: check it with [`validate`].
pub fn load(store: &SessionStore, id: &str) -> Result<Plan, Refusal> {
    let plan: Plan = store.load_plan(id).map_err(storage)?;
    if plan.schema_version != PLAN_SCHEMA || plan.id != id {
        return Err(Refusal::Invalid("invalid action plan identity".into()));
    }
    if approval_hash(&plan).as_ref() != Ok(&plan.approval_hash) {
        return Err(Refusal::Invalid(
            "action plan content changed; approval hash does not match".into(),
        ));
    }
    Ok(plan)
}

/// The plan's 15 minutes are over, or the clock moved behind its creation.
pub fn expired(plan: &Plan, now: SystemTime) -> bool {
    let now = Timestamp::from_system_time(now);
    plan.created.is_after(&now) || !plan.expires.is_after(&now)
}

#[cfg(all(test, unix))]
mod tests;
