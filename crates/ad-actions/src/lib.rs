//! Experimental single-target Trash plans (port of `internal/core/actions`).
//!
//! This is the plan half of migration phase 5: [`prepare`] selects one exact
//! file or app bundle from a saved scan, checks it again, and saves an immutable
//! private plan. It only reads the target. The CLI and `agent-doctor-ui` both go
//! through it, so they cannot differ in what they accept.
//!
//! Nothing here can move, change or delete a target: the apply half (approval,
//! journal and native Trash) is not written yet, and [`apply_availability`]
//! always refuses. It needs an independent review first (ADR 0005).

mod fingerprint;
mod plan;
mod policy;

use std::fmt;
use std::time::SystemTime;

use ad_model::{Environment, PLAN_SCHEMA, Plan, Timestamp};
use ad_scan::Cancel;
use ad_session::SessionStore;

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

/// Whether a plan can be carried out. Always refuses in this build.
pub fn apply_availability() -> Result<(), Refusal> {
    Err(Refusal::Unsupported(
        "applying a plan is not available in the Rust implementation yet (migration phase 5, after an independent review); \
         no file or app was changed."
            .into(),
    ))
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
    if env.kind != "native" || env.remote {
        return invalid(
            "actions require current native local execution; SSH/subsystem/container execution is unavailable",
        );
    }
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
