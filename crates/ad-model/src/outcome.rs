//! The journal entry of one attempted action plan (Go's `actions.Outcome`).

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// What is known about one attempt. Written as `STARTED` before anything is
/// dispatched, then replaced once by its result.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionOutcome {
    pub plan_id: String,
    pub approval_hash: String,
    /// `STARTED`, `NOT_DISPATCHED`, `COMPLETED` or `UNKNOWN`.
    pub status: String,
    pub action: String,
    /// The original path, to restore the item to.
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trash_location: String,
    pub started: Timestamp,
    /// The zero time while `STARTED`.
    pub finished: Timestamp,
    pub files_trashed: i64,
    pub app_bundles_trashed: i64,
    /// Always 0: there is no code that deletes permanently.
    pub permanent_deletions: i64,
    pub message: String,
}
