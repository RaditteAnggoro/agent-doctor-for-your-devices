//! Action plan types, schema `2.0` (Go's `internal/core/actions` wrote `1.0`).
//!
//! A plan is evidence for an approval, not the approval. Decoding is strict,
//! unlike reports: every field must be present and an unknown field is refused,
//! so nothing in a saved plan can escape the hash the user approves.

use serde::{Deserialize, Serialize};

use crate::time::Timestamp;

/// Schema version of plans written by the Rust implementation.
pub const PLAN_SCHEMA: &str = "2.0";

/// What exactly one file or app bundle was when the plan was made.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub path: String,
    pub device: String,
    /// `device:inode`.
    pub identity: String,
    pub size: i64,
    pub modified: Timestamp,
    pub sha256: String,
    pub logical_bytes: i64,
    pub directory: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema_version: String,
    pub id: String,
    pub scan_id: String,
    pub finding_id: String,
    /// `TRASH_FILE` or `UNINSTALL_APP_BUNDLE`.
    pub action: String,
    pub os: String,
    pub created: Timestamp,
    pub expires: Timestamp,
    pub target: Fingerprint,
    /// The copy that stays, for a duplicate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain: Option<Fingerprint>,
    pub approved_root: String,
    pub max_read_bytes: i64,
    pub backup_reviewed: bool,
    pub bundle_only: bool,
    pub consequences: Vec<String>,
    pub recovery: String,
    /// SHA-256 of every other field (`ad_actions::approval_hash`).
    pub approval_hash: String,
}
