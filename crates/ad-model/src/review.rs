//! Saved review choices for one scan (`ReviewState` in `internal/core/session`).
//!
//! Only the data shape lives here. Validation of IDs, decision values and note
//! length, locking and atomic writes belong to `ad-session` (Phase 3).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::time::Timestamp;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewDecision {
    /// One of `keep`, `review-later`, `skip`, `mark-reviewed`.
    pub decision: String,
    pub note: String,
    pub updated_at: Timestamp,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewState {
    pub schema_version: String,
    pub scan_id: String,
    /// `ACTIVE` or `CANCELLED`.
    pub status: String,
    /// Keyed by finding ID. A sorted map writes keys in Go's order. Go's store
    /// replaces a `null` map with an empty one when loading, and so does this.
    #[serde(deserialize_with = "null_as_empty")]
    pub decisions: BTreeMap<String, ReviewDecision>,
}

fn null_as_empty<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, ReviewDecision>, D::Error> {
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}
