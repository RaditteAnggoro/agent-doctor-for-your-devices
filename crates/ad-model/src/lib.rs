//! Versioned report, finding and review-state types shared by every crate.
//!
//! Serde types only; no I/O. Ported in Phase 1 from `internal/core/findings` and
//! the review state of `internal/core/session`; action plans and outcomes in Phase 5.
//!
//! The JSON shape follows the Go structs exactly, so a report written by the Go
//! CLI loads and saves again without losing anything:
//!
//! - Go slices without `omitempty` can be `null` (nil) or `[]`; [`List`] keeps
//!   that difference. Slices with `omitempty` are plain `Vec`s left out when empty.
//! - Go pointers become `Option`: `None` is `null`, or left out with `omitempty`.
//! - `time.Time` becomes [`Timestamp`], which keeps the written UTC offset.
//! - Like Go, a missing field decodes as its zero value and unknown fields are
//!   ignored. Unlike Go, key names are matched case-sensitively and `null` is
//!   refused for non-pointer fields; the Go CLI never writes either form.
//! - Enum-like values (risk, state, decision) stay strings so an unexpected
//!   value from a newer or older version is kept rather than rejected.

mod list;
mod number;
mod outcome;
mod plan;
mod protect;
mod report;
mod review;
mod text;
mod time;

pub use list::List;
pub use outcome::ActionOutcome;
pub use plan::{Fingerprint, PLAN_SCHEMA, Plan};
pub use protect::{clean_path, lower_slash, protected};
pub use report::{
    Application, Changes, Coverage, Decision, Duplicate, Environment, FeatureResult, File, Finding,
    Junk, Performance, Report, Scope,
};
pub use review::{ReviewDecision, ReviewState};
pub use text::is_format;

/// The four features, in Go's `--all` order.
pub const FEATURES: [&str; 4] = ["junk", "performance", "applications", "duplicates"];
pub use time::{Timestamp, TimestampError};
