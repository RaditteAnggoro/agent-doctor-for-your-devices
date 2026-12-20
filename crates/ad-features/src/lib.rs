//! Feature collectors: junk, duplicates, applications, performance.
//!
//! Phase 3 ports `junk` and `duplicates` from `internal/features`. Collectors
//! only read: they never act on what they find. [`run`] assembles a full scan
//! report from them, as Go's `scan` command does.

pub mod duplicates;
pub mod junk;
pub mod run;
