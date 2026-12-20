//! Experimental single-target Trash plans: immutable exact-target plan, current
//! identity checks, fresh per-plan approval, native Trash and private journal.
//!
//! Ported last, in Phase 5, from `internal/core/actions`. Until then every entry
//! point refuses, so the Rust binary can never change a target file or app.

use std::fmt;

/// Why actions cannot run in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "actions are not available in the Rust implementation yet (planned for migration phase 5); \
             no file or app was changed. Use the Go agent-doctor for experimental plan/apply.",
        )
    }
}

impl std::error::Error for Unavailable {}

/// Reports whether plan/apply may run. Always refuses before Phase 5.
pub fn availability() -> Result<(), Unavailable> {
    Err(Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actions_refuse_before_phase_five() {
        let err = availability().expect_err("actions must stay unavailable");
        assert!(err.to_string().contains("no file or app was changed"));
    }
}
