//! Share-safe redaction (Go's `redact`).
//!
//! Only enumerations with validated values survive. Arbitrary native tool output,
//! user names, identities, hashes, file names and even notes disappear.

use serde_json::Value;

const REDACTED: &str = "[REDACTED]";

/// `key` is the name the value was found under.
pub(crate) fn redact(v: &mut Value, key: &str) {
    match v {
        Value::Object(map) => {
            for (k, value) in map {
                match value {
                    Value::String(s) if k == "scan_id" => "redacted-scan".clone_into(s),
                    other => redact(other, k),
                }
            }
        }
        Value::Array(list) => {
            for value in list {
                redact(value, key);
            }
        }
        Value::String(s) if !public(key, s) => REDACTED.clone_into(s),
        _ => {}
    }
}

fn finding_id(value: &str) -> bool {
    value.len() == 8
        && matches!(value.get(..2), Some("J-" | "P-" | "A-" | "D-"))
        && value.bytes().skip(2).all(|b| b.is_ascii_digit())
}

/// Go's `publicValue`.
fn public(key: &str, value: &str) -> bool {
    let permitted: &[&str] = match key {
        "id" => return finding_id(value),
        "product" => &["Agent Doctor For Your Devices"],
        // Every version that wrote reports; add a released one before the next bump.
        "version" => &[
            "0.1.0",
            "0.2.0",
            "0.3.0",
            "0.3.0-rust",
            env!("CARGO_PKG_VERSION"),
        ],
        "schema_version" => &["1.0", "1", "0.1.0"],
        "feature" | "selected_features" => &["junk", "performance", "applications", "duplicates"],
        "support" => &[
            "SUPPORTED",
            "PARTIAL",
            "UNSUPPORTED",
            "PERMISSION_DENIED",
            "NOT_TESTED",
            "SKIPPED",
        ],
        "status" => &[
            "COMPLETED",
            "PARTIAL",
            "UNSUPPORTED",
            "PERMISSION_DENIED",
            "SKIPPED",
            "FAILED",
            "CANCELLED",
        ],
        "risk" => &["LOW", "MODERATE", "HIGH", "PROTECTED", "UNKNOWN"],
        "confidence" => &["HIGH", "MEDIUM", "LOW", "UNVERIFIED"],
        "recommendation" => &[
            "KEEP",
            "INSPECT",
            "REVIEW_LATER",
            "MANUAL_ACTION_POSSIBLE",
            "DO_NOT_TOUCH",
        ],
        "match_type" => &[
            "EXACT_CONTENT",
            "SIMILAR_IMAGE_REVIEW_ONLY",
            "POSSIBLE_SAME_NAME_UNVERIFIED",
        ],
        "hash_algorithm" => &["SHA-256", "SHA256"],
        "review_status" => &[
            "REVIEW_LOW_RISK",
            "REVIEW_WITH_CAUTION",
            "KEEP_RECOMMENDED",
            "PROTECTED",
            "UNKNOWN",
        ],
        "state" => &["NEEDS_REVIEW", "BLOCKED", "OBSERVE"],
        "suggested_choice" => &[
            "INSPECT",
            "KEEP",
            "DO_NOT_TOUCH",
            "COMPARE_COPIES",
            "OBSERVE_LONGER",
        ],
        "action_type" => &[
            "MANUAL_UNINSTALL_REVIEW",
            "MANUAL_FILE_REVIEW",
            "INVESTIGATE_PROCESS",
            "COMPARE_DUPLICATES",
        ],
        "size_status" => &["COMPLETED", "PARTIAL", "ESTIMATED", "UNKNOWN"],
        "usage_status" => &["AVAILABLE", "UNKNOWN"],
        "app_role" => &["MAIN", "HELPER", "UNINSTALLER", "UNKNOWN"],
        "kind" => &["file", "directory"],
        _ => &[],
    };
    permitted.contains(&value)
}
