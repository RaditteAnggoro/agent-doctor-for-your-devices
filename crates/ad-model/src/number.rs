//! Go writes a whole-number `float64` without a fraction (`3`, not `3.0`). Writing
//! it the same way keeps JSON values equal after a Go → Rust → JSON round trip.
//! Exact Go float text for every value (`1e-07` and similar) is a report-layer
//! concern for Phase 3.

use serde::Serializer;

/// Largest magnitude written as an integer; beyond it `f64` loses integer precision.
const EXACT_INTEGER_LIMIT: f64 = 9_007_199_254_740_992.0;

pub fn go_float<S: Serializer>(value: &f64, serializer: S) -> Result<S::Ok, S::Error> {
    if value.is_finite() && value.fract() == 0.0 && value.abs() <= EXACT_INTEGER_LIMIT {
        // Exact: the value is a whole number inside the integer range of f64.
        #[allow(clippy::cast_possible_truncation)]
        serializer.serialize_i64(*value as i64)
    } else {
        serializer.serialize_f64(*value)
    }
}

pub fn go_float_option<S: Serializer>(
    value: &Option<f64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(v) => go_float(v, serializer),
        None => serializer.serialize_none(),
    }
}
