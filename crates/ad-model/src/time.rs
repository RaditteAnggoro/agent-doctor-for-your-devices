//! RFC 3339 timestamps with Go `time.Time` JSON behaviour, without a date crate.
//!
//! Dates use the proleptic Gregorian calendar (H. Hinnant's civil-day algorithms).
//! Only years 0000–9999 are accepted, the range Go can write as JSON.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const SECONDS_PER_DAY: i64 = 86_400;
const NANOS_PER_SECOND: i128 = 1_000_000_000;
const NANOS_PER_HOUR: i64 = 3_600_000_000_000;
/// Unix seconds of Go's zero time, 0001-01-01T00:00:00Z.
const GO_ZERO_UNIX: i64 = -62_135_596_800;

/// An instant plus the UTC offset it was written with.
///
/// Equality compares both, like Go's `==` on `time.Time` values that went
/// through JSON; use [`Timestamp::same_instant`] to compare instants only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    unix: i64,
    nanos: u32,
    offset: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimestampError(&'static str);

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid RFC 3339 timestamp: {}", self.0)
    }
}

impl std::error::Error for TimestampError {}

impl Default for Timestamp {
    /// Go's zero `time.Time`.
    fn default() -> Self {
        Self::ZERO
    }
}

impl Timestamp {
    pub const ZERO: Self = Self {
        unix: GO_ZERO_UNIX,
        nanos: 0,
        offset: 0,
    };

    /// `offset_seconds` is east of UTC and must be whole minutes under 24 hours.
    pub fn from_unix(unix: i64, nanos: u32, offset_seconds: i32) -> Result<Self, TimestampError> {
        if nanos >= 1_000_000_000 {
            return Err(TimestampError("nanoseconds out of range"));
        }
        if offset_seconds % 60 != 0 || offset_seconds.abs() >= 24 * 3600 {
            return Err(TimestampError("offset out of range"));
        }
        let local = unix
            .checked_add(i64::from(offset_seconds))
            .ok_or(TimestampError("year out of range"))?;
        let (year, _, _) = civil_from_days(local.div_euclid(SECONDS_PER_DAY));
        if !(0..=9999).contains(&year) {
            return Err(TimestampError("year out of range"));
        }
        Ok(Self {
            unix,
            nanos,
            offset: offset_seconds,
        })
    }

    pub const fn unix_seconds(&self) -> i64 {
        self.unix
    }

    pub const fn subsec_nanos(&self) -> u32 {
        self.nanos
    }

    pub const fn offset_seconds(&self) -> i32 {
        self.offset
    }

    /// Go's `IsZero`: the instant is 0001-01-01T00:00:00Z, whatever the offset.
    pub const fn is_zero(&self) -> bool {
        self.unix == GO_ZERO_UNIX && self.nanos == 0
    }

    /// Go's `After`.
    pub fn is_after(&self, other: &Self) -> bool {
        (self.unix, self.nanos) > (other.unix, other.nanos)
    }

    pub fn same_instant(&self, other: &Self) -> bool {
        (self.unix, self.nanos) == (other.unix, other.nanos)
    }

    /// The instant `time` names, written in UTC.
    pub fn from_system_time(time: std::time::SystemTime) -> Self {
        let (unix, nanos) = match time.duration_since(std::time::UNIX_EPOCH) {
            Ok(after) => (
                i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
                after.subsec_nanos(),
            ),
            Err(before) => {
                let d = before.duration();
                let secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                match d.subsec_nanos() {
                    0 => (-secs, 0),
                    n => (-secs - 1, 1_000_000_000 - n),
                }
            }
        };
        Self::from_unix(unix, nanos, 0).unwrap_or(Self::ZERO)
    }

    /// Go's `t.Sub(earlier)` in nanoseconds, saturating like `time.Duration`.
    pub fn nanos_since(&self, earlier: &Self) -> i64 {
        let diff = (i128::from(self.unix) - i128::from(earlier.unix)) * NANOS_PER_SECOND
            + (i128::from(self.nanos) - i128::from(earlier.nanos));
        i64::try_from(diff).unwrap_or(if diff < 0 { i64::MIN } else { i64::MAX })
    }

    /// Go's `int64(t.Sub(earlier).Hours() / 24)`, including the saturation of
    /// `time.Duration` at about 292 years and truncation toward zero.
    pub fn whole_days_since(&self, earlier: &Self) -> i64 {
        let nanos = self.nanos_since(earlier);
        #[allow(clippy::cast_precision_loss)]
        let hours = (nanos / NANOS_PER_HOUR) as f64 + (nanos % NANOS_PER_HOUR) as f64 / 3.6e12;
        // In range: |hours / 24| is at most about 106,752.
        #[allow(clippy::cast_possible_truncation)]
        let days = (hours / 24.0) as i64;
        days
    }

    /// Parses Go's RFC 3339 form: `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)`.
    pub fn parse(text: &str) -> Result<Self, TimestampError> {
        let b = text.as_bytes();
        let digits = |from: usize, len: usize| -> Result<i64, TimestampError> {
            let part = b.get(from..from + len).ok_or(TimestampError("too short"))?;
            if !part.iter().all(u8::is_ascii_digit) {
                return Err(TimestampError("expected digits"));
            }
            Ok(part.iter().fold(0, |n, d| n * 10 + i64::from(d - b'0')))
        };
        let expect = |at: usize, ch: u8, what: &'static str| -> Result<(), TimestampError> {
            if b.get(at) == Some(&ch) {
                Ok(())
            } else {
                Err(TimestampError(what))
            }
        };
        let year = digits(0, 4)?;
        expect(4, b'-', "expected '-' after year")?;
        let month = digits(5, 2)?;
        expect(7, b'-', "expected '-' after month")?;
        let day = digits(8, 2)?;
        expect(10, b'T', "expected 'T' between date and time")?;
        let hour = digits(11, 2)?;
        expect(13, b':', "expected ':' after hour")?;
        let minute = digits(14, 2)?;
        expect(16, b':', "expected ':' after minute")?;
        let second = digits(17, 2)?;
        if !(1..=12).contains(&month) {
            return Err(TimestampError("month out of range"));
        }
        if day < 1 || day > days_in_month(year, month) {
            return Err(TimestampError("day out of range"));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(TimestampError("time of day out of range"));
        }

        let mut at = 19;
        let mut nanos = 0u32;
        if b.get(at) == Some(&b'.') {
            let start = at + 1;
            let mut end = start;
            while b.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            let count = end - start;
            if count == 0 || count > 9 {
                return Err(TimestampError("fraction must have 1 to 9 digits"));
            }
            let value = digits(start, count)?;
            let scale = 10i64.pow(u32::try_from(9 - count).unwrap_or(0));
            nanos = u32::try_from(value * scale).map_err(|_| TimestampError("fraction"))?;
            at = end;
        }

        let offset = match b.get(at) {
            Some(b'Z') if at + 1 == b.len() => 0,
            Some(sign @ (b'+' | b'-')) if at + 6 == b.len() => {
                let hours = digits(at + 1, 2)?;
                expect(at + 3, b':', "expected ':' in offset")?;
                let minutes = digits(at + 4, 2)?;
                if hours > 23 || minutes > 59 {
                    return Err(TimestampError("offset out of range"));
                }
                let seconds = hours * 3600 + minutes * 60;
                if *sign == b'-' { -seconds } else { seconds }
            }
            _ => return Err(TimestampError("expected 'Z' or a ±HH:MM offset at the end")),
        };

        let local = days_from_civil(year, month, day) * SECONDS_PER_DAY
            + hour * 3600
            + minute * 60
            + second;
        let offset = i32::try_from(offset).map_err(|_| TimestampError("offset"))?;
        Self::from_unix(local - i64::from(offset), nanos, offset)
    }

    /// Go's `time.RFC3339Nano` in the written offset; the JSON form.
    pub fn to_rfc3339_nano(&self) -> String {
        self.render(self.offset, true)
    }

    /// Go's `t.UTC().Format(time.RFC3339)`: UTC, whole seconds.
    pub fn to_rfc3339_utc(&self) -> String {
        self.render(0, false)
    }

    fn render(&self, offset: i32, fraction: bool) -> String {
        let local = self.unix + i64::from(offset);
        let (year, month, day) = civil_from_days(local.div_euclid(SECONDS_PER_DAY));
        let clock = local.rem_euclid(SECONDS_PER_DAY);
        let mut out = format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
            clock / 3600,
            clock % 3600 / 60,
            clock % 60
        );
        if fraction && self.nanos > 0 {
            let digits = format!("{:09}", self.nanos);
            out.push('.');
            out.push_str(digits.trim_end_matches('0'));
        }
        if offset == 0 {
            out.push('Z');
        } else {
            let sign = if offset < 0 { '-' } else { '+' };
            let abs = offset.unsigned_abs();
            out.push_str(&format!("{sign}{:02}:{:02}", abs / 3600, abs % 3600 / 60));
        }
        out
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339_nano())
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339_nano())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::{Timestamp, civil_from_days, days_from_civil};

    fn ts(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn civil_conversion_round_trips_every_day_in_range() {
        let first = days_from_civil(0, 1, 1);
        let last = days_from_civil(9999, 12, 31);
        let mut expected = (0, 1, 1);
        for day in first..=last {
            let civil = civil_from_days(day);
            assert_eq!(civil, expected);
            assert_eq!(days_from_civil(civil.0, civil.1, civil.2), day);
            expected = next_day(expected);
        }
    }

    fn next_day((y, m, d): (i64, i64, i64)) -> (i64, i64, i64) {
        if d < super::days_in_month(y, m) {
            (y, m, d + 1)
        } else if m < 12 {
            (y, m + 1, 1)
        } else {
            (y + 1, 1, 1)
        }
    }

    #[test]
    fn writes_go_rfc3339_nano_forms() {
        for text in [
            "2026-10-29T00:00:00Z",
            "2026-10-29T08:15:30.5Z",
            "2026-10-29T08:15:30.123456789+07:00",
            "2024-02-29T23:59:59.000000001-03:30",
            "0001-01-01T00:00:00Z",
            "1969-12-31T23:59:59.9Z",
        ] {
            assert_eq!(ts(text).to_rfc3339_nano(), text);
        }
        // Go trims trailing fraction zeros.
        assert_eq!(
            ts("2026-01-02T03:04:05.120Z").to_rfc3339_nano(),
            "2026-01-02T03:04:05.12Z"
        );
        assert_eq!(
            ts("2026-01-02T03:04:05.9+07:00").to_rfc3339_utc(),
            "2026-01-01T20:04:05Z"
        );
    }

    #[test]
    fn refuses_what_go_refuses() {
        for bad in [
            "",
            "2026-10-29",
            "2026-10-29 00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+0700",
            "2026-01-01T00:00:00Zjunk",
        ] {
            assert!(Timestamp::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn zero_after_and_days_match_go() {
        assert!(Timestamp::default().is_zero());
        assert!(ts("0001-01-01T07:00:00+07:00").is_zero());
        let at = ts("2026-10-29T00:00:00Z");
        let used = ts("2026-05-02T00:00:01Z");
        assert!(at.is_after(&used) && !used.is_after(&at));
        assert_eq!(at.whole_days_since(&used), 179);
        assert_eq!(used.whole_days_since(&at), -179);
        // Go's Duration saturates at about 292 years: 106,751 days.
        assert_eq!(at.whole_days_since(&Timestamp::ZERO), 106_751);
    }

    #[test]
    fn same_instant_ignores_offset_but_equality_does_not() {
        let utc = ts("2026-01-01T00:00:00Z");
        let jakarta = ts("2026-01-01T07:00:00+07:00");
        assert!(utc.same_instant(&jakarta));
        assert_ne!(utc, jakarta);
    }
}
