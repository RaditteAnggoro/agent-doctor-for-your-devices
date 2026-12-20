//! Memory and swap figures from native text. A missing or odd value stays
//! unknown; it never becomes zero.

use ad_model::Performance;
use ad_scan::Cancel;
use serde::Deserialize;

use crate::Runner;

/// `/proc/meminfo`.
pub(super) fn linux(p: &mut Performance, info: &str) {
    let field = |key: &str| -> Option<i64> {
        info.split('\n').find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let [name, value, "kB"] = f[..] else {
                return None;
            };
            (name.strip_suffix(':') == Some(key)).then_some(())?;
            let n = value.parse().ok().filter(|n: &i64| *n >= 0)?;
            n.checked_mul(1024)
        })
    };
    p.memory_total_bytes = field("MemTotal");
    p.memory_available_bytes = field("MemAvailable");
    p.memory_free_bytes = field("MemFree");
    p.swap_used_bytes = field("SwapTotal")
        .zip(field("SwapFree"))
        .and_then(|(total, free)| (free <= total).then(|| total - free));
}

/// Go's `collectDarwinMemory`; returns its warnings. The `vm_stat` text gives
/// page counts and the page size. These independent snapshots do not reproduce
/// Activity Monitor's pressure assessment.
pub(super) fn darwin(cancel: &Cancel, p: &mut Performance, run: Runner<'_>) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    let probe = |name: &str, args: &[&str]| {
        run(cancel, name, args)
            .ok()
            .map(|out| String::from_utf8_lossy(&out).into_owned())
    };
    p.memory_pressure_reason = "Not measured: vm_stat free pages, compressor occupancy and a single swap amount do not establish macOS memory pressure. Compare Activity Monitor's Memory Pressure graph over time.".into();
    match probe("sysctl", &["-n", "hw.memsize"]) {
        Some(out) => {
            p.memory_total_bytes = out.trim().parse().ok().filter(|n| *n > 0);
            if p.memory_total_bytes.is_none() {
                warnings.push("macOS total memory metadata had an unsupported format.");
            }
        }
        None => warnings.push("macOS total memory metadata unavailable."),
    }
    match probe("vm_stat", &[]) {
        Some(out) => {
            (p.memory_free_bytes, p.memory_compressed_bytes) = vm_stat(&out);
            if p.memory_free_bytes.is_none() || p.memory_compressed_bytes.is_none() {
                warnings.push("macOS free/compressed page counters were missing or could not be parsed; missing values remain unknown.");
            }
        }
        None => warnings
            .push("macOS vm_stat metadata unavailable; free/compressed memory remains unknown."),
    }
    match probe("sysctl", &["-n", "vm.swapusage"]) {
        Some(out) => {
            p.swap_used_bytes = swap_usage(&out);
            if p.swap_used_bytes.is_none() {
                warnings.push("macOS swap usage had an unsupported format; swap remains unknown.");
            }
        }
        None => warnings.push("macOS swap usage metadata unavailable."),
    }
    warnings
}

/// Free and compressor-occupied bytes.
pub(super) fn vm_stat(out: &str) -> (Option<i64>, Option<i64>) {
    let mut lines = out.split('\n');
    let page_size = lines.next().and_then(|header| {
        let rest = header
            .trim()
            .strip_prefix("Mach Virtual Memory Statistics: (page size of ")?;
        let (size, _) = rest.split_once(" bytes)")?;
        size.parse::<i64>()
            .ok()
            .filter(|n| (512..=1 << 30).contains(n) && n.count_ones() == 1)
    });
    let Some(page_size) = page_size else {
        return (None, None);
    };
    let (mut free, mut compressed) = (None, None);
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let target = match key.trim() {
            "Pages free" => &mut free,
            "Pages occupied by compressor" => &mut compressed,
            _ => continue,
        };
        let value = value.trim();
        *target = value
            .strip_suffix('.')
            .unwrap_or(value)
            .parse()
            .ok()
            .filter(|n: &i64| *n >= 0)
            .and_then(|n| n.checked_mul(page_size));
    }
    (free, compressed)
}

/// The `used = 512.25M` amount of `sysctl vm.swapusage`. Units are binary and
/// the tool may already have rounded, so this is the displayed amount, exactly.
/// Signs, exponents and locale separators are refused.
pub(super) fn swap_usage(out: &str) -> Option<i64> {
    let fields: Vec<&str> = out.split_whitespace().collect();
    let value = fields
        .windows(3)
        .find(|w| w[0] == "used" && w[1] == "=")
        .map(|w| w[2])?;
    let units: [(char, u32); 4] = [('K', 10), ('M', 20), ('G', 30), ('T', 40)];
    let (number, shift) = units
        .iter()
        .find_map(|(unit, shift)| value.strip_suffix(*unit).map(|n| (n, *shift)))
        .unwrap_or((value, 0));
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    let digits = [whole, fraction.trim_end_matches('0')].concat();
    if (whole.is_empty() && fraction.is_empty())
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let places = u32::try_from(digits.len() - whole.len()).ok()?;
    let scaled: u128 = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    let bytes = scaled.checked_mul(1 << shift)? / 10u128.checked_pow(places)?;
    i64::try_from(bytes).ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WindowsMemory {
    total_visible_memory_size: Option<i64>,
    free_physical_memory: Option<i64>,
}

/// Total and available bytes from `Win32_OperatingSystem` (KiB).
pub(super) fn windows(out: &[u8]) -> (Option<i64>, Option<i64>) {
    let Ok(m) = serde_json::from_slice::<WindowsMemory>(out) else {
        return (None, None);
    };
    let bytes = |v: Option<i64>| v.filter(|n| *n >= 0).and_then(|n| n.checked_mul(1024));
    let total = bytes(m.total_visible_memory_size).filter(|n| *n != 0);
    let available =
        bytes(m.free_physical_memory).filter(|free| total.is_none_or(|total| *free <= total));
    (total, available)
}
