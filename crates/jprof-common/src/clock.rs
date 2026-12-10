//! Time sources.
//!
//! Rule: every timestamp that has to be compared with an eBPF
//! (`bpf_ktime_get_ns`) timestamp uses `CLOCK_MONOTONIC`.  Wall-clock time is
//! only ever stored as a human-readable label (`start_wall_iso`); it is never
//! used for arithmetic against kernel timestamps.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current `CLOCK_MONOTONIC` time in nanoseconds.
pub fn mono_now_ns() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec` and CLOCK_MONOTONIC is a
    // valid clock id on Linux.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    debug_assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC) failed");
    ts.tv_sec as i64 * 1_000_000_000 + ts.tv_nsec as i64
}

/// Current wall-clock time as an ISO-8601 UTC string with millisecond
/// precision, e.g. `2026-12-08T20:19:45.123Z`.
pub fn wall_iso8601_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format_iso8601(dur.as_secs() as i64, dur.subsec_millis())
}

/// Format a Unix timestamp (seconds + milliseconds) as ISO-8601 UTC.
///
/// Implemented directly (Howard Hinnant's civil-from-days algorithm) so the
/// snapshot path does not drag in a date/time crate.
pub fn format_iso8601(unix_secs: i64, millis: u32) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Convert days since 1970-01-01 to a proleptic Gregorian (year, month, day).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // day of era, [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_epoch() {
        assert_eq!(format_iso8601(0, 0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn iso_known_timestamp() {
        assert_eq!(
            format_iso8601(1_700_000_000, 123),
            "2023-11-14T22:13:20.123Z"
        );
    }

    #[test]
    fn iso_leap_day() {
        assert_eq!(format_iso8601(1_709_164_800, 0), "2024-02-29T00:00:00.000Z");
    }

    #[test]
    fn monotonic_moves_forward() {
        let a = mono_now_ns();
        let b = mono_now_ns();
        assert!(b >= a, "monotonic clock went backwards: {a} -> {b}");
        assert!(a > 0);
    }
}
