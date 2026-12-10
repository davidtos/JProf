//! Producer -> consumer handoff latency: histogram math, persistence and
//! read-back.
//!
//! The eBPF sampler aggregates every `sched_wakeup -> sched_switch` handoff in
//! an in-kernel map keyed by `(producer_tgid, consumer_tid)`:
//!
//! * `count`, exact `total_ns`, exact `max_ns`,
//! * a `log2(ns)` histogram with 32 buckets.
//!
//! Bucket `i` covers `[2^i, 2^(i+1))` nanoseconds, with bucket 0 also holding
//! 0 and 1 ns.  Percentiles are interpolated linearly inside a bucket using
//! `lower = 0` for bucket 0 and `lower = 2^i` otherwise, `upper = 2^(i+1)`.
//! The exact maximum is also persisted, so p100 does not need interpolation.

use anyhow::{Context, Result};
use rusqlite::{params, Connection};

/// Number of log2 latency buckets produced by `sampler.bpf.c`.
pub const HANDOFF_BUCKETS: usize = 32;

/// One persisted `handoff_latency` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffLatencyRow {
    pub producer_tgid: i64,
    pub consumer_tgid: i64,
    pub producer_tid: i64,
    pub consumer_tid: i64,
    pub count: i64,
    pub total_ns: i64,
    pub max_ns: i64,
    /// `HANDOFF_BUCKETS` log2(ns) counts.
    pub histogram: Vec<i64>,
}

impl HandoffLatencyRow {
    pub fn avg_ns(&self) -> f64 {
        if self.count <= 0 {
            0.0
        } else {
            self.total_ns as f64 / self.count as f64
        }
    }
}

/// Bucket index for a latency in nanoseconds (floor log2, capped at 31).
///
/// This is the Rust mirror of `handoff_bucket()` in `sampler.bpf.c`.
pub fn bucket_index(latency_ns: u64) -> usize {
    if latency_ns <= 1 {
        return 0;
    }
    (63 - latency_ns.leading_zeros() as usize).min(HANDOFF_BUCKETS - 1)
}

/// Inclusive lower and exclusive upper bound of a bucket, in nanoseconds.
pub fn bucket_bounds(bucket: usize) -> (f64, f64) {
    let lower = if bucket == 0 {
        0.0
    } else {
        (1u64 << bucket.min(31)) as f64
    };
    let upper = (1u64 << (bucket.min(31) + 1)) as f64;
    (lower, upper)
}

/// Interpolated percentile from a log2(ns) histogram, or `None` without data.
pub fn percentile_ns(histogram: &[i64], pct: f64) -> Option<f64> {
    if !(0.0..=100.0).contains(&pct) || !pct.is_finite() {
        return None;
    }
    let total: i64 = histogram.iter().filter(|count| **count > 0).sum();
    if total <= 0 {
        return None;
    }
    let rank = (pct / 100.0 * total as f64).clamp(1.0, total as f64);
    let mut count_before = 0.0f64;
    for (bucket, count) in histogram.iter().enumerate() {
        if *count <= 0 {
            continue;
        }
        let count = *count as f64;
        if rank <= count_before + count {
            let fraction = ((rank - count_before) / count).clamp(0.0, 1.0);
            let (lower, upper) = bucket_bounds(bucket);
            return Some(lower + fraction * (upper - lower));
        }
        count_before += count;
    }
    // Only reachable with a malformed histogram; fall back to the last bound.
    histogram
        .iter()
        .rposition(|count| *count > 0)
        .map(|bucket| bucket_bounds(bucket).1)
}

/// Serialize a histogram to the `histogram_json` column.
pub fn histogram_json(histogram: &[i64]) -> String {
    serde_json::to_string(histogram).unwrap_or_else(|_| "[]".to_string())
}

/// Parse the `histogram_json` column.  Malformed JSON yields an empty
/// histogram rather than failing a whole session read.
pub fn parse_histogram_json(raw: &str) -> Vec<i64> {
    serde_json::from_str::<Vec<i64>>(raw).unwrap_or_default()
}

/// Insert handoff-latency rows for a session.
pub fn insert_handoff_latency(
    conn: &mut Connection,
    session_id: &str,
    rows: &[HandoffLatencyRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .context("starting handoff_latency transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO handoff_latency
                     (session_id, producer_tgid, consumer_tgid, producer_tid,
                      consumer_tid, count, total_ns, max_ns, histogram_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .context("preparing handoff_latency insert")?;
        for row in rows {
            stmt.execute(params![
                session_id,
                row.producer_tgid,
                row.consumer_tgid,
                row.producer_tid,
                row.consumer_tid,
                row.count,
                row.total_ns,
                row.max_ns,
                histogram_json(&row.histogram),
            ])
            .with_context(|| {
                format!(
                    "inserting handoff pair producer={} consumer={}",
                    row.producer_tgid, row.consumer_tgid
                )
            })?;
        }
    }
    tx.commit().context("committing handoff_latency")?;
    Ok(())
}

/// Load the highest-count handoff pairs for a session.
pub fn load_handoff_latency(
    conn: &Connection,
    session_id: &str,
    limit: usize,
) -> Result<Vec<HandoffLatencyRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT producer_tgid, consumer_tgid, producer_tid, consumer_tid,
                    count, total_ns, max_ns, histogram_json
             FROM handoff_latency
             WHERE session_id = ?1
             ORDER BY count DESC, total_ns DESC
             LIMIT ?2",
        )
        .context("preparing handoff_latency query")?;
    let rows = stmt
        .query_map(params![session_id, limit as i64], |row| {
            Ok(HandoffLatencyRow {
                producer_tgid: row.get(0)?,
                consumer_tgid: row.get(1)?,
                producer_tid: row.get(2)?,
                consumer_tid: row.get(3)?,
                count: row.get(4)?,
                total_ns: row.get(5)?,
                max_ns: row.get(6)?,
                histogram: parse_histogram_json(&row.get::<_, String>(7)?),
            })
        })
        .with_context(|| format!("querying handoff_latency for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading handoff_latency rows")?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;

    #[test]
    fn bucket_index_matches_bpf_floor_log2() {
        assert_eq!(bucket_index(0), 0);
        assert_eq!(bucket_index(1), 0);
        assert_eq!(bucket_index(2), 1);
        assert_eq!(bucket_index(3), 1);
        assert_eq!(bucket_index(4), 2);
        assert_eq!(bucket_index(1_000), 9);
        assert_eq!(bucket_index(u64::MAX), HANDOFF_BUCKETS - 1);
    }

    #[test]
    fn percentile_interpolates_inside_log2_buckets() {
        let mut hist = vec![0i64; HANDOFF_BUCKETS];
        // All 100 samples in bucket 4: [16, 32) ns.
        hist[4] = 100;
        assert_eq!(percentile_ns(&hist, 50.0), Some(24.0));
        let p99 = percentile_ns(&hist, 99.0).unwrap();
        assert!((p99 - 31.84).abs() < 1e-9, "p99={p99}");
        assert_eq!(percentile_ns(&hist, 100.0), Some(32.0));
        assert_eq!(percentile_ns(&vec![0; HANDOFF_BUCKETS], 50.0), None);
        assert_eq!(percentile_ns(&hist, 101.0), None);
    }

    #[test]
    fn percentile_spans_multiple_buckets() {
        let mut hist = vec![0i64; HANDOFF_BUCKETS];
        hist[1] = 50; // [2,4)
        hist[5] = 50; // [32,64)
                      // rank 50 is the last sample of bucket 1 -> upper bound 4.
        assert_eq!(percentile_ns(&hist, 50.0), Some(4.0));
        // rank 75: bucket 5 fraction (75-50)/50 = 0.5 -> 32 + 16 = 48.
        assert_eq!(percentile_ns(&hist, 75.0), Some(48.0));
    }

    #[test]
    fn handoff_rows_round_trip_through_sqlite() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('s1', 100, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();

        let mut histogram = vec![0i64; HANDOFF_BUCKETS];
        histogram[10] = 8;
        let rows = vec![HandoffLatencyRow {
            producer_tgid: 100,
            consumer_tgid: 200,
            producer_tid: 101,
            consumer_tid: 200,
            count: 8,
            total_ns: 8 * 2_048,
            max_ns: 4_000,
            histogram,
        }];
        insert_handoff_latency(&mut conn, "s1", &rows).unwrap();

        let loaded = load_handoff_latency(&conn, "s1", 10).unwrap();
        assert_eq!(loaded, rows);
        assert_eq!(loaded[0].avg_ns(), 2_048.0);
        // The index exists and the session filter is applied.
        assert!(load_handoff_latency(&conn, "missing", 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn malformed_histogram_json_is_tolerated_on_read() {
        assert!(parse_histogram_json("not-json").is_empty());
        assert_eq!(parse_histogram_json("[1,2,3]"), vec![1, 2, 3]);
        assert_eq!(histogram_json(&[1, 2, 3]), "[1,2,3]");
    }
}
