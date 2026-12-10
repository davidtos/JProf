//! `io_uring` histogram math, persistence and read-back.
//!
//! The eBPF side aggregates *every* completion into a log2 microseconds
//! histogram keyed by `(opcode, bucket_us, async_worker_count)`; individual
//! rows are only emitted for latency-gated outliers.  Everything in this
//! module works on that aggregate, so a fast workload with millions of
//! completions costs a bounded number of SQLite rows.
//!
//! # Bucket definition
//!
//! `bucket_us` is the *upper bound* of a power-of-two bucket:
//!
//! | bucket_us | range (microseconds) |
//! | --------- | -------------------- |
//! | 1         | `[0, 1]`             |
//! | 2         | `(1, 2]`             |
//! | 4         | `(2, 4]`             |
//! | 8         | `(4, 8]`             |
//!
//! The bucket for a latency is the smallest power of two `>= latency_us`,
//! clamped to `2^30` (about 17.9 minutes).  Latencies below one microsecond
//! are folded into bucket 1.
//!
//! # Percentile interpolation
//!
//! A histogram loses the position of a sample inside its bucket.  We assume
//! samples are uniformly distributed over the bucket's numeric range and
//! interpolate linearly at the requested rank:
//!
//! ```text
//! rank          = pct / 100 * total
//! fraction      = (rank - count_before_bucket) / count_in_bucket   (0..=1)
//! percentile_us = lower + fraction * (upper - lower)
//! ```
//!
//! where `lower = bucket_us / 2` (`0` for bucket 1) and `upper = bucket_us`.
//! This is exact when every completion lands in the same bucket and converges
//! to the true percentile as buckets get narrower.  `max_us` is the upper
//! bound of the highest populated bucket (the histogram cannot report an exact
//! maximum); exact maxima are available from `uring_outliers` for slow ops.

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};

/// Largest bucket the eBPF program produces (`1 << 30` microseconds).
pub const MAX_BUCKET_US: i64 = 1 << 30;

/// Number of resolved Java frames returned by the outlier stack aggregate.
/// The aggregate scans every persisted outlier but only returns this many
/// method rows, so a session with 120k outliers stays a bounded response.
pub const MAX_OUTLIER_TOP_FRAMES: usize = 10;

/// One resolved Java method/frame counted across persisted outlier stacks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UringOutlierFrameCount {
    pub method: String,
    pub example_frame: String,
    pub count: u64,
}

/// Full-session aggregate of `uring_outliers.submit_stack_text`.
///
/// `resolved_outliers` is the number of persisted outliers whose submission
/// stack contains at least one Java frame; `unknown_outliers` has none (no
/// stack, only `[unknown]`/native frames, or a missing symbolization).  This is
/// intentionally a count over *all* persisted rows, not only the page returned
/// by `get_uring_outliers`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UringOutlierAggregate {
    pub total_outliers: u64,
    pub resolved_outliers: u64,
    pub unknown_outliers: u64,
    pub resolved_frames: u64,
    pub unknown_frames: u64,
    pub stacks_without_text: u64,
    pub null_block_latency_outliers: u64,
    pub top_frames: Vec<UringOutlierFrameCount>,
    /// Outlier count per `submit_stack_source` (`jvmti-entry`,
    /// `bpf-ffm-unwind`, or `missing` for NULL/empty text).
    pub stack_sources: std::collections::BTreeMap<String, u64>,
}

impl UringOutlierAggregate {
    pub fn resolved_pct(&self) -> f64 {
        if self.total_outliers == 0 {
            0.0
        } else {
            self.resolved_outliers as f64 * 100.0 / self.total_outliers as f64
        }
    }

    pub fn unknown_pct(&self) -> f64 {
        if self.total_outliers == 0 {
            0.0
        } else {
            self.unknown_outliers as f64 * 100.0 / self.total_outliers as f64
        }
    }

    pub fn outliers_with_block_latency(&self) -> u64 {
        self.total_outliers
            .saturating_sub(self.null_block_latency_outliers)
    }

    /// Share of counted frames that resolved to a Java `Class.method(...)`.
    /// Unlike `resolved_pct` (per outlier), this exposes the FFM-stub gap: a
    /// stack can contain the JUring frames and still have most frames unknown.
    pub fn frame_resolved_pct(&self) -> f64 {
        let total = self.resolved_frames.saturating_add(self.unknown_frames);
        if total == 0 {
            0.0
        } else {
            self.resolved_frames as f64 * 100.0 / total as f64
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        let top_frames: Vec<serde_json::Value> = self
            .top_frames
            .iter()
            .map(|frame| {
                serde_json::json!({
                    "method": frame.method,
                    "example_frame": frame.example_frame,
                    "count": frame.count,
                    "pct_of_resolved_frames": if self.resolved_frames == 0 {
                        0.0
                    } else {
                        frame.count as f64 * 100.0 / self.resolved_frames as f64
                    },
                })
            })
            .collect();
        let jvmti_entry = self.stack_sources.get("jvmti-entry").copied().unwrap_or(0);
        serde_json::json!({
            "total_outliers": self.total_outliers,
            "resolved_outliers": self.resolved_outliers,
            "unknown_outliers": self.unknown_outliers,
            "resolved_pct": self.resolved_pct(),
            "unknown_pct": self.unknown_pct(),
            "resolved_frames": self.resolved_frames,
            "unknown_frames": self.unknown_frames,
            "frame_resolved_pct": self.frame_resolved_pct(),
            "stacks_without_text": self.stacks_without_text,
            "null_block_latency_outliers": self.null_block_latency_outliers,
            "outliers_with_block_latency": self.outliers_with_block_latency(),
            "top_frames": top_frames,
            "submit_stack_sources": self.stack_sources,
            "jvmti_entry_outliers": jvmti_entry,
            "jvmti_entry_pct": if self.total_outliers == 0 {
                0.0
            } else {
                jvmti_entry as f64 * 100.0 / self.total_outliers as f64
            },
            "definition": "resolved_outliers = submit_stack_text contains at least one Java class.method(...) frame; unknown_outliers = no Java frame (missing text, [unknown] frames, or native-only); submit_stack_sources counts jvmti-entry (Java-boundary breakpoint capture), bpf-ffm-unwind (eBPF frame-pointer stack), and missing; top_frames are ranked over every persisted outlier, not just the returned page",
        })
    }
}

/// A Java-ish frame is `Class.method(...)`, optionally with `[inlined]`.
/// Native symbols such as `memcpy(libc.so.6)` and kernel frames have no
/// `Class.method` head and are not counted as resolved Java frames.
pub fn java_method_from_frame(frame: &str) -> Option<String> {
    let frame = frame.trim();
    if frame.is_empty() || frame.starts_with("[unknown]") || frame.starts_with("[kernel]") {
        return None;
    }
    let frame = frame.strip_suffix("[inlined]").unwrap_or(frame).trim();
    let open = frame.find('(')?;
    let head = &frame[..open];
    let (class_name, method_name) = head.rsplit_once('.')?;
    if class_name.is_empty() || method_name.is_empty() {
        return None;
    }
    if !method_name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$' | '<' | '>'))
    {
        return None;
    }
    // Reject obvious shared-library / module suffixes that contain a dot but
    // are not Java classes (for example `libc.so` in a native frame).
    if class_name.ends_with(".so") || class_name.ends_with(".dylib") {
        return None;
    }
    Some(format!("{class_name}.{method_name}"))
}

fn is_unknown_outlier_frame(frame: &str) -> bool {
    let frame = frame.trim();
    frame.is_empty() || frame.starts_with("[unknown]")
}

/// One persisted `uring_histograms` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UringHistogramRow {
    pub opcode: i64,
    pub bucket_us: i64,
    pub count: i64,
    pub async_worker_count: i64,
}

/// One persisted `uring_outliers` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UringOutlierRow {
    pub submit_ts_ns: i64,
    pub complete_ts_ns: i64,
    pub latency_ns: i64,
    pub opcode: i64,
    pub user_data: i64,
    pub submit_tid: i64,
    pub went_async_wq: bool,
    pub block_latency_ns: Option<i64>,
    pub submit_stack_text: Option<String>,
    /// Where the submission stack came from: `jvmti-entry` when a breakpoint
    /// capture replaced the FFM-unwound BPF stack, `bpf-ffm-unwind` for the
    /// normal path, `NULL` when no stack was available.
    pub submit_stack_source: Option<String>,
    pub res: i64,
}

/// Smallest power-of-two bucket upper bound (microseconds) for a latency.
///
/// This is the Rust mirror of `jprof_bucket_us()` in `uring.bpf.c`; keep the
/// two implementations in sync.
pub fn bucket_us_for_latency_ns(latency_ns: u64) -> u32 {
    let us = latency_ns / 1_000;
    if us <= 1 {
        return 1;
    }
    let mut bucket = 1u32;
    while i64::from(bucket) < i64::try_from(us).unwrap_or(i64::MAX)
        && i64::from(bucket) < MAX_BUCKET_US
    {
        bucket <<= 1;
    }
    bucket
}

/// Inclusive lower bound in microseconds for a bucket.
pub fn bucket_lower_us(bucket_us: i64) -> f64 {
    if bucket_us <= 1 {
        0.0
    } else {
        bucket_us as f64 / 2.0
    }
}

/// Insert aggregated histogram rows for a session.
pub fn insert_uring_histograms(
    conn: &mut Connection,
    session_id: &str,
    rows: &[UringHistogramRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .context("starting uring_histograms transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO uring_histograms
                     (session_id, opcode, bucket_us, count, async_worker_count)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .context("preparing uring_histograms insert")?;
        for row in rows {
            stmt.execute(params![
                session_id,
                row.opcode,
                row.bucket_us,
                row.count,
                row.async_worker_count,
            ])
            .with_context(|| {
                format!(
                    "inserting uring histogram opcode={} bucket_us={}",
                    row.opcode, row.bucket_us
                )
            })?;
        }
    }
    tx.commit().context("committing uring_histograms")?;
    Ok(())
}

/// Insert latency-gated outlier rows for a session.
pub fn insert_uring_outliers(
    conn: &mut Connection,
    session_id: &str,
    rows: &[UringOutlierRow],
) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .context("starting uring_outliers transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO uring_outliers
                     (session_id, submit_ts_ns, complete_ts_ns, latency_ns, opcode,
                      user_data, submit_tid, went_async_wq, block_latency_ns,
                      submit_stack_text, submit_stack_source, res)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .context("preparing uring_outliers insert")?;
        for row in rows {
            stmt.execute(params![
                session_id,
                row.submit_ts_ns,
                row.complete_ts_ns,
                row.latency_ns,
                row.opcode,
                row.user_data,
                row.submit_tid,
                i64::from(row.went_async_wq),
                row.block_latency_ns,
                row.submit_stack_text,
                row.submit_stack_source,
                row.res,
            ])
            .with_context(|| {
                format!(
                    "inserting uring outlier opcode={} latency_ns={}",
                    row.opcode, row.latency_ns
                )
            })?;
        }
    }
    tx.commit().context("committing uring_outliers")?;
    Ok(())
}

/// Load every histogram row for a session, ordered by bucket.
pub fn load_uring_histograms(
    conn: &Connection,
    session_id: &str,
) -> Result<Vec<UringHistogramRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT opcode, bucket_us, count, async_worker_count
             FROM uring_histograms WHERE session_id = ?1
             ORDER BY bucket_us ASC, opcode ASC, async_worker_count ASC",
        )
        .context("preparing uring_histograms query")?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok(UringHistogramRow {
                opcode: row.get(0)?,
                bucket_us: row.get(1)?,
                count: row.get(2)?,
                async_worker_count: row.get(3)?,
            })
        })
        .with_context(|| format!("querying uring_histograms for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading uring_histograms rows")?;
    Ok(rows)
}

/// Load the slowest `limit` outlier rows for a session.
pub fn load_uring_outliers(
    conn: &Connection,
    session_id: &str,
    limit: u32,
) -> Result<Vec<UringOutlierRow>> {
    load_uring_outliers_page(conn, session_id, limit, 0)
}

/// Load one page of the slowest outlier rows.  The SQL matches
/// `idx_uring_outliers_lat(session_id, latency_ns DESC, submit_ts_ns ASC)`, so
/// both the session filter and the ordering are served by the index.
pub fn load_uring_outliers_page(
    conn: &Connection,
    session_id: &str,
    limit: u32,
    offset: u32,
) -> Result<Vec<UringOutlierRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT submit_ts_ns, complete_ts_ns, latency_ns, opcode, user_data,
                    submit_tid, went_async_wq, block_latency_ns, submit_stack_text,
                    submit_stack_source, res
             FROM uring_outliers
             WHERE session_id = ?1
             ORDER BY latency_ns DESC, submit_ts_ns ASC
             LIMIT ?2 OFFSET ?3",
        )
        .context("preparing paged uring_outliers query")?;
    let rows = stmt
        .query_map(
            params![session_id, i64::from(limit), i64::from(offset)],
            |row| {
                Ok(UringOutlierRow {
                    submit_ts_ns: row.get(0)?,
                    complete_ts_ns: row.get(1)?,
                    latency_ns: row.get(2)?,
                    opcode: row.get(3)?,
                    user_data: row.get(4)?,
                    submit_tid: row.get(5)?,
                    went_async_wq: row.get::<_, i64>(6)? != 0,
                    block_latency_ns: row.get(7)?,
                    submit_stack_text: row.get(8)?,
                    submit_stack_source: row.get(9)?,
                    res: row.get(10)?,
                })
            },
        )
        .with_context(|| format!("querying uring_outliers page for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading paged uring_outliers rows")?;
    Ok(rows)
}

/// Aggregate every persisted outlier's submission stack for a session.
///
/// The scan is streaming (one row at a time) so a session with ~120k outlier
/// rows does not materialize the full stack text in memory.  The number of
/// emitted top frames is capped at [`MAX_OUTLIER_TOP_FRAMES`].
pub fn aggregate_uring_outlier_stacks(
    conn: &Connection,
    session_id: &str,
) -> Result<UringOutlierAggregate> {
    aggregate_uring_outlier_stacks_top(conn, session_id, MAX_OUTLIER_TOP_FRAMES)
}

/// Like [`aggregate_uring_outlier_stacks`], but returns at most
/// `top_frames_limit` resolved Java frames (the full-database scan is the same;
/// only the returned frame list is bounded).
pub fn aggregate_uring_outlier_stacks_top(
    conn: &Connection,
    session_id: &str,
    top_frames_limit: usize,
) -> Result<UringOutlierAggregate> {
    let mut stmt = conn
        .prepare(
            "SELECT submit_stack_text, block_latency_ns, submit_stack_source
             FROM uring_outliers WHERE session_id = ?1",
        )
        .context("preparing outlier stack aggregate query")?;
    let mut rows = stmt
        .query(params![session_id])
        .with_context(|| format!("scanning uring_outliers for {session_id}"))?;

    let mut aggregate = UringOutlierAggregate::default();
    let mut frames: std::collections::BTreeMap<String, UringOutlierFrameCount> =
        std::collections::BTreeMap::new();
    while let Some(row) = rows.next().context("reading outlier row")? {
        aggregate.total_outliers += 1;
        if row
            .get::<_, Option<i64>>(1)
            .context("reading block_latency_ns")?
            .is_none()
        {
            aggregate.null_block_latency_outliers += 1;
        }
        let stack: Option<String> = row.get(0).context("reading submit_stack_text")?;
        let source: Option<String> = row.get(2).context("reading submit_stack_source")?;
        let source_label = match source.filter(|source| !source.trim().is_empty()) {
            Some(source) => source,
            // Pre-METHOD_ENTER rows have no source column value.  Their text
            // was produced by the BPF unwind, but the database cannot prove it
            // here, so label it rather than silently claiming a provenance.
            None if stack.as_deref().is_some_and(|text| !text.trim().is_empty()) => {
                "unattributed".to_string()
            }
            None => "missing".to_string(),
        };
        *aggregate.stack_sources.entry(source_label).or_insert(0) += 1;
        let Some(stack) = stack.filter(|stack| !stack.trim().is_empty()) else {
            aggregate.unknown_outliers += 1;
            aggregate.stacks_without_text += 1;
            continue;
        };

        let mut has_java_frame = false;
        for frame in stack.split(';') {
            if is_unknown_outlier_frame(frame) {
                aggregate.unknown_frames += 1;
                continue;
            }
            let Some(method) = java_method_from_frame(frame) else {
                continue;
            };
            has_java_frame = true;
            aggregate.resolved_frames += 1;
            let entry = frames
                .entry(method.clone())
                .or_insert_with(|| UringOutlierFrameCount {
                    method,
                    example_frame: frame.trim().to_string(),
                    count: 0,
                });
            entry.count += 1;
        }
        if has_java_frame {
            aggregate.resolved_outliers += 1;
        } else {
            aggregate.unknown_outliers += 1;
        }
    }

    let mut frames: Vec<UringOutlierFrameCount> = frames.into_values().collect();
    frames.sort_by(|a, b| b.count.cmp(&a.count).then(a.method.cmp(&b.method)));
    frames.truncate(top_frames_limit);
    aggregate.top_frames = frames;
    Ok(aggregate)
}

/// Total completion count in a histogram.
pub fn histogram_total(rows: &[UringHistogramRow]) -> i64 {
    rows.iter()
        .filter(|row| row.count > 0)
        .map(|row| row.count)
        .fold(0i64, i64::saturating_add)
}

/// Sum of completions whose histogram dimension marks an io-wq worker.
pub fn async_wq_fallback_count(rows: &[UringHistogramRow]) -> i64 {
    rows.iter()
        .filter(|row| row.async_worker_count > 0 && row.count > 0)
        .map(|row| row.count)
        .fold(0i64, i64::saturating_add)
}

/// Compute an interpolated percentile in microseconds, or `None` without data.
pub fn percentile_us(rows: &[UringHistogramRow], pct: f64) -> Option<f64> {
    if !(0.0..=100.0).contains(&pct) || !pct.is_finite() {
        return None;
    }
    // Collapse the (opcode, async) dimension: percentiles are over all
    // completions, not per opcode.
    let mut by_bucket: std::collections::BTreeMap<i64, i64> = std::collections::BTreeMap::new();
    for row in rows {
        if row.count <= 0 {
            continue;
        }
        *by_bucket.entry(row.bucket_us.max(1)).or_insert(0) += row.count;
    }
    let total: i64 = by_bucket.values().copied().sum();
    if total <= 0 {
        return None;
    }

    let rank = (pct / 100.0 * total as f64).clamp(1.0, total as f64);
    let mut count_before = 0.0f64;
    for (bucket_us, count) in &by_bucket {
        let count = *count as f64;
        if rank <= count_before + count {
            let fraction = ((rank - count_before) / count).clamp(0.0, 1.0);
            let lower = bucket_lower_us(*bucket_us);
            let upper = *bucket_us as f64;
            return Some(lower + fraction * (upper - lower));
        }
        count_before += count;
    }
    by_bucket.keys().next_back().map(|bucket| *bucket as f64)
}

/// Upper bound of the highest populated bucket, in microseconds.
pub fn histogram_max_us(rows: &[UringHistogramRow]) -> Option<f64> {
    rows.iter()
        .filter(|row| row.count > 0)
        .map(|row| row.bucket_us.max(1) as f64)
        .reduce(f64::max)
}

/// Distinct opcodes present in a histogram (sorted, for diagnostics).
pub fn histogram_opcodes(rows: &[UringHistogramRow]) -> Vec<i64> {
    let mut opcodes: Vec<i64> = rows.iter().map(|row| row.opcode).collect();
    opcodes.sort_unstable();
    opcodes.dedup();
    opcodes
}

/// Validate a percentile argument (used by tool handlers).
pub fn validate_percentile(pct: f64) -> Result<()> {
    if !(0.0..=100.0).contains(&pct) || !pct.is_finite() {
        bail!("percentile {pct} is outside the allowed range 0..=100");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;

    #[test]
    fn bucket_is_smallest_power_of_two_upper_bound() {
        assert_eq!(bucket_us_for_latency_ns(0), 1);
        assert_eq!(bucket_us_for_latency_ns(999), 1);
        assert_eq!(bucket_us_for_latency_ns(1_000), 1);
        assert_eq!(bucket_us_for_latency_ns(1_001), 1);
        assert_eq!(bucket_us_for_latency_ns(2_000), 2);
        assert_eq!(bucket_us_for_latency_ns(3_999), 4);
        assert_eq!(bucket_us_for_latency_ns(4_000), 4);
        assert_eq!(bucket_us_for_latency_ns(4_001), 4);
        assert_eq!(bucket_us_for_latency_ns(8_001), 8);
        assert_eq!(bucket_us_for_latency_ns(1_000_000), 1024);
        // Clamped at 2^30 us.
        assert_eq!(bucket_us_for_latency_ns(u64::MAX / 2), MAX_BUCKET_US as u32);
    }

    #[test]
    fn same_bucket_percentile_is_exact_upper_bound() {
        let rows = vec![UringHistogramRow {
            opcode: 22,
            bucket_us: 64,
            count: 100,
            async_worker_count: 0,
        }];
        // ranks 1..100 map into [32, 64]; p50 -> 32 + 0.5*32 = 48.
        assert_eq!(percentile_us(&rows, 50.0), Some(48.0));
        assert_eq!(percentile_us(&rows, 0.0), Some(32.32));
        assert_eq!(percentile_us(&rows, 100.0), Some(64.0));
        assert_eq!(histogram_max_us(&rows), Some(64.0));
    }

    #[test]
    fn percentile_interpolates_across_buckets_and_collapses_opcodes() {
        let rows = vec![
            UringHistogramRow {
                opcode: 22,
                bucket_us: 8,
                count: 50,
                async_worker_count: 0,
            },
            UringHistogramRow {
                opcode: 22,
                bucket_us: 8,
                count: 10,
                async_worker_count: 1,
            },
            UringHistogramRow {
                opcode: 3,
                bucket_us: 1024,
                count: 40,
                async_worker_count: 1,
            },
        ];
        assert_eq!(histogram_total(&rows), 100);
        assert_eq!(async_wq_fallback_count(&rows), 50);
        // rank 50 falls at the top of bucket 8 (count_before=0, count=60):
        // fraction 50/60 -> 4 + 0.8333*4 = 7.3333.
        let p50 = percentile_us(&rows, 50.0).unwrap();
        assert!((p50 - 7.333_333).abs() < 1e-4, "p50={p50}");
        // p99 rank 99 -> bucket 1024, count_before 60, fraction 39/40 ->
        // 512 + 0.975*512 = 1011.2.
        let p99 = percentile_us(&rows, 99.0).unwrap();
        assert!((p99 - 1011.2).abs() < 1e-4, "p99={p99}");
        assert_eq!(histogram_max_us(&rows), Some(1024.0));
        assert_eq!(histogram_opcodes(&rows), vec![3, 22]);
    }

    #[test]
    fn empty_histogram_has_no_percentiles() {
        assert_eq!(percentile_us(&[], 50.0), None);
        assert_eq!(histogram_max_us(&[]), None);
        assert_eq!(histogram_total(&[]), 0);
        assert_eq!(async_wq_fallback_count(&[]), 0);
        assert!(validate_percentile(101.0).is_err());
    }

    #[test]
    fn histograms_and_outliers_round_trip_through_sqlite() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('s1', 1, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();

        insert_uring_histograms(
            &mut conn,
            "s1",
            &[
                UringHistogramRow {
                    opcode: 22,
                    bucket_us: 16,
                    count: 7,
                    async_worker_count: 0,
                },
                UringHistogramRow {
                    opcode: 3,
                    bucket_us: 1024,
                    count: 2,
                    async_worker_count: 1,
                },
            ],
        )
        .unwrap();
        insert_uring_outliers(
            &mut conn,
            "s1",
            &[UringOutlierRow {
                submit_ts_ns: 100,
                complete_ts_ns: 900,
                latency_ns: 800,
                opcode: 3,
                user_data: 42,
                submit_tid: 7,
                went_async_wq: true,
                block_latency_ns: Some(700),
                submit_stack_text: Some("libc.so.6;bench".into()),
                submit_stack_source: None,
                res: 0,
            }],
        )
        .unwrap();

        let hist = load_uring_histograms(&conn, "s1").unwrap();
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].bucket_us, 16);
        let outliers = load_uring_outliers(&conn, "s1", 10).unwrap();
        assert_eq!(outliers.len(), 1);
        assert!(outliers[0].went_async_wq);
        assert_eq!(outliers[0].block_latency_ns, Some(700));
        assert_eq!(
            outliers[0].submit_stack_text.as_deref(),
            Some("libc.so.6;bench")
        );

        // The SQL index / ordering must put the slowest first.
        insert_uring_outliers(
            &mut conn,
            "s1",
            &[UringOutlierRow {
                latency_ns: 90_000,
                ..outliers[0].clone()
            }],
        )
        .unwrap();
        let ordered = load_uring_outliers(&conn, "s1", 10).unwrap();
        assert_eq!(ordered[0].latency_ns, 90_000);

        let limited = load_uring_outliers(&conn, "s1", 1).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].latency_ns, 90_000);
    }

    #[test]
    fn outlier_stack_aggregate_counts_resolved_and_unknown_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('s1', 1, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();
        let row = |stack: Option<&str>, block_latency_ns: Option<i64>| UringOutlierRow {
            submit_ts_ns: 1,
            complete_ts_ns: 2,
            latency_ns: 1_000,
            opcode: 4,
            user_data: 0,
            submit_tid: 1,
            went_async_wq: false,
            block_latency_ns,
            submit_stack_text: stack.map(str::to_string),
            submit_stack_source: None,
            res: 0,
        };
        insert_uring_outliers(
            &mut conn,
            "s1",
            &[
                row(
                    Some(
                        "[unknown]@0x1;com.acme.Bench.run(Bench.java:10);\
                         com.acme.JUring.submit(JUring.java:2499)",
                    ),
                    Some(900),
                ),
                row(Some("[unknown]@0x2;[unknown]@0x3"), None),
                row(None, None),
                row(Some("libc.so.6;entry_SYSCALL_64"), Some(500)),
            ],
        )
        .unwrap();

        let aggregate = aggregate_uring_outlier_stacks(&conn, "s1").unwrap();
        assert_eq!(aggregate.total_outliers, 4);
        assert_eq!(aggregate.resolved_outliers, 1);
        assert_eq!(aggregate.unknown_outliers, 3);
        assert_eq!(aggregate.resolved_pct(), 25.0);
        assert_eq!(aggregate.resolved_frames, 2);
        assert_eq!(aggregate.unknown_frames, 3);
        assert_eq!(aggregate.frame_resolved_pct(), 40.0);
        assert_eq!(aggregate.stacks_without_text, 1);
        assert_eq!(aggregate.null_block_latency_outliers, 2);
        assert_eq!(aggregate.outliers_with_block_latency(), 2);
        assert_eq!(aggregate.top_frames.len(), 2);
        assert_eq!(aggregate.top_frames[0].method, "com.acme.Bench.run");
        assert_eq!(aggregate.top_frames[0].count, 1);
        assert_eq!(
            aggregate.top_frames[0].example_frame,
            "com.acme.Bench.run(Bench.java:10)"
        );
        // Rows written before the source column existed are labelled
        // unattributed rather than silently claimed as BPF-derived.
        assert_eq!(aggregate.stack_sources.get("missing"), Some(&1));
        assert_eq!(aggregate.stack_sources.get("unattributed"), Some(&3));
        let json = aggregate.to_json();
        assert_eq!(json["resolved_pct"], 25.0);
        assert_eq!(json["top_frames"][1]["method"], "com.acme.JUring.submit");
        assert_eq!(json["null_block_latency_outliers"], 2);
        assert_eq!(json["submit_stack_sources"]["missing"], 1);
        assert_eq!(json["jvmti_entry_outliers"], 0);
    }

    #[test]
    fn outlier_aggregate_exposes_submit_stack_sources() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('s1', 1, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();
        let row = |source: Option<&str>, stack: Option<&str>| UringOutlierRow {
            submit_ts_ns: 1,
            complete_ts_ns: 2,
            latency_ns: 1_000,
            opcode: 4,
            user_data: 0,
            submit_tid: 1,
            went_async_wq: false,
            block_latency_ns: None,
            submit_stack_text: stack.map(str::to_string),
            submit_stack_source: source.map(str::to_string),
            res: 0,
        };
        insert_uring_outliers(
            &mut conn,
            "s1",
            &[
                row(
                    Some("jvmti-entry"),
                    Some("com.acme.Bench.run(Bench.java:10);com.acme.JUring.submit(JUring.java:1)"),
                ),
                row(
                    Some("jvmti-entry"),
                    Some("com.acme.Bench.run(Bench.java:11)"),
                ),
                row(
                    Some("bpf-ffm-unwind"),
                    Some("[unknown]@0x1;com.acme.Bench.run(Bench.java:12)"),
                ),
                row(None, None),
            ],
        )
        .unwrap();

        let aggregate = aggregate_uring_outlier_stacks(&conn, "s1").unwrap();
        assert_eq!(aggregate.total_outliers, 4);
        assert_eq!(aggregate.stack_sources.get("jvmti-entry"), Some(&2));
        assert_eq!(aggregate.stack_sources.get("bpf-ffm-unwind"), Some(&1));
        assert_eq!(aggregate.stack_sources.get("missing"), Some(&1));
        let json = aggregate.to_json();
        assert_eq!(json["jvmti_entry_outliers"], 2);
        assert_eq!(json["jvmti_entry_pct"], 50.0);
        assert_eq!(json["submit_stack_sources"]["jvmti-entry"], 2);
        assert_eq!(json["resolved_frames"], 4);
        assert_eq!(json["unknown_frames"], 1);
    }

    #[test]
    fn outlier_aggregate_empty_session_is_a_zero_fallback() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('empty', 1, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();
        let aggregate = aggregate_uring_outlier_stacks(&conn, "empty").unwrap();
        assert_eq!(aggregate.total_outliers, 0);
        assert_eq!(aggregate.resolved_pct(), 0.0);
        assert!(aggregate.top_frames.is_empty());
        let json = aggregate.to_json();
        assert_eq!(json["resolved_pct"], 0.0);
        assert_eq!(json["top_frames"], serde_json::json!([]));
    }

    #[test]
    fn outlier_paging_uses_the_latency_index_and_offsets_rows() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO sessions (id, pid, label, start_mono_ns, start_wall_iso, config_json, dropped_events)
             VALUES ('s1', 1, NULL, 0, 'now', '{}', 0)",
            [],
        )
        .unwrap();
        let rows: Vec<UringOutlierRow> = (1..=5)
            .map(|index| UringOutlierRow {
                submit_ts_ns: index,
                complete_ts_ns: index + 1,
                latency_ns: index * 100,
                opcode: 4,
                user_data: index,
                submit_tid: 1,
                went_async_wq: false,
                block_latency_ns: None,
                submit_stack_text: Some(format!("com.acme.Bench.run(Bench.java:{index})")),
                submit_stack_source: None,
                res: 0,
            })
            .collect();
        insert_uring_outliers(&mut conn, "s1", &rows).unwrap();

        let first = load_uring_outliers_page(&conn, "s1", 2, 0).unwrap();
        assert_eq!(
            first.iter().map(|row| row.latency_ns).collect::<Vec<_>>(),
            vec![500, 400]
        );
        let second = load_uring_outliers_page(&conn, "s1", 2, 2).unwrap();
        assert_eq!(
            second.iter().map(|row| row.latency_ns).collect::<Vec<_>>(),
            vec![300, 200]
        );
        let last = load_uring_outliers_page(&conn, "s1", 2, 4).unwrap();
        assert_eq!(last.len(), 1);
        assert_eq!(last[0].latency_ns, 100);
        assert!(load_uring_outliers_page(&conn, "s1", 2, 10)
            .unwrap()
            .is_empty());

        let mut stmt = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT submit_ts_ns FROM uring_outliers WHERE session_id = 's1'
                 ORDER BY latency_ns DESC, submit_ts_ns ASC LIMIT 10 OFFSET 0",
            )
            .unwrap();
        let plan = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
            .join("\n");
        assert!(
            plan.contains("idx_uring_outliers_lat"),
            "outlier paging must use the latency index, plan was:\n{plan}"
        );
        assert!(
            !plan.contains("TEMP B-TREE"),
            "index should satisfy the full ORDER BY, plan was:\n{plan}"
        );
    }

    #[test]
    fn java_frame_detection_skips_native_and_unknown_symbols() {
        assert_eq!(
            java_method_from_frame("pkg.Outer.helper(Outer.java:42)[inlined]").as_deref(),
            Some("pkg.Outer.helper")
        );
        assert_eq!(
            java_method_from_frame(
                "java.lang.invoke.LambdaForm$MH.0x1.invokeExact_MT(LambdaForm$MH)[inlined]"
            )
            .as_deref(),
            Some("java.lang.invoke.LambdaForm$MH.0x1.invokeExact_MT")
        );
        assert_eq!(java_method_from_frame("[unknown]@0x7f"), None);
        assert_eq!(java_method_from_frame("[kernel]@0xffff"), None);
        assert_eq!(java_method_from_frame("libc.so.6"), None);
        assert_eq!(java_method_from_frame("memcpy(libc.so.6)"), None);
        assert_eq!(
            java_method_from_frame("entry_SYSCALL_64_after_hwframe"),
            None
        );
    }
}
