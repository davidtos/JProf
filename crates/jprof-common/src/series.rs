//! Generic numeric time series from out-of-process collectors.
//!
//! A collector (for example `jprof sample`) polls counters it understands — a
//! ring's head/tail, a DPDK port's queue depth, any `u64` at a known offset in
//! a mapped file — and pushes them here as `(name, group, ts, value)` samples.
//! The core never interprets the names or the workload: ring occupancy and a
//! NIC counter are the same shape, so no domain logic leaks into the daemon.
//!
//! Samples are stored raw (bounded per session) and aggregated on read.  This
//! keeps the write path trivial and lets `get_series` choose its own bucket
//! width; it also means the stored values are exactly what the collector saw.

use std::collections::BTreeSet;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Maximum samples accepted in one `ingest_series` call.
pub const MAX_SERIES_SAMPLES_PER_CALL: usize = 4096;
/// Maximum distinct series names a single session may hold.
pub const MAX_SERIES_NAMES_PER_SESSION: usize = 64;
/// Maximum stored samples per session; the oldest are evicted first.
pub const MAX_SERIES_ROWS_PER_SESSION: i64 = 500_000;
pub const MAX_SERIES_NAME_LEN: usize = 64;
pub const MAX_SERIES_GROUP_LEN: usize = 128;
pub const DEFAULT_SERIES_LIMIT: usize = 20;
pub const MAX_SERIES_LIMIT: usize = 100;
pub const MAX_SERIES_GROUPS: usize = 16;
pub const MAX_SERIES_BUCKETS: usize = 256;
pub const MAX_SERIES_BUCKET_MS: u64 = 60_000;

/// One collector sample: a numeric value at a monotonic timestamp.
#[derive(Debug, Clone, Deserialize)]
pub struct SeriesSample {
    pub name: String,
    /// Optional grouping key (ring name, port/queue, pid, ...).
    #[serde(default)]
    pub group: Option<String>,
    pub ts_mono_ns: i64,
    pub value: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeriesIngest {
    pub inserted: usize,
    /// Rows dropped from the front of the session to stay under the cap.
    pub evicted: i64,
    pub total_rows: i64,
}

/// Persist collector samples for one session.
///
/// Validates names/lengths/values up front and keeps the per-session name and
/// row counts bounded; eviction drops the oldest samples rather than rejecting
/// new ones, and the count is always reported so a gap is visible.
pub fn insert_series(
    conn: &mut Connection,
    session_id: &str,
    source: &str,
    samples: &[SeriesSample],
) -> Result<SeriesIngest> {
    insert_series_capped(
        conn,
        session_id,
        source,
        samples,
        MAX_SERIES_ROWS_PER_SESSION,
    )
}

fn insert_series_capped(
    conn: &mut Connection,
    session_id: &str,
    source: &str,
    samples: &[SeriesSample],
    row_cap: i64,
) -> Result<SeriesIngest> {
    if samples.is_empty() {
        return Ok(SeriesIngest {
            inserted: 0,
            evicted: 0,
            total_rows: count_rows(conn, session_id)?,
        });
    }
    if samples.len() > MAX_SERIES_SAMPLES_PER_CALL {
        bail!(
            "series ingest accepts at most {MAX_SERIES_SAMPLES_PER_CALL} samples per call, got {}",
            samples.len()
        );
    }
    if source.trim().is_empty() || source.len() > MAX_SERIES_NAME_LEN {
        bail!("series source must be 1..={MAX_SERIES_NAME_LEN} characters");
    }
    let mut incoming_names: BTreeSet<&str> = BTreeSet::new();
    for sample in samples {
        if sample.name.trim().is_empty() || sample.name.len() > MAX_SERIES_NAME_LEN {
            bail!(
                "series name {:?} must be 1..={MAX_SERIES_NAME_LEN} characters",
                sample.name
            );
        }
        if let Some(group) = &sample.group {
            if group.len() > MAX_SERIES_GROUP_LEN {
                bail!(
                    "series group {:?} is longer than {MAX_SERIES_GROUP_LEN} characters",
                    group
                );
            }
        }
        if sample.ts_mono_ns <= 0 {
            bail!(
                "series {} has a non-positive timestamp {}",
                sample.name,
                sample.ts_mono_ns
            );
        }
        if !sample.value.is_finite() {
            bail!("series {} has a non-finite value", sample.name);
        }
        incoming_names.insert(sample.name.as_str());
    }
    if incoming_names.len() > MAX_SERIES_NAMES_PER_SESSION {
        bail!(
            "series ingest carries {} series names, at most {MAX_SERIES_NAMES_PER_SESSION} are allowed",
            incoming_names.len()
        );
    }

    let mut existing: BTreeSet<String> = BTreeSet::new();
    {
        let mut stmt =
            conn.prepare("SELECT DISTINCT name FROM session_series WHERE session_id = ?1")?;
        let rows = stmt.query_map(params![session_id], |row| row.get::<_, String>(0))?;
        for row in rows {
            existing.insert(row?);
        }
    }
    let mut all_names = existing;
    all_names.extend(incoming_names.iter().map(|name| name.to_string()));
    if all_names.len() > MAX_SERIES_NAMES_PER_SESSION {
        bail!(
            "session would hold {} series names; the cap is {MAX_SERIES_NAMES_PER_SESSION}. \
             Reuse names or start a new session",
            all_names.len()
        );
    }

    let tx = conn
        .transaction()
        .context("starting series ingest transaction")?;
    let total_before = count_rows(&tx, session_id)?;
    let incoming = samples.len() as i64;
    // Keep the newest `row_cap` samples across (existing rows + this batch).
    let batch_keep = incoming.min(row_cap).max(0);
    let existing_keep = row_cap - batch_keep;
    let delete_existing = (total_before - existing_keep).max(0);
    if delete_existing > 0 {
        tx.execute(
            "DELETE FROM session_series WHERE rowid IN (
                 SELECT rowid FROM session_series
                 WHERE session_id = ?1
                 ORDER BY ts_mono_ns ASC
                 LIMIT ?2
             )",
            params![session_id, delete_existing],
        )
        .context("evicting the oldest series samples")?;
    }
    let kept = &samples[(incoming - batch_keep) as usize..];
    {
        let mut stmt = tx.prepare(
            "INSERT INTO session_series (session_id, source, name, group_key, ts_mono_ns, value)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for sample in kept {
            stmt.execute(params![
                session_id,
                source,
                sample.name,
                sample.group.as_deref().unwrap_or(""),
                sample.ts_mono_ns,
                sample.value,
            ])
            .with_context(|| format!("inserting series sample {}", sample.name))?;
        }
    }
    tx.commit().context("committing series ingest")?;
    Ok(SeriesIngest {
        inserted: kept.len(),
        evicted: delete_existing + (incoming - batch_keep),
        total_rows: count_rows(conn, session_id)?,
    })
}

fn count_rows(conn: &Connection, session_id: &str) -> Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM session_series WHERE session_id = ?1",
        params![session_id],
        |row| row.get(0),
    )
    .with_context(|| format!("counting series samples for {session_id}"))
}

/// Read back collector series as bounded per-series/per-group statistics.
///
/// `bucket_ms` adds a bounded curve per group; buckets coalesce by doubling
/// the width when a group has more than [`MAX_SERIES_BUCKETS`] of them.  Names,
/// groups and buckets are capped and every cut is echoed as a `*_truncated`
/// flag so a missing row is never mistaken for a zero.
pub fn series_summary(
    conn: &Connection,
    session_id: &str,
    name: Option<&str>,
    bucket_ms: Option<u64>,
    limit: usize,
) -> Result<Value> {
    if limit == 0 || limit > MAX_SERIES_LIMIT {
        bail!("limit must be between 1 and {MAX_SERIES_LIMIT}");
    }
    if let Some(bucket_ms) = bucket_ms {
        if bucket_ms == 0 || bucket_ms > MAX_SERIES_BUCKET_MS {
            bail!("bucket_ms must be between 1 and {MAX_SERIES_BUCKET_MS}");
        }
    }
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("checking session {session_id}"))?;
    if exists.is_none() {
        bail!("session {session_id} does not exist");
    }

    let total: i64 = count_rows(conn, session_id)?;
    if total == 0 {
        return Ok(json!({
            "session_id": session_id,
            "available": false,
            "reason": "no collector series for this session; run `jprof sample --spec <file> --session <id>` against a live capture",
            "row_count": 0,
            "series": [],
        }));
    }

    let mut names: Vec<String> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT name FROM session_series WHERE session_id = ?1
             GROUP BY name ORDER BY name ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![session_id, limit as i64], |row| {
            row.get::<_, String>(0)
        })?;
        for row in rows {
            names.push(row?);
        }
    }
    let names_truncated = {
        let distinct: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT name) FROM session_series WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        )?;
        distinct > names.len() as i64
    };
    if let Some(requested) = name {
        names.retain(|name| name == requested);
    }

    let mut series = Vec::with_capacity(names.len());
    for series_name in names {
        let samples: i64 = conn.query_row(
            "SELECT COUNT(*) FROM session_series WHERE session_id = ?1 AND name = ?2",
            params![session_id, series_name],
            |row| row.get(0),
        )?;
        let mut groups: Vec<Value> = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT group_key, COUNT(*), MIN(value), MAX(value), AVG(value),
                        MIN(ts_mono_ns), MAX(ts_mono_ns)
                 FROM session_series WHERE session_id = ?1 AND name = ?2
                 GROUP BY group_key ORDER BY COUNT(*) DESC, group_key ASC LIMIT ?3",
            )?;
            let rows = stmt.query_map(
                params![session_id, series_name, MAX_SERIES_GROUPS as i64],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, f64>(2)?,
                        row.get::<_, f64>(3)?,
                        row.get::<_, f64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )?;
            for row in rows {
                let (group_key, count, min, max, mean, first_ts, last_ts) = row?;
                let last: f64 = conn.query_row(
                    "SELECT value FROM session_series
                     WHERE session_id = ?1 AND name = ?2 AND group_key = ?3
                     ORDER BY ts_mono_ns DESC LIMIT 1",
                    params![session_id, series_name, group_key],
                    |row| row.get(0),
                )?;
                let mut group = json!({
                    "group": if group_key.is_empty() { Value::Null } else { json!(group_key) },
                    "samples": count,
                    "min": round6(min),
                    "max": round6(max),
                    "mean": round6(mean),
                    "last": round6(last),
                    "p50": percentile(conn, session_id, &series_name, &group_key, count, 0.50)?
                        .map(round6),
                    "p95": percentile(conn, session_id, &series_name, &group_key, count, 0.95)?
                        .map(round6),
                    "p99": percentile(conn, session_id, &series_name, &group_key, count, 0.99)?
                        .map(round6),
                    "first_ts_ns": first_ts,
                    "last_ts_ns": last_ts,
                });
                if let Some(bucket_ms) = bucket_ms {
                    group["buckets"] =
                        buckets(conn, session_id, &series_name, &group_key, bucket_ms)?;
                }
                groups.push(group);
            }
        }
        let total_groups: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT group_key) FROM session_series
             WHERE session_id = ?1 AND name = ?2",
            params![session_id, series_name],
            |row| row.get(0),
        )?;
        let groups_truncated = total_groups > groups.len() as i64;
        series.push(json!({
            "name": series_name,
            "samples": samples,
            "groups_total": total_groups,
            "groups_truncated": groups_truncated,
            "groups": groups,
        }));
    }

    Ok(json!({
        "session_id": session_id,
        "available": true,
        "row_count": total,
        "names_truncated": names_truncated,
        "series": series,
        "note": "external collector series: `last` is the newest sample, buckets are sparse and \
                 coalesce by doubling when a group exceeds the bucket cap. Values are exactly what \
                 the collector sampled; they are not interpolated.",
    }))
}

/// Nearest-rank percentile over the stored raw samples.
///
/// Rank is `ceil(p * n) - 1` clamped to `[0, n-1]`, so `p=0.5` on ten values
/// returns the fifth smallest and `p=0.99` returns the largest.  Percentiles
/// are computed from the samples themselves (never interpolated), which is why
/// the ingest path keeps raw values instead of pre-bucketed sums.
fn percentile(
    conn: &Connection,
    session_id: &str,
    name: &str,
    group_key: &str,
    count: i64,
    p: f64,
) -> Result<Option<f64>> {
    if count <= 0 {
        return Ok(None);
    }
    let rank = ((p * count as f64).ceil() as i64).clamp(1, count) - 1;
    conn.query_row(
        "SELECT value FROM session_series
         WHERE session_id = ?1 AND name = ?2 AND group_key = ?3
         ORDER BY value ASC LIMIT 1 OFFSET ?4",
        params![session_id, name, group_key, rank],
        |row| row.get(0),
    )
    .optional()
    .with_context(|| format!("computing p{} for series {name}", (p * 100.0) as u32))
}

fn buckets(
    conn: &Connection,
    session_id: &str,
    name: &str,
    group_key: &str,
    bucket_ms: u64,
) -> Result<Value> {
    let mut width_ms = bucket_ms;
    for _ in 0..8 {
        let width_ns = width_ms.saturating_mul(1_000_000).max(1) as i64;
        let mut stmt = conn.prepare(
            "SELECT (ts_mono_ns / ?4) * ?4 AS bucket_start,
                    COUNT(*), MIN(value), MAX(value), AVG(value)
             FROM session_series
             WHERE session_id = ?1 AND name = ?2 AND group_key = ?3
             GROUP BY bucket_start ORDER BY bucket_start ASC",
        )?;
        let rows = stmt.query_map(params![session_id, name, group_key, width_ns], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, f64>(4)?,
            ))
        })?;
        let mut buckets = Vec::new();
        for row in rows {
            let (ts_ns, count, min, max, mean) = row?;
            buckets.push(json!({
                "ts_ns": ts_ns,
                "count": count,
                "min": round6(min),
                "max": round6(max),
                "mean": round6(mean),
            }));
        }
        if buckets.len() <= MAX_SERIES_BUCKETS {
            return Ok(json!({
                "bucket_ms": width_ms,
                "coalesced": width_ms != bucket_ms,
                "buckets": buckets,
            }));
        }
        width_ms = width_ms.saturating_mul(2);
    }
    Ok(json!({
        "bucket_ms": width_ms,
        "coalesced": true,
        "buckets": [],
        "truncated": true,
    }))
}

fn round6(value: f64) -> f64 {
    (value * 1_000_000.0).round() / 1_000_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
    use crate::session::{create_session, finish_session};

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    fn db() -> (Connection, String) {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let session = create_session(
            &mut conn,
            1,
            Some("series"),
            &json!({"command": "test"}),
            &env(),
        )
        .unwrap();
        finish_session(&conn, &session.id, 10, 0).unwrap();
        (conn, session.id)
    }

    fn sample(name: &str, group: Option<&str>, ts: i64, value: f64) -> SeriesSample {
        SeriesSample {
            name: name.into(),
            group: group.map(ToOwned::to_owned),
            ts_mono_ns: ts,
            value,
        }
    }

    #[test]
    fn ingest_reports_and_aggregates_samples() {
        let (mut conn, session) = db();
        // 2 ms apart with 1 ms buckets: one sample per bucket.
        let samples: Vec<SeriesSample> = (0..10)
            .map(|index| {
                sample(
                    "occupancy",
                    Some("ring"),
                    1_000_000 + index * 2_000_000,
                    index as f64,
                )
            })
            .collect();
        let outcome = insert_series(&mut conn, &session, "spsc", &samples).unwrap();
        assert_eq!(outcome.inserted, 10);
        assert_eq!(outcome.evicted, 0);
        assert_eq!(outcome.total_rows, 10);

        let summary = series_summary(&conn, &session, None, Some(1), 20).unwrap();
        assert_eq!(summary["available"], true);
        assert_eq!(summary["row_count"], 10);
        assert_eq!(summary["series"][0]["name"], "occupancy");
        let group = &summary["series"][0]["groups"][0];
        assert_eq!(group["group"], "ring");
        assert_eq!(group["samples"], 10);
        assert_eq!(group["min"], 0.0);
        assert_eq!(group["max"], 9.0);
        assert_eq!(group["last"], 9.0);
        // Nearest rank on 0..=9: p50 -> 4, p95/p99 -> 9.
        assert_eq!(group["p50"], 4.0);
        assert_eq!(group["p95"], 9.0);
        assert_eq!(group["p99"], 9.0);
        let buckets = group["buckets"]["buckets"].as_array().unwrap();
        assert_eq!(buckets.len(), 10);
        assert_eq!(buckets[9]["mean"], 9.0);
    }

    #[test]
    fn ingest_rejects_bad_samples_without_partial_writes() {
        let (mut conn, session) = db();
        let bad = vec![sample("ok", None, 1_000, 1.0), sample("bad", None, 0, 1.0)];
        let err = insert_series(&mut conn, &session, "src", &bad).unwrap_err();
        assert!(err.to_string().contains("non-positive timestamp"));
        assert_eq!(count_rows(&conn, &session).unwrap(), 0);

        let nan = vec![sample("nan", None, 1_000, f64::NAN)];
        assert!(insert_series(&mut conn, &session, "src", &nan).is_err());
    }

    #[test]
    fn eviction_keeps_the_newest_samples() {
        let (mut conn, session) = db();
        let batch: Vec<SeriesSample> = (0..10)
            .map(|index| sample("gauge", None, 1_000 + index as i64, index as f64))
            .collect();
        // A deliberately small cap exercises the eviction path without
        // inserting half a million rows.
        let outcome = insert_series_capped(&mut conn, &session, "fill", &batch, 6).unwrap();
        // Only the newest six of the ten are kept; four never reach storage.
        assert_eq!(outcome.inserted, 6);
        assert_eq!(outcome.evicted, 4);
        assert_eq!(outcome.total_rows, 6);
        let summary = series_summary(&conn, &session, Some("gauge"), None, 20).unwrap();
        let group = &summary["series"][0]["groups"][0];
        // The oldest four (values 0..=3) were dropped; the newest is retained.
        assert_eq!(group["min"], 4.0);
        assert_eq!(group["last"], 9.0);
    }

    #[test]
    fn empty_session_reports_a_concrete_reason() {
        let (conn, session) = db();
        let summary = series_summary(&conn, &session, None, None, 20).unwrap();
        assert_eq!(summary["available"], false);
        assert!(summary["reason"].as_str().unwrap().contains("jprof sample"));
        assert!(series_summary(&conn, "missing", None, None, 20).is_err());
        assert!(series_summary(&conn, &session, None, Some(0), 20).is_err());
    }
}
