//! Direct, read-only access to every persisted session data set.
//!
//! These functions back the MCP session-inspection tools (`list_sessions`,
//! `get_session_details`, `get_pmu`, `get_jfr`, `get_handoffs`, `get_psi`,
//! `get_methods`, `get_outlier_stacks`).  They only read the existing
//! `sessions`, `env_snapshot`, `folded_stacks`, `psi_samples`, `pmu_windows`,
//! `thread_cpu`, `handoff_latency`, `uring_histograms`, `uring_outliers`,
//! `c2c_hotspots` and `methods` tables; nothing here writes and nothing here
//! invents data.
//!
//! Every result is bounded.  Full rows are only returned by tools with an
//! explicit `limit`/`offset`; aggregate views scan the full table but return a
//! bounded summary, and the exact bound is echoed in the response.

use anyhow::{bail, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use jprof_common::{
    aggregate_uring_outlier_stacks, aggregate_uring_outlier_stacks_top, async_wq_fallback_count,
    count_custom_probe_pair_threads, handoff_percentile_ns, load_custom_probe_histograms,
    load_custom_probe_latency, load_custom_probe_outliers, load_custom_probe_pair_threads,
    load_custom_probe_stacks, load_custom_probes, load_env_snapshot, load_handoff_latency,
    load_session, load_session_metadata, load_thread_cpu, load_uring_histograms,
    thread_cpu_per_process, thread_cpu_totals, UringOutlierAggregate, CUSTOM_HIST_BUCKETS,
};

use crate::c2c::c2c_overview;
use crate::overview::{
    block_stitch_json, ensure_session, handoff_pair_json, jfr_overview, pmu_overview, psi_overview,
    target_pids_from_config, uring_note, uring_overview, KINDS,
};

/// Default / maximum page size for `list_sessions`.
pub const DEFAULT_SESSION_LIMIT: u32 = 50;
pub const MAX_SESSION_LIMIT: u32 = 200;
/// Shared hard bound for paging offsets.
pub const MAX_SESSION_OFFSET: u32 = 10_000_000;
/// Default / maximum rows for `get_handoffs`.
pub const DEFAULT_HANDOFF_LIMIT: u32 = 50;
pub const MAX_HANDOFF_LIMIT: u32 = 1_000;
/// Default / maximum rows for `get_psi`.
pub const DEFAULT_PSI_LIMIT: u32 = 500;
pub const MAX_PSI_LIMIT: u32 = 2_000;
/// Default / maximum rows for `get_methods`.
pub const DEFAULT_METHODS_LIMIT: u32 = 500;
pub const MAX_METHODS_LIMIT: u32 = 2_000;
/// Default / maximum top frames for `get_outlier_stacks`.
pub const DEFAULT_OUTLIER_STACK_LIMIT: u32 = 50;
pub const MAX_OUTLIER_STACK_LIMIT: u32 = 1_000;
/// Rows embedded in the one-call `get_session_details` response.
pub const DETAIL_PSI_SAMPLES: u32 = 60;
pub const DETAIL_HANDOFF_PAIRS: u32 = 20;
pub const DETAIL_C2C_HOTSPOTS: u32 = 5;
/// Default / maximum rows for `get_cpu_accounting`.
pub const DEFAULT_CPU_ACCOUNTING_LIMIT: u32 = jprof_common::DEFAULT_CPU_ACCOUNTING_LIMIT;
pub const MAX_CPU_ACCOUNTING_LIMIT: u32 = jprof_common::MAX_CPU_ACCOUNTING_LIMIT;
/// Default / maximum rows for `get_custom_probe_stacks`.
pub const DEFAULT_CUSTOM_STACK_LIMIT: u32 = 200;
pub const MAX_CUSTOM_STACK_LIMIT: u32 = 2_000;
/// Default / maximum rows for `get_custom_probe_outliers`.
pub const DEFAULT_CUSTOM_OUTLIER_LIMIT: u32 = 200;
pub const MAX_CUSTOM_OUTLIER_LIMIT: u32 = 2_000;

const OFFSET_ERROR: &str = "offset must be at most 10000000";
/// Thread slices embedded per syscall row in `get_syscalls` (largest total first).
const SYSCALL_THREADS_RETURNED: usize = 8;

fn validate_limit(limit: u32, max: u32) -> Result<()> {
    if limit == 0 || limit > max {
        bail!("limit must be between 1 and {max}");
    }
    Ok(())
}

fn validate_offset(offset: u32) -> Result<()> {
    if offset > MAX_SESSION_OFFSET {
        bail!("{OFFSET_ERROR}");
    }
    Ok(())
}

fn session_config_json(conn: &Connection, session_id: &str) -> Result<String> {
    let config_json: Option<String> = conn
        .query_row(
            "SELECT config_json FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()?;
    config_json.ok_or_else(|| anyhow::anyhow!("session {session_id} not found"))
}

fn config_value(config_json: &str) -> Value {
    serde_json::from_str(config_json).unwrap_or_else(|_| Value::String(config_json.to_string()))
}

fn bool_field(value: &Value, path: &[&str]) -> Option<bool> {
    let mut current = value;
    for key in path {
        current = current.get(*key)?;
    }
    current.as_bool()
}

fn count_query(conn: &Connection, sql: &str, session_id: &str) -> Result<i64> {
    Ok(conn.query_row(sql, params![session_id], |row| row.get(0))?)
}

/// Per-kind `folded_stacks` totals (every persisted row, not a pruned view).
fn folded_totals(conn: &Connection, session_id: &str) -> Result<Value> {
    let mut stmt = conn.prepare(
        "SELECT kind, COUNT(*), COALESCE(SUM(sample_count), 0), COALESCE(SUM(total_ns), 0)
         FROM folded_stacks WHERE session_id = ?1
         GROUP BY kind",
    )?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut kinds = serde_json::Map::new();
    for kind in KINDS {
        kinds.insert(
            kind.to_string(),
            json!({"rows": 0, "sample_count": 0, "total_ns": 0, "total_ms": 0.0}),
        );
    }
    let mut total_rows = 0i64;
    let mut total_sample_count = 0i64;
    let mut total_ns = 0i64;
    for (kind, rows, sample_count, ns) in rows {
        total_rows += rows;
        total_sample_count += sample_count;
        total_ns += ns;
        kinds.insert(
            kind,
            json!({
                "rows": rows,
                "sample_count": sample_count,
                "total_ns": ns,
                "total_ms": ns as f64 / 1_000_000.0,
            }),
        );
    }
    Ok(json!({
        "kinds": kinds,
        "total_rows": total_rows,
        "total_sample_count": total_sample_count,
        "total_ns": total_ns,
        "total_ms": total_ns as f64 / 1_000_000.0,
        "note": "totals cover every persisted folded_stacks row for this session; get_folded_stacks returns the pruned stack lines",
    }))
}

/// Latest `limit` PSI samples for one resource (or every resource), ordered
/// chronologically.  `limit` bounds the rows returned, not the history.
fn psi_samples(
    conn: &Connection,
    session_id: &str,
    resource: Option<&str>,
    limit: u32,
) -> Result<(Vec<Value>, i64)> {
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM psi_samples
         WHERE session_id = ?1 AND (?2 IS NULL OR resource = ?2)",
        params![session_id, resource],
        |row| row.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT resource, ts_mono_ns, some_avg10, full_avg10, some_total_us, full_total_us
         FROM psi_samples
         WHERE session_id = ?1 AND (?2 IS NULL OR resource = ?2)
         ORDER BY ts_mono_ns DESC, resource ASC
         LIMIT ?3",
    )?;
    let mut rows = stmt
        .query_map(params![session_id, resource, limit], |row| {
            Ok(json!({
                "resource": row.get::<_, String>(0)?,
                "ts_mono_ns": row.get::<_, i64>(1)?,
                "some_avg10": row.get::<_, f64>(2)?,
                "full_avg10": row.get::<_, Option<f64>>(3)?,
                "some_total_us": row.get::<_, i64>(4)?,
                "full_total_us": row.get::<_, Option<i64>>(5)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // The query selects the newest N; return them oldest-first so a client can
    // read the window as a time series without re-sorting.
    rows.reverse();
    Ok((rows, total))
}

fn filtered_psi_summary(
    conn: &Connection,
    session_id: &str,
    resource: Option<&str>,
) -> Result<Value> {
    let summary = psi_overview(conn, session_id)?;
    match resource {
        None => Ok(summary),
        Some(resource) => {
            let value = summary.get(resource).cloned().unwrap_or(Value::Null);
            Ok(json!({resource: value}))
        }
    }
}

/// Build the `get_psi` / details PSI section.
pub fn psi_section(
    conn: &Connection,
    session_id: &str,
    resource: Option<&str>,
    limit: u32,
) -> Result<Value> {
    validate_limit(limit, MAX_PSI_LIMIT)?;
    let (samples, total) = psi_samples(conn, session_id, resource, limit)?;
    Ok(json!({
        "session_id": session_id,
        "resource": resource.unwrap_or("all"),
        "limit": limit,
        "count": samples.len(),
        "total_samples": total,
        "truncated": total > samples.len() as i64,
        "order": "chronological ascending; the most recent `limit` samples are selected",
        "summary": filtered_psi_summary(conn, session_id, resource)?,
        "samples": samples,
    }))
}

/// Build the handoff-latency section shared by `get_handoffs` and details.
pub fn handoff_section(conn: &Connection, session_id: &str, limit: u32) -> Result<Value> {
    validate_limit(limit, MAX_HANDOFF_LIMIT)?;
    let (total_pairs, total_count, total_ns): (i64, i64, i64) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(count), 0), COALESCE(SUM(total_ns), 0)
         FROM handoff_latency WHERE session_id = ?1",
        params![session_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let rows = load_handoff_latency(conn, session_id, limit as usize)?;
    let pairs: Vec<Value> = rows.iter().map(handoff_pair_json).collect();
    Ok(json!({
        "session_id": session_id,
        "limit": limit,
        "count": pairs.len(),
        "total_pairs": total_pairs,
        "total_count": total_count,
        "total_ns": total_ns,
        "total_ms": total_ns as f64 / 1_000_000.0,
        "avg_ns": if total_count > 0 { total_ns as f64 / total_count as f64 } else { 0.0 },
        "truncated": total_pairs > pairs.len() as i64,
        "pairs": pairs,
        "ranking": "highest handoff count first, then summed latency",
        "percentile_estimation": "log2(ns) buckets: bucket i covers [2^i, 2^(i+1)); linear interpolation inside the bucket",
        "consumer_tgid_resolution": "resolved from /proc/<tid>/status at window drain; falls back to the tid if the task already exited",
        "note": if total_pairs == 0 {
            "no producer-to-consumer handoffs were captured for this session"
        } else {
            "pairs are aggregated by (producer, consumer) task ids; get_handoffs pages the highest-count pairs"
        },
    }))
}

/// Build the io_uring section shared by details: histogram summary, full-DB
/// outlier stack aggregate and block-stitch diagnostics (no raw outlier rows).
fn uring_section(conn: &Connection, session_id: &str) -> Result<Value> {
    let overview = uring_overview(conn, session_id)?;
    let aggregate = aggregate_uring_outlier_stacks(conn, session_id)?;
    // The histogram may be empty while config_json still records counters.
    let mut io_wq_fallback_count =
        async_wq_fallback_count(&load_uring_histograms(conn, session_id)?);
    if io_wq_fallback_count == 0 {
        io_wq_fallback_count =
            i64::try_from(overview.summary.async_wq_completions).unwrap_or(i64::MAX);
    }
    Ok(json!({
        "count": overview.count,
        "p50_us": overview.p50_us,
        "p95_us": overview.p95_us,
        "p99_us": overview.p99_us,
        "max_us": overview.max_us,
        "io_wq_fallback_count": io_wq_fallback_count,
        "histogram_buckets": overview.buckets,
        "histogram_opcodes": overview.opcodes,
        "outlier_count": aggregate.total_outliers,
        "outlier_stacks": aggregate.to_json(),
        "block_stitch": block_stitch_json(&overview.summary, &aggregate),
        "counters": {
            "uring_dropped_events": overview.uring_dropped_events,
            "uring_stack_failures": overview.uring_stack_failures,
            "uring_stack_lookup_missing": overview.uring_stack_lookup_missing,
            "page_cache_completions": overview.summary.page_cache_completions,
            "block_io_completions": overview.summary.block_io_completions,
            "async_wq_completions": overview.summary.async_wq_completions,
            "block_issues": overview.summary.block_issues,
            "block_completions": overview.summary.block_completions,
            "block_total_latency_ns": overview.summary.block_total_latency_ns,
            "unmatched_block_completions": overview.summary.unmatched_block_completions,
        },
        "note": uring_note(&overview),
        "percentile_estimation": "log2 buckets: smallest power of two >= latency_us; linear interpolation inside the bucket",
        "counters_location": "sessions.config_json.io_uring_summary",
        "raw_rows": "use get_uring_outliers(session_id, limit, offset) for individual latency-gated rows",
    }))
}

fn session_row_json(conn: &Connection, session_id: &str, now: i64) -> Result<Value> {
    let session = load_session(conn, session_id)?;
    let duration_ns = session
        .end_mono_ns
        .unwrap_or(now)
        .saturating_sub(session.start_mono_ns);
    Ok(json!({
        "id": session.id.clone(),
        "session_id": session.id,
        "pid": session.pid,
        "label": session.label,
        "start_mono_ns": session.start_mono_ns,
        "end_mono_ns": session.end_mono_ns,
        "start_wall_iso": session.start_wall_iso,
        "duration_ms": duration_ns as f64 / 1_000_000.0,
        "dropped_events": session.dropped_events,
    }))
}

/// `list_sessions`: bounded page of session rows plus compact data-presence
/// flags and per-kind folded-stack totals.
pub fn list_sessions(
    conn: &Connection,
    limit: u32,
    offset: u32,
    label: Option<&str>,
) -> Result<Value> {
    validate_limit(limit, MAX_SESSION_LIMIT)?;
    validate_offset(offset)?;
    let label = label.map(str::trim).filter(|label| !label.is_empty());
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sessions
         WHERE (?1 IS NULL OR (label IS NOT NULL AND instr(lower(label), lower(?1)) > 0))",
        params![label],
        |row| row.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT id, pid, label, start_mono_ns, end_mono_ns, start_wall_iso,
                config_json, dropped_events
         FROM sessions
         WHERE (?1 IS NULL OR (label IS NOT NULL AND instr(lower(label), lower(?1)) > 0))
         ORDER BY start_mono_ns DESC, id DESC
         LIMIT ?2 OFFSET ?3",
    )?;
    let rows = stmt
        .query_map(params![label, limit, offset], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let now = jprof_common::mono_now_ns();
    let mut sessions = Vec::with_capacity(rows.len());
    for (id, pid, label, start_mono_ns, end_mono_ns, start_wall_iso, config_json, dropped_events) in
        rows
    {
        let config = config_value(&config_json);
        let metadata = load_session_metadata(conn, &id)?;
        let pmu_rows = count_query(
            conn,
            "SELECT COUNT(*) FROM pmu_windows WHERE session_id = ?1",
            &id,
        )?;
        let c2c_rows = count_query(
            conn,
            "SELECT COUNT(*) FROM c2c_hotspots WHERE session_id = ?1",
            &id,
        )?;
        let cpu_rows = count_query(
            conn,
            "SELECT COUNT(*) FROM thread_cpu WHERE session_id = ?1",
            &id,
        )?;
        // `capture_window` always stores a jfr block (with enabled=false when
        // the sidecar was not requested); "present" means a JFR capture was
        // requested or produced data, not merely that the key exists.
        let jfr_present = bool_field(&config, &["jfr", "enabled"]).unwrap_or(false)
            || bool_field(&config, &["jfr", "available"]).unwrap_or(false);
        // c2c is only written when a capture was attempted (or attached).
        let c2c_present = config.get("c2c").is_some() || c2c_rows > 0;
        let duration_ns = end_mono_ns.unwrap_or(now).saturating_sub(start_mono_ns);
        sessions.push(json!({
            "id": id.clone(),
            "session_id": id,
            "pid": pid,
            "label": label,
            "start_mono_ns": start_mono_ns,
            "end_mono_ns": end_mono_ns,
            "start_wall_iso": start_wall_iso,
            "duration_ms": duration_ns as f64 / 1_000_000.0,
            "dropped_events": dropped_events,
            "target_pids": target_pids_from_config(&config_json, pid),
            "folded_stacks": folded_totals(conn, &id)?,
            "pmu_present": pmu_rows > 0,
            "pmu_available": bool_field(&config, &["pmu", "available"]),
            "jfr_present": jfr_present,
            "jfr_enabled": bool_field(&config, &["jfr", "enabled"]),
            "jfr_available": bool_field(&config, &["jfr", "available"]),
            "c2c_present": c2c_present,
            "c2c_available": bool_field(&config, &["c2c", "available"]),
            "c2c_hotspots": c2c_rows,
            "cpu_accounting_present": cpu_rows > 0,
            "cpu_accounting_available": bool_field(&config, &["cpu_accounting", "available"]),
            "cpu_accounting_threads": cpu_rows,
            // JMH @Param values and scores attached by the external profiler.
            "benchmark": metadata.get("jmh").cloned().unwrap_or(Value::Null),
            "instrumentation": jprof_common::instrumentation_status(&config),
            "metadata_keys": metadata.keys().cloned().collect::<Vec<_>>(),
        }));
    }

    let count = sessions.len() as i64;
    let next = u64::from(offset).saturating_add(count as u64);
    let next_offset = if next < total as u64 {
        Some(next)
    } else {
        None
    };
    Ok(json!({
        "sessions": sessions,
        "count": count,
        "limit": limit,
        "offset": offset,
        "total_sessions": total,
        "next_offset": next_offset,
        "label_filter": label,
        "order": "start_mono_ns DESC (newest first)",
        "bounded": true,
        "folded_kinds": KINDS,
    }))
}

/// `get_session_details`: one comprehensive but bounded JSON document.
pub fn session_details(conn: &Connection, session_id: &str) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let session = load_session(conn, session_id)?;
    let env = load_env_snapshot(conn, session_id)?;
    let config = config_value(&session.config_json);
    let target_pids = target_pids_from_config(&session.config_json, session.pid);

    let methods_count = count_query(
        conn,
        "SELECT COUNT(*) FROM methods WHERE session_id = ?1",
        session_id,
    )?;
    let psi = {
        let (samples, total) = psi_samples(conn, session_id, None, DETAIL_PSI_SAMPLES)?;
        json!({
            "samples_limit": DETAIL_PSI_SAMPLES,
            "count": samples.len(),
            "total_samples": total,
            "truncated": total > samples.len() as i64,
            "order": "chronological ascending; the most recent `samples_limit` samples are selected",
            "summary": psi_overview(conn, session_id)?,
            "samples": samples,
        })
    };

    Ok(json!({
        "session_id": session_id,
        "pid": session.pid,
        "label": session.label,
        "target_pids": target_pids,
        "session": session_row_json(conn, session_id, jprof_common::mono_now_ns())?,
        "config_json": config,
        "session_metadata": load_session_metadata(conn, session_id)?,
        "env_snapshot": {
            "kernel_release": env.kernel_release,
            "cpu_topology_json": env.cpu_topology_json,
            "block_devices_json": env.block_devices_json,
            "cgroup_limits_json": env.cgroup_limits_json,
            "jvm_flags_text": env.jvm_flags_text,
        },
        "folded_stacks": folded_totals(conn, session_id)?,
        "psi": psi,
        "pmu": pmu_overview(conn, session_id, &session.config_json)?,
        "cpu_accounting": cpu_accounting_summary(conn, session_id)?,
        "jfr": jfr_overview(&session.config_json),
        "handoffs": handoff_section(conn, session_id, DETAIL_HANDOFF_PAIRS)?,
        "custom_probes": custom_probe_list(conn, session_id)?,
        "io_uring": uring_section(conn, session_id)?,
        "c2c": c2c_overview(conn, session_id)?,
        "methods": {
            "count": methods_count,
            "note": "method definitions only; use get_methods(session_id, prefix, limit, offset) to page them",
        },
        "limits": {
            "psi_samples": DETAIL_PSI_SAMPLES,
            "handoff_pairs": DETAIL_HANDOFF_PAIRS,
            "c2c_hotspots": DETAIL_C2C_HOTSPOTS,
            "outlier_top_frames": jprof_common::MAX_OUTLIER_TOP_FRAMES,
            "custom_probes": jprof_common::MAX_CUSTOM_PROBES,
            "methods_returned": 0,
            "note": "config_json and env_snapshot are returned verbatim; use get_psi/get_handoffs/get_methods/get_uring_outliers for paged access",
        },
        "read_only": true,
    }))
}

/// `get_pmu`: the persisted `pmu_windows` row plus structured availability.
pub fn pmu(conn: &Connection, session_id: &str) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let config_json = session_config_json(conn, session_id)?;
    let mut value = pmu_overview(conn, session_id, &config_json)?;
    if let Value::Object(map) = &mut value {
        map.insert("session_id".to_string(), json!(session_id));
        map.insert("read_only".to_string(), json!(true));
    }
    Ok(value)
}

/// `get_jfr`: the persisted JFR summary (GC, safepoints, execution samples).
pub fn jfr(conn: &Connection, session_id: &str) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let config_json = session_config_json(conn, session_id)?;
    let mut value = jfr_overview(&config_json);
    if let Value::Object(map) = &mut value {
        map.insert("session_id".to_string(), json!(session_id));
        map.insert("read_only".to_string(), json!(true));
    }
    Ok(value)
}

/// `get_custom_probes`: declarative probe definitions and their capture counts.
pub fn custom_probe_list(conn: &Connection, session_id: &str) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let probes = load_custom_probes(conn, session_id)?;
    let pairs = load_custom_probe_latency(conn, session_id, None)?;
    let probe_values: Vec<Value> = probes
        .iter()
        .map(|probe| {
            let spec: Value = serde_json::from_str(&probe.spec_json)
                .unwrap_or_else(|_| Value::String(probe.spec_json.clone()));
            json!({
                "probe_id": probe.probe_id,
                "name": probe.name,
                "kind": probe.kind,
                "count": probe.count,
                "seen": probe.seen,
                "filtered": probe.filtered,
                "hist_count": probe.hist_count,
                "hist_sum": probe.hist_sum,
                "stack_rows": probe.stack_rows,
                "dropped_events": probe.dropped_events,
                "spec": spec,
            })
        })
        .collect();
    let pair_values: Vec<Value> = pairs
        .iter()
        .map(|pair| {
            json!({
                "pair_id": pair.pair_id,
                "pair_name": pair.pair_name,
                "count": pair.count,
                "total_ns": pair.total_ns,
                "max_ns": pair.max_ns,
                "avg_ns": if pair.count > 0 { pair.total_ns as f64 / pair.count as f64 } else { 0.0 },
                "p50_ns": handoff_percentile_ns(&pair.histogram, 50.0),
                "p99_ns": handoff_percentile_ns(&pair.histogram, 99.0),
                "orphan_ends": pair.orphan_ends,
                "overwrites": pair.overwrites,
                "dropped_events": pair.dropped_events,
            })
        })
        .collect();
    Ok(json!({
        "session_id": session_id,
        "count": probe_values.len(),
        "probes": probe_values,
        "pair_count": pair_values.len(),
        "pairs": pair_values,
        "note": if probes.is_empty() {
            "no declarative custom probes were configured for this session"
        } else {
            "count is the number of recorded events (after filters and sample_period); seen is the total event count before filters"
        },
    }))
}

/// `get_custom_probe_stacks`: bounded folded stacks for one or all probes.
pub fn custom_probe_stacks(
    conn: &Connection,
    session_id: &str,
    probe_id: Option<i64>,
    limit: u32,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    validate_limit(limit, MAX_CUSTOM_STACK_LIMIT)?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM custom_probe_stacks
         WHERE session_id = ?1 AND (?2 IS NULL OR probe_id = ?2)",
        params![session_id, probe_id],
        |row| row.get(0),
    )?;
    let rows = load_custom_probe_stacks(conn, session_id, probe_id, limit as usize)?;
    let values: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "probe_id": row.probe_id,
                "tid": row.tid,
                "tgid": row.tgid,
                "thread_name": row.thread_name,
                "stack_text": row.stack_text,
                "count": row.count,
                "last_ts_ns": row.last_ts_ns,
            })
        })
        .collect();
    Ok(json!({
        "session_id": session_id,
        "probe_id": probe_id,
        "limit": limit,
        "count": values.len(),
        "total_rows": total,
        "truncated": total > values.len() as i64,
        "stacks": values,
        "ranking": "highest event count first, then most recent timestamp",
    }))
}

/// `get_custom_probe_histograms`: log2 argument buckets for one or all probes.
pub fn custom_probe_histograms(
    conn: &Connection,
    session_id: &str,
    probe_id: Option<i64>,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let rows = load_custom_probe_histograms(conn, session_id, probe_id)?;
    let values: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "probe_id": row.probe_id,
                "arg_name": row.arg_name,
                "arg_index": row.arg_index,
                "bucket": row.bucket,
                "range": bucket_range(row.bucket),
                "count": row.count,
            })
        })
        .collect();
    Ok(json!({
        "session_id": session_id,
        "probe_id": probe_id,
        "buckets": CUSTOM_HIST_BUCKETS,
        "count": values.len(),
        "histograms": values,
        "note": "bucket i covers [2^i, 2^(i+1)) for unsigned values; 0 and 1 are bucket 0",
    }))
}

fn bucket_range(bucket: i64) -> Value {
    if !(0..CUSTOM_HIST_BUCKETS as i64).contains(&bucket) {
        return Value::Null;
    }
    let lower = if bucket == 0 { 0u64 } else { 1u64 << bucket };
    let upper = 1u64 << (bucket + 1);
    json!([lower, upper])
}

/// `get_custom_probe_latency`: per-pair exact histograms and percentiles.
pub fn custom_probe_latency(
    conn: &Connection,
    session_id: &str,
    pair_id: Option<i64>,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let rows = load_custom_probe_latency(conn, session_id, pair_id)?;
    let values: Vec<Value> = rows
        .iter()
        .map(|pair| {
            json!({
                "pair_id": pair.pair_id,
                "pair_name": pair.pair_name,
                "count": pair.count,
                "total_ns": pair.total_ns,
                "max_ns": pair.max_ns,
                "avg_ns": if pair.count > 0 { pair.total_ns as f64 / pair.count as f64 } else { 0.0 },
                "p50_ns": handoff_percentile_ns(&pair.histogram, 50.0),
                "p99_ns": handoff_percentile_ns(&pair.histogram, 99.0),
                "histogram": pair.histogram,
                "orphan_ends": pair.orphan_ends,
                "overwrites": pair.overwrites,
                "dropped_events": pair.dropped_events,
            })
        })
        .collect();
    Ok(json!({
        "session_id": session_id,
        "pair_id": pair_id,
        "count": values.len(),
        "pairs": values,
        "percentile_estimation": "log2(ns) buckets with linear interpolation, same as handoff latency",
    }))
}

/// `get_syscalls`: compact view of the built-in syscall profile pairs.
///
/// The profile is materialized as ordinary custom probes whose pair names are
/// prefixed with `syscall_`; this function only filters those rows, so it also
/// works for sessions captured before the dedicated tool existed.
pub fn syscalls(conn: &Connection, session_id: &str) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let config_json = session_config_json(conn, session_id)?;
    let config: Value = serde_json::from_str(&config_json).unwrap_or(Value::Null);
    let thread_rows_dropped = config
        .pointer("/custom_probes/pair_thread_dropped")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pairs = load_custom_probe_latency(conn, session_id, None)?;
    let mut rows = Vec::new();
    for pair in pairs
        .iter()
        .filter(|pair| pair.pair_name.starts_with("syscall_"))
    {
        let name = pair
            .pair_name
            .strip_prefix("syscall_")
            .unwrap_or(&pair.pair_name);
        let outliers = load_custom_probe_outliers(conn, session_id, Some(pair.pair_id), 3, 0)?;
        let outliers: Vec<Value> = outliers
            .iter()
            .map(|outlier| {
                json!({
                    "latency_ns": outlier.latency_ns,
                    "latency_us": outlier.latency_ns as f64 / 1_000.0,
                    "start_tid": outlier.start_tid,
                    "start_tgid": outlier.start_tgid,
                    "end_tid": outlier.end_tid,
                    "start_stack": outlier.start_stack_text,
                    "end_stack": outlier.end_stack_text,
                })
            })
            .collect();
        let mut thread_slices = load_custom_probe_pair_threads(
            conn,
            session_id,
            Some(pair.pair_id),
            (SYSCALL_THREADS_RETURNED + 1) as u32,
        )?;
        let threads_truncated = thread_slices.len() > SYSCALL_THREADS_RETURNED;
        thread_slices.truncate(SYSCALL_THREADS_RETURNED);
        let threads_total = count_custom_probe_pair_threads(conn, session_id, Some(pair.pair_id))?;
        let threads: Vec<Value> = thread_slices
            .iter()
            .map(|thread| {
                json!({
                    "tid": thread.tid,
                    "tgid": thread.tgid,
                    "thread_name": thread.thread_name,
                    "count": thread.count,
                    "total_ms": thread.total_ns as f64 / 1_000_000.0,
                    "avg_us": if thread.count > 0 {
                        thread.total_ns as f64 / thread.count as f64 / 1_000.0
                    } else {
                        0.0
                    },
                    "max_us": thread.max_ns as f64 / 1_000.0,
                })
            })
            .collect();
        rows.push(json!({
            "name": name,
            "pair_name": pair.pair_name,
            "count": pair.count,
            "total_ns": pair.total_ns,
            "total_ms": pair.total_ns as f64 / 1_000_000.0,
            "avg_us": if pair.count > 0 { pair.total_ns as f64 / pair.count as f64 / 1_000.0 } else { 0.0 },
            "p50_us": handoff_percentile_ns(&pair.histogram, 50.0)
                .map(|ns| ns.min(pair.max_ns as f64) / 1_000.0),
            "p99_us": handoff_percentile_ns(&pair.histogram, 99.0)
                .map(|ns| ns.min(pair.max_ns as f64) / 1_000.0),
            "max_us": pair.max_ns as f64 / 1_000.0,
            "orphan_ends": pair.orphan_ends,
            "overwrites": pair.overwrites,
            "dropped_events": pair.dropped_events,
            "threads": threads,
            "threads_total": threads_total,
            "threads_truncated": threads_truncated,
            "top_outliers": outliers,
        }));
    }
    rows.sort_by(|a, b| {
        b["total_ms"]
            .as_f64()
            .partial_cmp(&a["total_ms"].as_f64())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(json!({
        "session_id": session_id,
        "implemented": true,
        "count": rows.len(),
        "syscalls": rows,
        "thread_rows_dropped": thread_rows_dropped,
        "percentile_estimation": "log2(ns) buckets with linear interpolation, same as custom probe latency",
        "note": "built-in syscall presets are ordinary thread-scoped custom-probe pairs named syscall_<name>; stack capture is opt-in at configure time. Per-thread slices charge a pair to the tid that completed it; avg/max are exact, p50/p99 remain pair-wide because the per-thread map stores no histogram.",
    }))
}

/// `get_cpu_accounting`: per-thread OS CPU time and context-switch deltas.
///
/// Rows come from `/proc/<tid>/stat` and `/proc/<tid>/status` snapshots taken
/// at the capture-window edges.  Only threads present in both snapshots have a
/// row; threads that appeared or exited inside the window are counted in
/// `meta` instead of being reported as zero.
pub fn cpu_accounting(
    conn: &Connection,
    session_id: &str,
    limit: u32,
    offset: u32,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    validate_limit(limit, MAX_CPU_ACCOUNTING_LIMIT)?;
    validate_offset(offset)?;

    let (totals, meta) = cpu_accounting_meta(conn, session_id)?;
    let rows = load_thread_cpu(conn, session_id, limit, offset)?;
    let threads: Vec<Value> = rows.iter().map(thread_cpu_json).collect();
    let per_process: Vec<Value> = thread_cpu_per_process(conn, session_id, 16)?
        .iter()
        .map(|row| {
            json!({
                "tgid": row.tgid,
                "threads": row.threads,
                "user_ms": row.user_ns as f64 / 1_000_000.0,
                "system_ms": row.system_ns as f64 / 1_000_000.0,
                "total_ms": row.total_ns as f64 / 1_000_000.0,
                "voluntary_ctxt_switches": row.voluntary_ctxt_switches,
                "involuntary_ctxt_switches": row.involuntary_ctxt_switches,
            })
        })
        .collect();
    let available = totals.threads > 0;
    let reason = if available {
        Value::Null
    } else {
        json!(meta
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                if meta.is_object() {
                    "captured, but no thread existed in both snapshots".to_string()
                } else {
                    "session predates per-thread CPU accounting".to_string()
                }
            }))
    };
    let next = offset.saturating_add(threads.len() as u32);
    Ok(json!({
        "session_id": session_id,
        "implemented": true,
        "available": available,
        "reason": reason,
        "count": totals.threads,
        "limit": limit,
        "offset": offset,
        "next_offset": if next < totals.threads as u32 { json!(next) } else { Value::Null },
        "totals": totals_json(&totals),
        "per_process": per_process,
        "threads": threads,
        "meta": meta,
        "note": "utime/stime counters from /proc/<tid>/stat snapshot deltas over the capture window; context switches from /proc/<tid>/status. Null switches mean that file was unreadable, never zero. Only threads present before and after the window are listed.",
        "read_only": true,
    }))
}

/// Compact CPU-accounting block embedded in `get_session_details`.
pub fn cpu_accounting_summary(conn: &Connection, session_id: &str) -> Result<Value> {
    let (totals, meta) = cpu_accounting_meta(conn, session_id)?;
    let top_threads: Vec<Value> = load_thread_cpu(conn, session_id, 10, 0)?
        .iter()
        .map(thread_cpu_json)
        .collect();
    Ok(json!({
        "available": totals.threads > 0,
        "count": totals.threads,
        "totals": totals_json(&totals),
        "top_threads": top_threads,
        "meta": meta,
        "note": "top 10 threads by window CPU time; use get_cpu_accounting(session_id, limit, offset) for the full list",
    }))
}

fn cpu_accounting_meta(
    conn: &Connection,
    session_id: &str,
) -> Result<(jprof_common::CpuAccountingTotals, Value)> {
    let totals = thread_cpu_totals(conn, session_id)?;
    let config_json = session_config_json(conn, session_id)?;
    let config: Value = serde_json::from_str(&config_json).unwrap_or(Value::Null);
    Ok((
        totals,
        config.get("cpu_accounting").cloned().unwrap_or(Value::Null),
    ))
}

fn totals_json(totals: &jprof_common::CpuAccountingTotals) -> Value {
    json!({
        "threads": totals.threads,
        "user_ms": totals.user_ns as f64 / 1_000_000.0,
        "system_ms": totals.system_ns as f64 / 1_000_000.0,
        "total_ms": totals.total_ns as f64 / 1_000_000.0,
        "voluntary_ctxt_switches": totals.voluntary_ctxt_switches,
        "involuntary_ctxt_switches": totals.involuntary_ctxt_switches,
    })
}

fn thread_cpu_json(row: &jprof_common::CpuAccountingRow) -> Value {
    json!({
        "tgid": row.tgid,
        "tid": row.tid,
        "thread_name": row.thread_name,
        "user_ms": row.user_ns as f64 / 1_000_000.0,
        "system_ms": row.system_ns as f64 / 1_000_000.0,
        "total_ms": row.total_ns as f64 / 1_000_000.0,
        "voluntary_ctxt_switches": row.voluntary_ctxt_switches,
        "involuntary_ctxt_switches": row.involuntary_ctxt_switches,
    })
}

/// `get_custom_probe_outliers`: paged latency-gated pair outliers.
pub fn custom_probe_outliers(
    conn: &Connection,
    session_id: &str,
    pair_id: Option<i64>,
    limit: u32,
    offset: u32,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    validate_limit(limit, MAX_CUSTOM_OUTLIER_LIMIT)?;
    validate_offset(offset)?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM custom_probe_outliers
         WHERE session_id = ?1 AND (?2 IS NULL OR pair_id = ?2)",
        params![session_id, pair_id],
        |row| row.get(0),
    )?;
    let rows =
        load_custom_probe_outliers(conn, session_id, pair_id, limit as usize, offset as usize)?;
    let values: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "pair_id": row.pair_id,
                "latency_ns": row.latency_ns,
                "latency_us": row.latency_ns as f64 / 1_000.0,
                "start_ts_ns": row.start_ts_ns,
                "end_ts_ns": row.end_ts_ns,
                "key": row.key,
                "start_tid": row.start_tid,
                "start_tgid": row.start_tgid,
                "end_tid": row.end_tid,
                "end_tgid": row.end_tgid,
                "start_stack_text": row.start_stack_text,
                "end_stack_text": row.end_stack_text,
            })
        })
        .collect();
    Ok(json!({
        "session_id": session_id,
        "pair_id": pair_id,
        "limit": limit,
        "offset": offset,
        "count": values.len(),
        "total_outliers": total,
        "next_offset": if offset as i64 + values.len() as i64 >= total { Value::Null } else { json!(offset + values.len() as u32) },
        "outliers": values,
        "ranking": "slowest latency first, then earliest start",
    }))
}

/// `get_handoffs`: bounded page of the highest-count handoff pairs.
pub fn handoffs(conn: &Connection, session_id: &str, limit: u32) -> Result<Value> {
    ensure_session(conn, session_id)?;
    handoff_section(conn, session_id, limit)
}

/// `get_psi`: bounded page of the most recent PSI samples.
pub fn psi(
    conn: &Connection,
    session_id: &str,
    resource: Option<&str>,
    limit: u32,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    let resource = match resource {
        None | Some("all") => None,
        Some(resource @ ("cpu" | "memory" | "io")) => Some(resource),
        Some(other) => bail!("invalid resource {other:?}; expected one of all, cpu, memory, io"),
    };
    psi_section(conn, session_id, resource, limit)
}

/// `get_methods`: paged method definitions with an optional prefix filter.
pub fn methods(
    conn: &Connection,
    session_id: &str,
    prefix: Option<&str>,
    limit: u32,
    offset: u32,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    validate_limit(limit, MAX_METHODS_LIMIT)?;
    validate_offset(offset)?;
    let prefix = prefix.map(str::trim).filter(|prefix| !prefix.is_empty());
    let prefix_arg = prefix.unwrap_or("");
    // A prefix matches the class name, the bare method name, or the
    // `Class::method` qualified name.
    let predicate = "session_id = ?1
        AND (substr(class_name, 1, length(?2)) = ?2
             OR substr(method_name, 1, length(?2)) = ?2
             OR substr(class_name || '::' || method_name, 1, length(?2)) = ?2)";
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM methods WHERE {predicate}"),
        params![session_id, prefix_arg],
        |row| row.get(0),
    )?;
    let mut stmt = conn.prepare(&format!(
        "SELECT method_id, class_name, method_name, signature, source_file
         FROM methods WHERE {predicate}
         ORDER BY class_name ASC, method_name ASC, method_id ASC
         LIMIT ?3 OFFSET ?4"
    ))?;
    let rows = stmt
        .query_map(params![session_id, prefix_arg, limit, offset], |row| {
            Ok(json!({
                "method_id": row.get::<_, i64>(0)?,
                "class_name": row.get::<_, String>(1)?,
                "method_name": row.get::<_, String>(2)?,
                "signature": row.get::<_, String>(3)?,
                "source_file": row.get::<_, Option<String>>(4)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let next = u64::from(offset).saturating_add(rows.len() as u64);
    Ok(json!({
        "session_id": session_id,
        "prefix": prefix,
        "limit": limit,
        "offset": offset,
        "count": rows.len(),
        "total_methods": total,
        "next_offset": if next < total as u64 { Some(next) } else { None },
        "order": "class_name, method_name, method_id ascending",
        "prefix_matches": ["class_name", "method_name", "Class::method"],
        "methods": rows,
    }))
}

/// `get_outlier_stacks`: full-DB aggregate of `uring_outliers` submission
/// stacks, with a bounded number of top resolved Java frames.
pub fn outlier_stacks(conn: &Connection, session_id: &str, limit: u32) -> Result<Value> {
    ensure_session(conn, session_id)?;
    validate_limit(limit, MAX_OUTLIER_STACK_LIMIT)?;
    let aggregate: UringOutlierAggregate =
        aggregate_uring_outlier_stacks_top(conn, session_id, limit as usize)?;
    let frames_returned = aggregate.top_frames.len();
    let mut value = aggregate.to_json();
    if let Value::Object(map) = &mut value {
        map.insert("session_id".to_string(), json!(session_id));
        map.insert("limit".to_string(), json!(limit));
        map.insert("frames_returned".to_string(), json!(frames_returned));
        map.insert(
            "limit_applies_to".to_string(),
            json!("top_frames; the outlier/frame counts aggregate every persisted outlier"),
        );
        map.insert(
            "note".to_string(),
            json!("aggregated top frames only; use get_uring_outliers for individual rows"),
        );
        map.insert("read_only".to_string(), json!(true));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overview::insert_psi_samples;
    use crate::psi::{PsiReading, PsiSample};
    use jprof_common::{
        create_session_at, finish_session, init_schema, insert_c2c_hotspots,
        insert_custom_probe_rows, insert_folded_stacks, insert_handoff_latency, insert_methods,
        insert_thread_cpu, insert_uring_histograms, insert_uring_outliers, C2cHotspotRow,
        CpuAccountingRow, CustomProbeHistogramRow, CustomProbeLatencyRow, CustomProbeOutlierRow,
        CustomProbePairThreadRow, CustomProbeRow, CustomProbeRows, CustomProbeStackRow,
        EnvSnapshot, FoldedStackRow, HandoffLatencyRow, MethodRow, UringHistogramRow,
        UringOutlierRow, HANDOFF_BUCKETS,
    };
    use rusqlite::Connection;

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "6.12.0-test".into(),
            cpu_topology_json: "{\"logical_cpus\": 4}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{\"version\": 2}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    fn create(
        conn: &mut Connection,
        pid: u32,
        label: Option<&str>,
        config: &Value,
        start_ns: i64,
    ) -> String {
        let session = create_session_at(
            conn,
            pid,
            label,
            config,
            &env(),
            start_ns,
            "2026-01-01T00:00:00+00:00",
        )
        .unwrap();
        finish_session(conn, &session.id, start_ns + 1_000_000_000, 3).unwrap();
        session.id
    }

    fn config_with_data() -> Value {
        json!({
            "command": "capture_window",
            "target_pids": [100, 200],
            "pmu": {"available": false, "reason": "no usable hardware counters in this VM"},
            "jfr": {
                "enabled": true,
                "available": true,
                "reason": "ok",
                "gc_phase_pause": {"total_ns": 1000},
                "safepoint": {"pause_total_ns": 2000},
                "execution_samples": {
                    "top_methods": [{"method": "bench.M.work", "count": 9}],
                    "top_stacks": [{"stack": "bench.M.work", "count": 9}]
                },
                "allocation_samples": {
                    "available": true,
                    "event_count": 2,
                    "sampled_weight_mib": 1.5,
                    "top_classes": [{"class": "[B", "samples": 2}]
                },
                "monitor_enter": {
                    "available": true,
                    "event_count": 1,
                    "total_ms": 12.5,
                    "top_monitor_classes": [{"monitor_class": "java.lang.Object"}]
                },
                "virtual_thread_pinned": {
                    "available": true,
                    "event_count": 1,
                    "total_ms": 30.0,
                    "reasons": {"Native or VM frame on stack": 1}
                }
            },
            "c2c": {"available": false, "reason": "perf c2c is unsupported in this guest"},
            "io_uring_summary": {
                "page_cache_completions": 4,
                "block_iso_completions": 0,
                "block_issues": 2,
                "block_completions": 1,
                "unmatched_block_completions": 1,
                "block_total_latency_ns": 500
            }
        })
    }

    fn folded(kind: &str, samples: i64, total_ns: i64) -> FoldedStackRow {
        FoldedStackRow {
            kind: kind.into(),
            tid: 1,
            thread_name: "main".into(),
            stack_text: format!("root;{kind}-frame"),
            sample_count: samples,
            total_ns,
        }
    }

    #[test]
    fn list_sessions_reports_totals_presence_and_filters_by_label() {
        let mut conn = db();
        let older = create(&mut conn, 100, Some("alpha"), &config_with_data(), 1_000);
        let newer = create(
            &mut conn,
            300,
            Some("beta"),
            &json!({
                "command": "test",
                "jfr": {"enabled": false, "available": false},
                "pmu": {"available": false}
            }),
            2_000,
        );

        insert_folded_stacks(
            &mut conn,
            &older,
            &[folded("cpu", 5, 500), folded("off_cpu", 2, 2_000)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO pmu_windows (session_id, cycles, instructions, llc_misses, branch_misses, ipc)
             VALUES (?1, 10, 20, 2, 1, 2.0)",
            params![older],
        )
        .unwrap();
        insert_c2c_hotspots(
            &mut conn,
            &older,
            &[C2cHotspotRow {
                cacheline: 0x1000,
                pid: Some(100),
                tid: Some(1),
                symbol: Some("bench.M.work".into()),
                module: None,
                code_addr: None,
                java_method: None,
                local_hitm: 3,
                remote_hitm: 1,
                loads: Some(10),
                stores: None,
                source: "test".into(),
                mapping: None,
                mapping_offset: None,
            }],
        )
        .unwrap();
        insert_thread_cpu(
            &mut conn,
            &older,
            &[CpuAccountingRow {
                tgid: 100,
                tid: 101,
                thread_name: "main".into(),
                user_ns: 1_000_000,
                system_ns: 0,
                total_ns: 1_000_000,
                voluntary_ctxt_switches: Some(2),
                involuntary_ctxt_switches: Some(0),
            }],
        )
        .unwrap();

        let page = list_sessions(&conn, 10, 0, None).unwrap();
        assert_eq!(page["count"], 2);
        assert_eq!(page["total_sessions"], 2);
        assert_eq!(page["next_offset"], Value::Null);
        // Newest first.
        assert_eq!(page["sessions"][0]["session_id"], newer);
        assert_eq!(page["sessions"][1]["session_id"], older);

        let alpha = page["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["session_id"] == older)
            .unwrap();
        assert_eq!(alpha["id"], older);
        assert_eq!(alpha["pid"], 100);
        assert_eq!(alpha["label"], "alpha");
        assert_eq!(alpha["dropped_events"], 3);
        assert_eq!(alpha["target_pids"], json!([100, 200]));
        assert_eq!(alpha["folded_stacks"]["kinds"]["cpu"]["rows"], 1);
        assert_eq!(alpha["folded_stacks"]["kinds"]["cpu"]["sample_count"], 5);
        assert_eq!(
            alpha["folded_stacks"]["kinds"]["off_cpu"]["total_ns"],
            2_000
        );
        assert_eq!(alpha["folded_stacks"]["kinds"]["futex"]["sample_count"], 0);
        assert_eq!(alpha["pmu_present"], true);
        assert_eq!(alpha["pmu_available"], false);
        assert_eq!(alpha["jfr_present"], true);
        assert_eq!(alpha["jfr_available"], true);
        assert_eq!(alpha["c2c_present"], true);
        assert_eq!(alpha["c2c_hotspots"], 1);
        assert_eq!(alpha["cpu_accounting_present"], true);
        assert_eq!(alpha["cpu_accounting_threads"], 1);

        let beta = page["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["session_id"] == newer)
            .unwrap();
        assert_eq!(beta["pmu_present"], false);
        assert_eq!(beta["jfr_present"], false);
        assert_eq!(beta["c2c_present"], false);
        assert_eq!(beta["cpu_accounting_present"], false);
        assert_eq!(beta["target_pids"], json!([300]));

        // Case-insensitive substring label filter.
        let filtered = list_sessions(&conn, 10, 0, Some("ALP")).unwrap();
        assert_eq!(filtered["count"], 1);
        assert_eq!(filtered["sessions"][0]["session_id"], older);
        assert_eq!(filtered["label_filter"], "ALP");
    }

    #[test]
    fn list_sessions_paginates_and_rejects_out_of_range_bounds() {
        let mut conn = db();
        let a = create(&mut conn, 1, Some("a"), &json!({}), 1_000);
        let b = create(&mut conn, 2, Some("b"), &json!({}), 2_000);
        let c = create(&mut conn, 3, Some("c"), &json!({}), 3_000);

        let first = list_sessions(&conn, 2, 0, None).unwrap();
        assert_eq!(first["count"], 2);
        assert_eq!(first["next_offset"], 2);
        assert_eq!(first["sessions"][0]["session_id"], c);

        let second = list_sessions(&conn, 2, 2, None).unwrap();
        assert_eq!(second["count"], 1);
        assert_eq!(second["next_offset"], Value::Null);
        assert_eq!(second["sessions"][0]["session_id"], a);

        let beyond = list_sessions(&conn, 2, 99, None).unwrap();
        assert_eq!(beyond["count"], 0);
        assert_eq!(beyond["next_offset"], Value::Null);

        // Sanity: the middle row is reachable and the ids are distinct.
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert!(list_sessions(&conn, 0, 0, None).is_err());
        assert!(list_sessions(&conn, 201, 0, None).is_err());
        assert!(list_sessions(&conn, 10, MAX_SESSION_OFFSET + 1, None).is_err());
    }

    #[test]
    fn session_details_contains_every_data_set_but_is_bounded() {
        let mut conn = db();
        let session_id = create(&mut conn, 100, Some("details"), &config_with_data(), 5_000);

        insert_folded_stacks(
            &mut conn,
            &session_id,
            &[
                folded("cpu", 10, 1_000),
                folded("off_cpu", 4, 4_000),
                folded("syscall", 1, 100),
                folded("futex", 2, 2_000),
            ],
        )
        .unwrap();
        insert_uring_histograms(
            &mut conn,
            &session_id,
            &[UringHistogramRow {
                opcode: 1,
                bucket_us: 1024,
                count: 7,
                async_worker_count: 1,
            }],
        )
        .unwrap();
        let mut outliers = Vec::new();
        for index in 0..30i64 {
            outliers.push(UringOutlierRow {
                submit_ts_ns: index,
                complete_ts_ns: index + 1_000,
                latency_ns: 5_000,
                opcode: 1,
                user_data: index as i64,
                submit_tid: 1,
                went_async_wq: false,
                block_latency_ns: if index % 2 == 0 { None } else { Some(100) },
                submit_stack_text: Some(format!("bench.M{index}.work(Work.java:1)")),
                submit_stack_source: Some("jvmti-entry".into()),
                res: 0,
            });
        }
        insert_uring_outliers(&mut conn, &session_id, &outliers).unwrap();
        let mut handoffs = Vec::new();
        for index in 0..25i64 {
            handoffs.push(HandoffLatencyRow {
                producer_tgid: 100,
                consumer_tgid: 200,
                producer_tid: 10 + index,
                consumer_tid: 20 + index,
                count: index + 1,
                total_ns: (index + 1) * 1_000,
                max_ns: 5_000,
                histogram: vec![0; HANDOFF_BUCKETS],
            });
        }
        insert_handoff_latency(&mut conn, &session_id, &handoffs).unwrap();
        let mut psi = Vec::new();
        for index in 0..100i64 {
            for resource in ["cpu", "memory", "io"] {
                psi.push(PsiSample {
                    ts_mono_ns: index,
                    reading: PsiReading {
                        resource: resource.into(),
                        some_avg10: 0.5,
                        full_avg10: Some(0.1),
                        some_total_us: index * 10,
                        full_total_us: Some(index * 5),
                    },
                });
            }
        }
        insert_psi_samples(&mut conn, &session_id, &psi).unwrap();
        conn.execute(
            "INSERT INTO pmu_windows (session_id, cycles, instructions, llc_misses, branch_misses, ipc)
             VALUES (?1, 10, 20, 2, 1, 2.0)",
            params![session_id],
        )
        .unwrap();
        insert_c2c_hotspots(
            &mut conn,
            &session_id,
            &(0..7)
                .map(|index| C2cHotspotRow {
                    cacheline: 0x1000 + index,
                    pid: Some(100),
                    tid: Some(1),
                    symbol: Some(format!("bench.M{index}.work")),
                    module: None,
                    code_addr: None,
                    java_method: None,
                    local_hitm: 7 - index,
                    remote_hitm: 1,
                    loads: Some(5),
                    stores: None,
                    source: "test".into(),
                    mapping: None,
                    mapping_offset: None,
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        insert_methods(
            &mut conn,
            &session_id,
            &[
                MethodRow {
                    method_id: 1,
                    class_name: "pkg.A".into(),
                    method_name: "run".into(),
                    signature: "()V".into(),
                    source_file: Some("A.java".into()),
                },
                MethodRow {
                    method_id: 2,
                    class_name: "pkg.B".into(),
                    method_name: "alpha".into(),
                    signature: "()V".into(),
                    source_file: None,
                },
                MethodRow {
                    method_id: 3,
                    class_name: "org.C".into(),
                    method_name: "beta".into(),
                    signature: "()V".into(),
                    source_file: None,
                },
            ],
        )
        .unwrap();

        let details = session_details(&conn, &session_id).unwrap();
        assert_eq!(details["session_id"], session_id);
        assert_eq!(details["session"]["pid"], 100);
        assert_eq!(details["session"]["duration_ms"], 1_000.0);
        assert_eq!(details["target_pids"], json!([100, 200]));
        assert_eq!(details["config_json"]["target_pids"], json!([100, 200]));
        assert_eq!(details["config_json"]["pmu"]["available"], false);
        assert_eq!(details["env_snapshot"]["kernel_release"], "6.12.0-test");
        assert_eq!(details["env_snapshot"]["jvm_flags_text"], "-XX:+UseG1GC");
        assert_eq!(details["folded_stacks"]["total_sample_count"], 17);
        assert_eq!(
            details["folded_stacks"]["kinds"]["futex"]["sample_count"],
            2
        );

        // PSI: 300 persisted samples, only the newest 60 are embedded.
        assert_eq!(details["psi"]["total_samples"], 300);
        assert_eq!(details["psi"]["count"], 60);
        assert_eq!(details["psi"]["samples_limit"], 60);
        assert_eq!(details["psi"]["truncated"], true);
        assert_eq!(details["psi"]["samples"].as_array().unwrap().len(), 60);

        assert_eq!(details["pmu"]["available"], false);
        assert_eq!(details["pmu"]["cycles"], 10);
        assert_eq!(details["pmu"]["ipc"], 2.0);
        assert!(details["pmu"]["reason"]
            .as_str()
            .unwrap()
            .contains("counter"));

        assert_eq!(details["jfr"]["enabled"], true);
        assert_eq!(
            details["jfr"]["execution_samples"]["top_methods"][0]["method"],
            "bench.M.work"
        );
        assert_eq!(
            details["jfr"]["execution_samples"]["top_stacks"][0]["count"],
            9
        );
        assert_eq!(details["jfr"]["allocation_samples"]["event_count"], 2);
        assert_eq!(
            details["jfr"]["allocation_samples"]["top_classes"][0]["class"],
            "[B"
        );
        assert_eq!(details["jfr"]["monitor_enter"]["total_ms"], 12.5);
        assert_eq!(details["jfr"]["virtual_thread_pinned"]["event_count"], 1);

        assert_eq!(details["handoffs"]["total_pairs"], 25);
        assert_eq!(details["handoffs"]["count"], 20);
        assert_eq!(details["handoffs"]["truncated"], true);
        assert_eq!(details["handoffs"]["pairs"].as_array().unwrap().len(), 20);

        assert_eq!(details["io_uring"]["count"], 7);
        assert_eq!(details["io_uring"]["outlier_count"], 30);
        assert_eq!(details["io_uring"]["outlier_stacks"]["total_outliers"], 30);
        assert_eq!(
            details["io_uring"]["block_stitch"]["unmatched_block_completions"],
            1
        );
        assert_eq!(
            details["io_uring"]["block_stitch"]["outliers_with_block_latency"],
            15
        );
        // No raw outlier rows are embedded in the comprehensive view.
        assert!(details["io_uring"].get("outliers").is_none());

        assert_eq!(details["c2c"]["hotspot_count"], 7);
        assert_eq!(details["c2c"]["top_hotspots"].as_array().unwrap().len(), 5);
        assert_eq!(details["c2c"]["available"], false);
        assert_eq!(details["methods"]["count"], 3);
        assert!(details["methods"].get("methods").is_none());
        assert_eq!(details["limits"]["handoff_pairs"], 20);
        assert_eq!(details["read_only"], true);
    }

    #[test]
    fn empty_session_returns_explicit_empty_values_and_reasons() {
        let mut conn = db();
        let session_id = create(&mut conn, 42, None, &json!({"command": "test"}), 1_000);

        let details = session_details(&conn, &session_id).unwrap();
        assert_eq!(details["folded_stacks"]["total_rows"], 0);
        assert_eq!(details["psi"]["count"], 0);
        assert_eq!(details["pmu"]["available"], false);
        assert!(details["pmu"]["ipc"].is_null());
        assert!(details["pmu"]["reason"]
            .as_str()
            .unwrap()
            .contains("no pmu_windows row"));
        assert_eq!(details["jfr"]["enabled"], false);
        assert!(details["jfr"]["reason"]
            .as_str()
            .unwrap()
            .contains("not enabled"));
        assert_eq!(details["handoffs"]["count"], 0);
        assert_eq!(details["io_uring"]["count"], 0);
        assert_eq!(details["io_uring"]["outlier_stacks"]["total_outliers"], 0);
        assert_eq!(details["c2c"]["captured"], false);
        assert_eq!(details["methods"]["count"], 0);

        let pmu = pmu(&conn, &session_id).unwrap();
        assert_eq!(pmu["available"], false);
        assert!(pmu["reason"]
            .as_str()
            .unwrap()
            .contains("no pmu_windows row"));
        let jfr = jfr(&conn, &session_id).unwrap();
        assert_eq!(jfr["available"], false);
        let handoffs = handoffs(&conn, &session_id, 10).unwrap();
        assert_eq!(handoffs["count"], 0);
        assert_eq!(handoffs["pairs"], json!([]));
        let psi = psi(&conn, &session_id, None, 10).unwrap();
        assert_eq!(psi["count"], 0);
        assert_eq!(psi["truncated"], false);
        let methods = methods(&conn, &session_id, None, 10, 0).unwrap();
        assert_eq!(methods["count"], 0);
        assert_eq!(methods["total_methods"], 0);
        let stacks = outlier_stacks(&conn, &session_id, 10).unwrap();
        assert_eq!(stacks["total_outliers"], 0);
        assert_eq!(stacks["top_frames"], json!([]));
    }

    #[test]
    fn get_methods_filters_by_prefix_and_pages() {
        let mut conn = db();
        let session_id = create(&mut conn, 1, None, &json!({}), 1_000);
        insert_methods(
            &mut conn,
            &session_id,
            &[
                MethodRow {
                    method_id: 1,
                    class_name: "pkg.A".into(),
                    method_name: "run".into(),
                    signature: "()V".into(),
                    source_file: Some("A.java".into()),
                },
                MethodRow {
                    method_id: 2,
                    class_name: "pkg.B".into(),
                    method_name: "alpha".into(),
                    signature: "()V".into(),
                    source_file: None,
                },
                MethodRow {
                    method_id: 3,
                    class_name: "org.C".into(),
                    method_name: "beta".into(),
                    signature: "()V".into(),
                    source_file: None,
                },
            ],
        )
        .unwrap();

        let class_prefix = methods(&conn, &session_id, Some("pkg."), 10, 0).unwrap();
        assert_eq!(class_prefix["count"], 2);
        assert_eq!(class_prefix["total_methods"], 2);
        let bare_method = methods(&conn, &session_id, Some("run"), 10, 0).unwrap();
        assert_eq!(bare_method["count"], 1);
        assert_eq!(bare_method["methods"][0]["method_id"], 1);
        let qualified = methods(&conn, &session_id, Some("pkg.B::alpha"), 10, 0).unwrap();
        assert_eq!(qualified["count"], 1);

        let page = methods(&conn, &session_id, None, 2, 0).unwrap();
        assert_eq!(page["count"], 2);
        assert_eq!(page["total_methods"], 3);
        assert_eq!(page["next_offset"], 2);
        assert_eq!(page["methods"][0]["class_name"], "org.C");
        let page2 = methods(&conn, &session_id, None, 2, 2).unwrap();
        assert_eq!(page2["count"], 1);
        assert_eq!(page2["next_offset"], Value::Null);
        let none = methods(&conn, &session_id, Some("nope"), 10, 0).unwrap();
        assert_eq!(none["count"], 0);
    }

    #[test]
    fn get_psi_filters_resources_and_limits_to_the_latest_rows() {
        let mut conn = db();
        let session_id = create(&mut conn, 1, None, &json!({}), 1_000);
        let mut samples = Vec::new();
        for index in 0..10i64 {
            for resource in ["cpu", "memory", "io"] {
                samples.push(PsiSample {
                    ts_mono_ns: index,
                    reading: PsiReading {
                        resource: resource.into(),
                        some_avg10: index as f64,
                        full_avg10: None,
                        some_total_us: index * 100,
                        full_total_us: None,
                    },
                });
            }
        }
        insert_psi_samples(&mut conn, &session_id, &samples).unwrap();

        let all = psi(&conn, &session_id, None, 100).unwrap();
        assert_eq!(all["count"], 30);
        assert_eq!(all["total_samples"], 30);
        assert_eq!(all["resource"], "all");
        let cpu = psi(&conn, &session_id, Some("cpu"), 100).unwrap();
        assert_eq!(cpu["count"], 10);
        assert_eq!(cpu["total_samples"], 10);
        assert!(cpu["samples"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["resource"] == "cpu"));
        let latest = psi(&conn, &session_id, Some("cpu"), 3).unwrap();
        assert_eq!(latest["count"], 3);
        assert_eq!(latest["truncated"], true);
        let timestamps: Vec<i64> = latest["samples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["ts_mono_ns"].as_i64().unwrap())
            .collect();
        assert_eq!(timestamps, vec![7, 8, 9]);
        assert!(psi(&conn, &session_id, Some("bogus"), 10).is_err());
    }

    #[test]
    fn get_handoffs_limits_and_aggregates_pairs() {
        let mut conn = db();
        let session_id = create(&mut conn, 1, None, &json!({}), 1_000);
        let rows: Vec<HandoffLatencyRow> = (0..3)
            .map(|index| HandoffLatencyRow {
                producer_tgid: 10,
                consumer_tgid: 20 + index,
                producer_tid: 1,
                consumer_tid: 2,
                count: (index + 1) * 10,
                total_ns: (index + 1) * 1_000,
                max_ns: 500,
                histogram: vec![0; HANDOFF_BUCKETS],
            })
            .collect();
        insert_handoff_latency(&mut conn, &session_id, &rows).unwrap();

        let top = handoffs(&conn, &session_id, 1).unwrap();
        assert_eq!(top["count"], 1);
        assert_eq!(top["total_pairs"], 3);
        assert_eq!(top["total_count"], 60);
        assert_eq!(top["total_ns"], 6_000);
        assert_eq!(top["truncated"], true);
        // Highest count first.
        assert_eq!(top["pairs"][0]["consumer_tgid"], 22);
    }

    #[test]
    fn get_outlier_stacks_returns_aggregated_frames_only() {
        let mut conn = db();
        let session_id = create(&mut conn, 1, None, &json!({}), 1_000);
        let outliers: Vec<UringOutlierRow> = (0..30)
            .map(|index| UringOutlierRow {
                submit_ts_ns: index,
                complete_ts_ns: index + 1_000,
                latency_ns: 2_000 + index,
                opcode: 1,
                user_data: index,
                submit_tid: 1,
                went_async_wq: false,
                block_latency_ns: None,
                submit_stack_text: Some(format!("bench.M{index}.work(Work.java:1)")),
                submit_stack_source: Some("jvmti-entry".into()),
                res: 0,
            })
            .collect();
        insert_uring_outliers(&mut conn, &session_id, &outliers).unwrap();

        let stacks = outlier_stacks(&conn, &session_id, 3).unwrap();
        assert_eq!(stacks["total_outliers"], 30);
        assert_eq!(stacks["resolved_outliers"], 30);
        assert_eq!(stacks["unknown_outliers"], 0);
        assert_eq!(stacks["frames_returned"], 3);
        assert_eq!(stacks["top_frames"].as_array().unwrap().len(), 3);
        assert!(stacks.get("outliers").is_none());
        assert_eq!(stacks["limit"], 3);
    }

    #[test]
    fn bounds_are_enforced_for_every_paged_tool() {
        let mut conn = db();
        let session_id = create(&mut conn, 1, None, &json!({}), 1_000);
        assert!(handoffs(&conn, &session_id, 0).is_err());
        assert!(handoffs(&conn, &session_id, MAX_HANDOFF_LIMIT + 1).is_err());
        assert!(psi(&conn, &session_id, None, 0).is_err());
        assert!(psi(&conn, &session_id, None, MAX_PSI_LIMIT + 1).is_err());
        assert!(methods(&conn, &session_id, None, 0, 0).is_err());
        assert!(methods(&conn, &session_id, None, MAX_METHODS_LIMIT + 1, 0).is_err());
        assert!(methods(&conn, &session_id, None, 10, MAX_SESSION_OFFSET + 1).is_err());
        assert!(outlier_stacks(&conn, &session_id, 0).is_err());
        assert!(outlier_stacks(&conn, &session_id, MAX_OUTLIER_STACK_LIMIT + 1).is_err());
        assert!(cpu_accounting(&conn, &session_id, 0, 0).is_err());
        assert!(cpu_accounting(&conn, &session_id, MAX_CPU_ACCOUNTING_LIMIT + 1, 0).is_err());
        assert!(cpu_accounting(&conn, &session_id, 10, MAX_SESSION_OFFSET + 1).is_err());
    }

    #[test]
    fn every_granular_tool_rejects_an_unknown_session() {
        let conn = db();
        for err in [
            session_details(&conn, "missing").unwrap_err(),
            pmu(&conn, "missing").unwrap_err(),
            jfr(&conn, "missing").unwrap_err(),
            handoffs(&conn, "missing", 10).unwrap_err(),
            psi(&conn, "missing", None, 10).unwrap_err(),
            methods(&conn, "missing", None, 10, 0).unwrap_err(),
            outlier_stacks(&conn, "missing", 10).unwrap_err(),
            cpu_accounting(&conn, "missing", 10, 0).unwrap_err(),
        ] {
            assert!(
                format!("{err:#}").contains("not found"),
                "unexpected error: {err:#}"
            );
        }
    }
    #[test]
    fn cpu_accounting_reports_totals_pages_and_summary() {
        let mut conn = db();
        let id = create(
            &mut conn,
            100,
            Some("cpu"),
            &json!({"cpu_accounting": {"enabled": true, "available": true}}),
            0,
        );
        insert_thread_cpu(
            &mut conn,
            &id,
            &[
                CpuAccountingRow {
                    tgid: 100,
                    tid: 10,
                    thread_name: "producer".into(),
                    user_ns: 1_000_000,
                    system_ns: 500_000,
                    total_ns: 1_500_000,
                    voluntary_ctxt_switches: Some(3),
                    involuntary_ctxt_switches: Some(1),
                },
                CpuAccountingRow {
                    tgid: 200,
                    tid: 20,
                    thread_name: "consumer".into(),
                    user_ns: 2_000_000,
                    system_ns: 0,
                    total_ns: 2_000_000,
                    voluntary_ctxt_switches: Some(5),
                    involuntary_ctxt_switches: None,
                },
            ],
        )
        .unwrap();

        let value = cpu_accounting(&conn, &id, 1, 0).unwrap();
        assert_eq!(value["available"], true);
        assert_eq!(value["count"], json!(2));
        assert_eq!(value["threads"].as_array().unwrap().len(), 1);
        assert_eq!(value["threads"][0]["tid"], json!(20));
        assert_eq!(
            value["threads"][0]["involuntary_ctxt_switches"],
            Value::Null
        );
        assert_eq!(value["next_offset"], json!(1));
        assert_eq!(value["totals"]["user_ms"], 3.0);
        assert_eq!(value["totals"]["system_ms"], 0.5);
        assert_eq!(value["totals"]["total_ms"], 3.5);
        assert_eq!(value["per_process"].as_array().unwrap().len(), 2);

        let page = cpu_accounting(&conn, &id, 1, 1).unwrap();
        assert_eq!(page["threads"][0]["tid"], json!(10));
        assert_eq!(page["next_offset"], Value::Null);

        let details = session_details(&conn, &id).unwrap();
        assert_eq!(details["cpu_accounting"]["available"], true);
        assert_eq!(details["cpu_accounting"]["count"], json!(2));
        assert_eq!(
            details["cpu_accounting"]["top_threads"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn cpu_accounting_is_unavailable_for_old_sessions() {
        let mut conn = db();
        let id = create(&mut conn, 1, None, &json!({}), 0);
        let value = cpu_accounting(&conn, &id, 10, 0).unwrap();
        assert_eq!(value["available"], false);
        assert_eq!(value["count"], json!(0));
        assert!(value["reason"].as_str().unwrap().contains("predates"));
        assert_eq!(value["next_offset"], Value::Null);
    }

    #[test]
    fn custom_probe_queries_expose_rows_and_respect_bounds() {
        let mut conn = db();
        let id = create(
            &mut conn,
            100,
            Some("custom"),
            &json!({"target_pids": [100]}),
            0,
        );
        let rows = CustomProbeRows {
            probes: vec![CustomProbeRow {
                probe_id: 0,
                name: "ring".into(),
                kind: "uprobe".into(),
                spec_json: json!({"name":"ring","kind":"uprobe"}).to_string(),
                count: 10,
                seen: 12,
                filtered: 2,
                hist_count: 10,
                hist_sum: 55,
                stack_rows: 1,
                dropped_events: 0,
            }],
            stacks: vec![CustomProbeStackRow {
                probe_id: 0,
                tid: 1,
                tgid: 100,
                thread_name: "worker".into(),
                stack_text: "a;b".into(),
                count: 10,
                last_ts_ns: 9,
            }],
            histograms: vec![CustomProbeHistogramRow {
                probe_id: 0,
                arg_name: "seq".into(),
                arg_index: 0,
                bucket: 3,
                count: 10,
            }],
            latency: vec![CustomProbeLatencyRow {
                pair_id: 0,
                pair_name: "ring".into(),
                count: 10,
                total_ns: 10_000,
                max_ns: 2_000,
                histogram: vec![0, 0, 0, 10],
                orphan_ends: 1,
                overwrites: 0,
                dropped_events: 0,
            }],
            pair_threads: vec![],
            outliers: vec![CustomProbeOutlierRow {
                pair_id: 0,
                start_ts_ns: 1,
                end_ts_ns: 2_000,
                latency_ns: 1_999,
                key: 7,
                start_tid: 1,
                start_tgid: 100,
                end_tid: 2,
                end_tgid: 200,
                start_stack_text: Some("a".into()),
                end_stack_text: Some("b".into()),
            }],
        };
        insert_custom_probe_rows(&mut conn, &id, &rows).unwrap();

        let list = custom_probe_list(&conn, &id).unwrap();
        assert_eq!(list["count"], 1);
        assert_eq!(list["probes"][0]["hist_sum"], 55);
        assert_eq!(list["pairs"][0]["pair_name"], "ring");
        assert!(list["pairs"][0]["p50_ns"].is_number());

        let stacks = custom_probe_stacks(&conn, &id, Some(0), 10).unwrap();
        assert_eq!(stacks["count"], 1);
        assert_eq!(stacks["stacks"][0]["stack_text"], "a;b");
        assert!(custom_probe_stacks(&conn, &id, None, 0).is_err());

        let hist = custom_probe_histograms(&conn, &id, None).unwrap();
        assert_eq!(hist["count"], 1);
        assert_eq!(hist["histograms"][0]["range"], json!([8, 16]));

        let latency = custom_probe_latency(&conn, &id, Some(0)).unwrap();
        assert_eq!(latency["count"], 1);
        assert_eq!(latency["pairs"][0]["orphan_ends"], 1);

        let outliers = custom_probe_outliers(&conn, &id, None, 10, 0).unwrap();
        assert_eq!(outliers["count"], 1);
        assert_eq!(outliers["outliers"][0]["key"], 7);
        assert!(custom_probe_outliers(&conn, &id, None, 0, 0).is_err());
    }

    #[test]
    fn syscalls_report_per_thread_slices_and_truncation() {
        let mut conn = db();
        let id = create(
            &mut conn,
            100,
            Some("syscalls"),
            &json!({"custom_probes": {"pair_thread_dropped": 3}}),
            0,
        );
        let mut pair_threads = vec![
            CustomProbePairThreadRow {
                pair_id: 0,
                pair_name: "syscall_futex".into(),
                tid: 10,
                tgid: Some(100),
                thread_name: "producer".into(),
                count: 4,
                total_ns: 8_000,
                max_ns: 3_000,
            },
            CustomProbePairThreadRow {
                pair_id: 0,
                pair_name: "syscall_futex".into(),
                tid: 20,
                tgid: Some(200),
                thread_name: "consumer".into(),
                count: 2,
                total_ns: 2_000,
                max_ns: 1_500,
            },
        ];
        for index in 0..9i64 {
            pair_threads.push(CustomProbePairThreadRow {
                pair_id: 1,
                pair_name: "syscall_clock_gettime".into(),
                tid: 100 + index,
                tgid: None,
                thread_name: format!("worker-{index}"),
                count: 10 - index,
                total_ns: (10 - index) * 1_000,
                max_ns: 500,
            });
        }
        let rows = CustomProbeRows {
            latency: vec![
                CustomProbeLatencyRow {
                    pair_id: 0,
                    pair_name: "syscall_futex".into(),
                    count: 6,
                    total_ns: 10_000,
                    max_ns: 3_000,
                    histogram: vec![0, 0, 6],
                    orphan_ends: 0,
                    overwrites: 0,
                    dropped_events: 0,
                },
                CustomProbeLatencyRow {
                    pair_id: 1,
                    pair_name: "syscall_clock_gettime".into(),
                    count: 45,
                    total_ns: 45_000,
                    max_ns: 500,
                    histogram: vec![0, 45],
                    orphan_ends: 0,
                    overwrites: 0,
                    dropped_events: 0,
                },
            ],
            pair_threads,
            ..CustomProbeRows::default()
        };
        insert_custom_probe_rows(&mut conn, &id, &rows).unwrap();

        let value = syscalls(&conn, &id).unwrap();
        assert_eq!(value["count"], 2);
        assert_eq!(value["thread_rows_dropped"], 3);
        let find = |name: &str| {
            value["syscalls"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["name"] == name)
                .unwrap()
                .clone()
        };
        let futex = find("futex");
        assert_eq!(futex["threads_total"], json!(2));
        assert_eq!(futex["threads_truncated"], false);
        assert_eq!(futex["threads"].as_array().unwrap().len(), 2);
        assert_eq!(futex["threads"][0]["tid"], json!(10));
        assert_eq!(futex["threads"][0]["avg_us"], 2.0);
        assert_eq!(futex["threads"][0]["total_ms"], 0.008);
        assert_eq!(futex["threads"][0]["thread_name"], "producer");

        let clock = find("clock_gettime");
        assert_eq!(clock["threads_total"], json!(9));
        assert_eq!(clock["threads_truncated"], true);
        assert_eq!(clock["threads"].as_array().unwrap().len(), 8);
        assert_eq!(clock["threads"][0]["tgid"], Value::Null);
    }
}
