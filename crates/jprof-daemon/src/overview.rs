//! Read-side KPI queries for `get_overview` and `get_folded_stacks`.
//!
//! Everything here is derived from the persisted session rows. `io_uring`
//! percentiles come from the log2 histogram written by the Phase 3 probes,
//! PMU counters/IPC from `pmu_windows` plus `sessions.config_json.pmu`, futex
//! contention from `folded_stacks.kind = 'futex'`, and JFR pause totals from
//! `sessions.config_json.jfr`.

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::psi::PsiSample;

/// `folded_stacks.kind` values defined by SPEC.md §4.3.
pub const KINDS: [&str; 4] = jprof_common::STACK_KINDS;

/// Maximum rows returned by `get_uring_outliers`.  The full-session stack
/// aggregate is returned alongside the page, so a large page is not needed to
/// see every persisted outlier's frames; 2000 still bounds the response.
pub const MAX_URING_OUTLIERS: u32 = 2000;
/// Default rows returned by `get_uring_outliers`.
pub const DEFAULT_URING_OUTLIERS: u32 = 200;
/// Hard bound on the optional offset (the underlying query is still a page).
pub const MAX_URING_OUTLIER_OFFSET: u32 = 10_000_000;

/// Insert the 1 Hz PSI observations collected during a capture window.
pub fn insert_psi_samples(
    conn: &mut Connection,
    session_id: &str,
    samples: &[PsiSample],
) -> Result<()> {
    if samples.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction()
        .context("starting psi_samples transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO psi_samples
                     (session_id, ts_mono_ns, resource, some_avg10, full_avg10,
                      some_total_us, full_total_us)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .context("preparing psi_samples insert")?;
        for sample in samples {
            stmt.execute(params![
                session_id,
                sample.ts_mono_ns,
                sample.reading.resource,
                sample.reading.some_avg10,
                sample.reading.full_avg10,
                sample.reading.some_total_us,
                sample.reading.full_total_us,
            ])
            .with_context(|| {
                format!(
                    "inserting PSI sample {} at {}",
                    sample.reading.resource, sample.ts_mono_ns
                )
            })?;
        }
    }
    tx.commit().context("committing psi_samples")?;
    Ok(())
}

/// Return an error unless `session_id` exists.
pub fn ensure_session(conn: &Connection, session_id: &str) -> Result<()> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("checking session {session_id}"))?;
    if found.is_none() {
        bail!("session {session_id} not found");
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ThreadKpi {
    tid: i64,
    thread_name: String,
    sample_count: i64,
    total_ns: i64,
}

/// Build the compact KPI object for MCP tool #3.
pub fn session_overview(conn: &Connection, session_id: &str) -> Result<Value> {
    ensure_session(conn, session_id)?;

    let (pid, label, start_mono_ns, end_mono_ns, start_wall_iso, dropped_events, config_json) = conn
        .query_row(
            "SELECT pid, label, start_mono_ns, end_mono_ns, start_wall_iso, dropped_events, config_json
             FROM sessions WHERE id = ?1",
            params![session_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )
        .with_context(|| format!("loading session overview for {session_id}"))?;

    let cpu_sample_count: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(sample_count), 0)
             FROM folded_stacks WHERE session_id = ?1 AND kind = 'cpu'",
            params![session_id],
            |row| row.get(0),
        )
        .context("summing CPU samples")?;
    let cpu_total_ns: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(total_ns), 0)
             FROM folded_stacks WHERE session_id = ?1 AND kind = 'cpu'",
            params![session_id],
            |row| row.get(0),
        )
        .context("summing CPU time")?;
    let offcpu_sample_count: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(sample_count), 0)
             FROM folded_stacks WHERE session_id = ?1 AND kind = 'off_cpu'",
            params![session_id],
            |row| row.get(0),
        )
        .context("summing off-CPU waits")?;
    let offcpu_total_ns: i64 = conn
        .query_row(
            "SELECT COALESCE(SUM(total_ns), 0)
             FROM folded_stacks WHERE session_id = ?1 AND kind = 'off_cpu'",
            params![session_id],
            |row| row.get(0),
        )
        .context("summing off-CPU time")?;

    let cpu_threads = top_threads(conn, session_id, "cpu", false)?;
    let offcpu_threads = top_threads(conn, session_id, "off_cpu", true)?;

    let psi = psi_overview(conn, session_id)?;
    let io_uring = uring_overview(conn, session_id)?;
    let handoffs = handoff_overview(conn, session_id)?;
    let futex = futex_overview(conn, session_id)?;
    let pmu = pmu_overview(conn, session_id, &config_json)?;
    let cpu_accounting = {
        let totals = jprof_common::thread_cpu_totals(conn, session_id)?;
        let processes = jprof_common::thread_cpu_per_process(conn, session_id, 4)?;
        json!({
            "available": totals.threads > 0,
            "threads": totals.threads,
            "user_ms": totals.user_ns as f64 / 1_000_000.0,
            "system_ms": totals.system_ns as f64 / 1_000_000.0,
            "total_ms": totals.total_ns as f64 / 1_000_000.0,
            "voluntary_ctxt_switches": totals.voluntary_ctxt_switches,
            "involuntary_ctxt_switches": totals.involuntary_ctxt_switches,
            "top_processes": processes.iter().map(|process| json!({
                "tgid": process.tgid,
                "threads": process.threads,
                "total_ms": process.total_ns as f64 / 1_000_000.0,
            })).collect::<Vec<_>>(),
            "note": "OS /proc utime+stime and context-switch deltas around the window; use get_cpu_accounting for per-thread rows",
        })
    };
    let jfr = jfr_overview(&config_json);
    let target_pids = target_pids_from_config(&config_json, pid);
    // One streaming scan over every persisted outlier stack.  This is what
    // makes the whole DB visible without returning thousands of rows.
    let outlier_stacks = jprof_common::aggregate_uring_outlier_stacks(conn, session_id)?;
    let outlier_count = i64::try_from(outlier_stacks.total_outliers).unwrap_or(i64::MAX);
    let block_stitch = block_stitch_json(&io_uring.summary, &outlier_stacks);

    let duration_ns = end_mono_ns
        .unwrap_or_else(jprof_common::mono_now_ns)
        .saturating_sub(start_mono_ns);

    Ok(json!({
        "session_id": session_id,
        "pid": pid,
        "target_pids": target_pids,
        "label": label,
        "start_wall_iso": start_wall_iso,
        "duration_ms": duration_ns as f64 / 1_000_000.0,
        "cpu": {
            "sample_count": cpu_sample_count,
            "total_ns": cpu_total_ns,
            "top_threads": cpu_threads.into_iter().map(|t| thread_json(t, cpu_sample_count, false)).collect::<Vec<_>>(),
        },
        "off_cpu": {
            "sample_count": offcpu_sample_count,
            "total_ns": offcpu_total_ns,
            "total_ms": offcpu_total_ns as f64 / 1_000_000.0,
            "top_threads": offcpu_threads.into_iter().map(|t| thread_json(t, offcpu_total_ns, true)).collect::<Vec<_>>(),
        },
        "psi": psi,
        "io_uring": {
            "implemented": true,
            "phase": 3,
            "note": uring_note(&io_uring),
            "count": io_uring.count,
            "p50_us": io_uring.p50_us,
            "p95_us": io_uring.p95_us,
            "p99_us": io_uring.p99_us,
            "max_us": io_uring.max_us,
            "io_wq_fallback_count": io_uring.io_wq_fallback_count,
            "outlier_count": outlier_count,
            "page_cache_completions": io_uring.summary.page_cache_completions,
            "block_io_completions": io_uring.summary.block_io_completions,
            "async_wq_completions": io_uring.summary.async_wq_completions,
            "block_issues": io_uring.summary.block_issues,
            "block_completions": io_uring.summary.block_completions,
            "unmatched_block_completions": io_uring.summary.unmatched_block_completions,
            "block_total_latency_ns": io_uring.summary.block_total_latency_ns,
            "block_stitch": block_stitch,
            "outlier_stacks": outlier_stacks.to_json(),
            "uring_dropped_events": io_uring.uring_dropped_events,
            "uring_stack_failures": io_uring.uring_stack_failures,
            "uring_stack_lookup_missing": io_uring.uring_stack_lookup_missing,
            "histogram_buckets": io_uring.buckets,
            "histogram_opcodes": io_uring.opcodes,
            "percentile_estimation": "log2 buckets: smallest power of two >= latency_us; linear interpolation inside the bucket",
            "counters_location": "sessions.config_json.io_uring_summary",
        },
        "handoffs": handoffs,
        "futex": futex,
        "c2c": crate::c2c::c2c_overview(conn, session_id)?,
        "pmu": pmu,
        "cpu_accounting": cpu_accounting,
        "jfr": jfr,
        "dropped_events": dropped_events,
    }))
}

/// Futex contention KPIs: blocked waits and the top lock sites by wait time.
pub(crate) fn futex_overview(conn: &Connection, session_id: &str) -> Result<Value> {
    let (count, total_ns): (i64, i64) = conn.query_row(
        "SELECT COALESCE(SUM(sample_count), 0), COALESCE(SUM(total_ns), 0)
         FROM folded_stacks WHERE session_id = ?1 AND kind = 'futex'",
        params![session_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let threads = top_threads(conn, session_id, "futex", true)?;
    let sites = top_lock_sites(conn, session_id, count, total_ns)?;
    Ok(json!({
        "implemented": true,
        "phase": 4,
        "kind": "futex",
        "count": count,
        "total_ns": total_ns,
        "total_ms": total_ns as f64 / 1_000_000.0,
        "avg_ns": if count > 0 { total_ns as f64 / count as f64 } else { 0.0 },
        "top_threads": threads.into_iter().map(|t| thread_json(t, total_ns, true)).collect::<Vec<_>>(),
        "lock_sites": sites,
        "top_lock_site": sites.first().cloned().unwrap_or(Value::Null),
        "note": if count == 0 {
            "no futex waits were captured (futex probing disabled, no contention, or the target did not block)"
        } else {
            "lock sites are ranked by wait count, then summed futex wait duration; stacks are folded user+kernel frames"
        },
        "probe": "locks.bpf.c: syscalls:sys_enter_futex/sys_exit_futex, FUTEX_WAIT/WAIT_BITSET",
    }))
}

fn top_lock_sites(
    conn: &Connection,
    session_id: &str,
    total_count: i64,
    population_ns: i64,
) -> Result<Vec<Value>> {
    let mut stmt = conn
        .prepare(
            "SELECT tid, thread_name, stack_text, SUM(sample_count) AS samples,
                    SUM(total_ns) AS total_ns
             FROM folded_stacks
             WHERE session_id = ?1 AND kind = 'futex'
             GROUP BY tid, thread_name, stack_text
             -- Rank by wait count first: a contended application lock produces
             -- many short waits, while a JVM service thread often has a few very
             -- long timed waits.  Count-first surfaces the actual hot lock site.
             ORDER BY samples DESC, total_ns DESC
             LIMIT 10",
        )
        .context("preparing futex lock-site query")?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .context("querying futex lock sites")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading futex lock-site rows")?;
    Ok(rows
        .into_iter()
        .map(|(tid, thread_name, stack_text, samples, total_ns)| {
            json!({
                "tid": tid,
                "thread_name": thread_name,
                "stack_text": stack_text,
                "sample_count": samples,
                "total_ns": total_ns,
                "total_ms": total_ns as f64 / 1_000_000.0,
                "avg_ns": if samples > 0 { total_ns as f64 / samples as f64 } else { 0.0 },
                "pct_time": if population_ns > 0 { total_ns as f64 * 100.0 / population_ns as f64 } else { 0.0 },
                "pct_count": if total_count > 0 { samples as f64 * 100.0 / total_count as f64 } else { 0.0 },
            })
        })
        .collect())
}

/// Hardware PMU KPIs from `pmu_windows`, with the structured availability
/// reason (and per-counter status) recorded at capture time.
/// Per-counter unavailability reasons, surfaced once at the top level rather
/// than repeated for every thread row.
fn unavailable_counters(config: Option<&Value>) -> Value {
    if let Some(value) = config.and_then(|config| config.get("unavailable_counters")) {
        return value.clone();
    }
    let Some(statuses) = config
        .and_then(|config| config.get("counter_status"))
        .and_then(Value::as_object)
    else {
        return Value::Null;
    };
    let map: serde_json::Map<String, Value> = statuses
        .iter()
        .filter(|(_, status)| status.get("available").and_then(Value::as_bool) == Some(false))
        .map(|(key, status)| {
            (
                key.clone(),
                status
                    .get("reason")
                    .cloned()
                    .unwrap_or_else(|| Value::String("unavailable".to_string())),
            )
        })
        .collect();
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

pub(crate) fn pmu_overview(
    conn: &Connection,
    session_id: &str,
    config_json: &str,
) -> Result<Value> {
    let row = jprof_common::load_pmu_window(conn, session_id)?;
    let config = jprof_common::pmu_config_from_json(config_json);
    let session_config: Value = serde_json::from_str(config_json).unwrap_or(Value::Null);
    let instrumentation = jprof_common::instrumentation_status(&session_config);
    let Some(row) = row else {
        return Ok(json!({
            "implemented": true,
            "phase": 4,
            "available": false,
            "reason": "no pmu_windows row recorded for this session (the session is not an eBPF capture window, or it predates Phase 4)",
            "ipc": Value::Null,
            "cycles": Value::Null,
            "instructions": Value::Null,
            "llc_misses": Value::Null,
            "branch_misses": Value::Null,
            "dtlb_loads": Value::Null,
            "dtlb_load_misses": Value::Null,
            "dtlb_store_misses": Value::Null,
            "dtlb_load_miss_rate": Value::Null,
            "llc_misses_per_instruction": Value::Null,
            "counter_status": Value::Null,
            "unavailable_counters": Value::Null,
            "instrumentation": instrumentation,
            "threads": Value::Null,
            "top_threads": Value::Null,
            "processes": Value::Null,
            "top_processes": Value::Null,
            "location": "pmu_windows",
        }));
    };
    let config_available = config
        .as_ref()
        .and_then(|value| value.get("available"))
        .and_then(Value::as_bool);
    let available = config_available.unwrap_or_else(|| row.has_usable_policy_counters());
    let reason = config
        .as_ref()
        .and_then(|value| value.get("reason"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if available {
                "pmu_windows row present".to_string()
            } else {
                "pmu_windows row has no usable hardware counters".to_string()
            }
        });
    let ratio = match (row.llc_misses, row.instructions) {
        (Some(llc), Some(instructions)) if instructions > 0 => {
            Some(llc as f64 / instructions as f64)
        }
        _ => None,
    };
    let dtlb_load_miss_rate = match (row.dtlb_load_misses, row.dtlb_loads) {
        (Some(misses), Some(loads)) if loads > 0 => Some(misses as f64 / loads as f64),
        _ => None,
    };
    Ok(json!({
        "implemented": true,
        "phase": 4,
        "available": available,
        "reason": reason,
        "ipc": row.ipc_or_compute(),
        "cycles": row.cycles,
        "instructions": row.instructions,
        "llc_misses": row.llc_misses,
        "branch_misses": row.branch_misses,
        "dtlb_loads": row.dtlb_loads,
        "dtlb_load_misses": row.dtlb_load_misses,
        "dtlb_store_misses": row.dtlb_store_misses,
        "dtlb_load_miss_rate": dtlb_load_miss_rate,
        "llc_misses_per_instruction": ratio,
        "instrumentation": instrumentation,
        "unavailable_counters": unavailable_counters(config.as_ref()),
        "duration_ms": config.as_ref().and_then(|value| value.get("duration_ms")).cloned().unwrap_or(Value::Null),
        "threads_targeted": config.as_ref().and_then(|value| value.get("threads_targeted")).cloned().unwrap_or(Value::Null),
        "threads_opened": config.as_ref().and_then(|value| value.get("threads_opened")).cloned().unwrap_or(Value::Null),
        "threads_failed": config.as_ref().and_then(|value| value.get("threads_failed")).cloned().unwrap_or(Value::Null),
        "vendor": config.as_ref().and_then(|value| value.get("vendor")).cloned().unwrap_or(Value::Null),
        "virtualization": config.as_ref().and_then(|value| value.get("virtualization")).cloned().unwrap_or(Value::Null),
        "perf_event_paranoid": config.as_ref().and_then(|value| value.get("perf_event_paranoid")).cloned().unwrap_or(Value::Null),
        "counter_status": config.as_ref().and_then(|value| value.get("counter_status")).cloned().unwrap_or(Value::Null),
        "threads": config.as_ref().and_then(|value| value.get("threads")).cloned().unwrap_or(Value::Null),
        "top_threads": config.as_ref().and_then(|value| value.get("top_threads")).cloned().unwrap_or(Value::Null),
        "processes": config.as_ref().and_then(|value| value.get("processes")).cloned().unwrap_or(Value::Null),
        "top_processes": config.as_ref().and_then(|value| value.get("top_processes")).cloned().unwrap_or(Value::Null),
        "location": "pmu_windows + sessions.config_json.pmu",
    }))
}

/// JFR GC/safepoint/method-timing KPIs from `sessions.config_json.jfr`.
pub(crate) fn jfr_overview(config_json: &str) -> Value {
    match jprof_common::jfr_config_from_json(config_json) {
        Some(jfr) => json!({
            "implemented": true,
            "phase": 4,
            "enabled": jfr.get("enabled").cloned().unwrap_or(Value::Bool(false)),
            "available": jfr.get("available").cloned().unwrap_or(Value::Bool(false)),
            "reason": jfr.get("reason").cloned().unwrap_or(Value::Null),
            "target_pids": jfr.get("target_pids").cloned().unwrap_or(Value::Null),
            "captured_pids": jfr.get("captured_pids").cloned().unwrap_or(Value::Null),
            "duration_ms": jfr.get("duration_ms").cloned().unwrap_or(Value::Null),
            "jdk_versions": jfr.get("jdk_versions").cloned().unwrap_or(Value::Null),
            "gc_phase_pause": jfr.get("gc_phase_pause").cloned().unwrap_or(Value::Null),
            "safepoint": jfr.get("safepoint").cloned().unwrap_or(Value::Null),
            "method_timing": jfr.get("method_timing").cloned().unwrap_or(Value::Null),
            "execution_samples": jfr.get("execution_samples").cloned().unwrap_or(Value::Null),
            "allocation_samples": jfr.get("allocation_samples").cloned().unwrap_or(Value::Null),
            "monitor_enter": jfr.get("monitor_enter").cloned().unwrap_or(Value::Null),
            "virtual_thread_pinned": jfr.get("virtual_thread_pinned").cloned().unwrap_or(Value::Null),
            "heap": jfr.get("heap").cloned().unwrap_or(Value::Null),
            "cputime": jfr.get("cputime").cloned().unwrap_or(Value::Null),
            "custom_events": jfr.get("custom_events").cloned().unwrap_or(Value::Null),
            "custom_pairs": jfr.get("custom_pairs").cloned().unwrap_or(Value::Null),
            "custom_series": jfr.get("custom_series").cloned().unwrap_or(Value::Null),
            "top_methods": jfr.get("top_methods").cloned().unwrap_or(Value::Null),
            "top_stacks": jfr.get("top_stacks").cloned().unwrap_or(Value::Null),
            "per_jvm": jfr.get("per_jvm").cloned().unwrap_or(Value::Null),
            "location": "sessions.config_json.jfr",
        }),
        None => json!({
            "implemented": true,
            "phase": 4,
            "enabled": false,
            "available": false,
            "reason": "JFR capture was not enabled for this session (pass enable_jfr=true / --jfr)",
            "gc_phase_pause": Value::Null,
            "safepoint": Value::Null,
            "method_timing": Value::Null,
            "execution_samples": Value::Null,
            "allocation_samples": Value::Null,
            "monitor_enter": Value::Null,
            "virtual_thread_pinned": Value::Null,
            "heap": Value::Null,
            "cputime": Value::Null,
            "custom_events": Value::Null,
            "custom_pairs": Value::Null,
            "custom_series": Value::Null,
            "top_methods": Value::Null,
            "top_stacks": Value::Null,
            "location": "sessions.config_json.jfr",
        }),
    }
}

/// Read the full target set from `sessions.config_json` (fallback: the primary
/// pid from `sessions.pid`, which is what pre-multi-PID sessions contain).
pub(crate) fn target_pids_from_config(config_json: &str, pid: i64) -> Vec<i64> {
    let value: Value = serde_json::from_str(config_json).unwrap_or(Value::Null);
    let mut pids: Vec<i64> = value
        .get("target_pids")
        .and_then(Value::as_array)
        .map(|pids| {
            pids.iter()
                .filter_map(Value::as_u64)
                .map(|pid| pid as i64)
                .collect()
        })
        .unwrap_or_default();
    if pids.is_empty() {
        pids.push(pid);
    }
    pids
}

/// Producer -> consumer handoff latency KPIs for `get_overview`.
pub(crate) fn handoff_overview(conn: &Connection, session_id: &str) -> Result<Value> {
    let (pair_count, total_count, total_ns): (i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(count), 0), COALESCE(SUM(total_ns), 0)
             FROM handoff_latency WHERE session_id = ?1",
            params![session_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .context("aggregating handoff_latency")?;
    let rows = jprof_common::load_handoff_latency(conn, session_id, 5)?;
    let top_pairs: Vec<Value> = rows.iter().map(handoff_pair_json).collect();
    Ok(json!({
        "implemented": true,
        "pairs": pair_count,
        "count": total_count,
        "total_ns": total_ns,
        "total_ms": total_ns as f64 / 1_000_000.0,
        "avg_ns": if total_count > 0 { total_ns as f64 / total_count as f64 } else { 0.0 },
        "top_pairs": top_pairs,
        "percentile_estimation": "log2(ns) buckets: bucket i covers [2^i, 2^(i+1)); linear interpolation inside the bucket",
        "consumer_tgid_resolution": "resolved from /proc/<tid>/status at window drain; falls back to the tid if the task already exited",
    }))
}

pub(crate) fn handoff_pair_json(row: &jprof_common::HandoffLatencyRow) -> Value {
    json!({
        "producer_tgid": row.producer_tgid,
        "consumer_tgid": row.consumer_tgid,
        "producer_tid": row.producer_tid,
        "consumer_tid": row.consumer_tid,
        "count": row.count,
        "total_ns": row.total_ns,
        "avg_ns": row.avg_ns(),
        "avg_us": row.avg_ns() / 1_000.0,
        "max_ns": row.max_ns,
        "max_us": row.max_ns as f64 / 1_000.0,
        "p50_ns": jprof_common::handoff_percentile_ns(&row.histogram, 50.0),
        "p99_ns": jprof_common::handoff_percentile_ns(&row.histogram, 99.0),
    })
}

/// Page-cache / block-I/O counters persisted in `sessions.config_json`.
#[derive(Debug, Clone, Default)]
pub(crate) struct UringSummary {
    pub(crate) uring_dropped_events: u64,
    pub(crate) uring_stack_failures: u64,
    pub(crate) uring_stack_lookup_missing: u64,
    pub(crate) page_cache_completions: u64,
    pub(crate) block_io_completions: u64,
    pub(crate) async_wq_completions: u64,
    pub(crate) block_issues: u64,
    pub(crate) block_completions: u64,
    pub(crate) block_total_latency_ns: u64,
    pub(crate) unmatched_block_completions: u64,
}

pub(crate) struct UringOverview {
    pub(crate) count: i64,
    pub(crate) uring_dropped_events: u64,
    pub(crate) uring_stack_failures: u64,
    pub(crate) uring_stack_lookup_missing: u64,
    pub(crate) p50_us: Option<f64>,
    pub(crate) p95_us: Option<f64>,
    pub(crate) p99_us: Option<f64>,
    pub(crate) max_us: Option<f64>,
    pub(crate) io_wq_fallback_count: i64,
    pub(crate) buckets: usize,
    pub(crate) opcodes: Vec<i64>,
    pub(crate) summary: UringSummary,
}

/// Block I/O stitch diagnostics shared by `get_overview`, `get_session_details`
/// and `get_uring_outliers` so the three views cannot drift.
pub(crate) fn block_stitch_json(
    summary: &UringSummary,
    aggregate: &jprof_common::UringOutlierAggregate,
) -> Value {
    json!({
        "block_issues": summary.block_issues,
        "block_completions": summary.block_completions,
        "unmatched_block_completions": summary.unmatched_block_completions,
        "outliers_with_block_latency": aggregate.outliers_with_block_latency(),
        "outliers_without_block_latency": aggregate.null_block_latency_outliers,
        "block_latency_note": "block_latency_ns is null when the block layer was not observed for this request (a page-cache hit or unstitched block_rq issue/complete); null is not a zero latency",
    })
}

pub(crate) fn uring_overview(conn: &Connection, session_id: &str) -> Result<UringOverview> {
    let histogram = jprof_common::load_uring_histograms(conn, session_id)?;
    let summary = uring_summary(conn, session_id)?;
    let count = jprof_common::histogram_total(&histogram);
    let mut io_wq_fallback_count = jprof_common::async_wq_fallback_count(&histogram);
    if io_wq_fallback_count == 0 {
        io_wq_fallback_count = i64::try_from(summary.async_wq_completions).unwrap_or(i64::MAX);
    }
    Ok(UringOverview {
        count,
        uring_dropped_events: summary.uring_dropped_events,
        uring_stack_failures: summary.uring_stack_failures,
        uring_stack_lookup_missing: summary.uring_stack_lookup_missing,
        p50_us: jprof_common::percentile_us(&histogram, 50.0),
        p95_us: jprof_common::percentile_us(&histogram, 95.0),
        p99_us: jprof_common::percentile_us(&histogram, 99.0),
        max_us: jprof_common::histogram_max_us(&histogram),
        io_wq_fallback_count,
        buckets: histogram.len(),
        opcodes: jprof_common::histogram_opcodes(&histogram),
        summary,
    })
}

pub(crate) fn uring_note(overview: &UringOverview) -> &'static str {
    if overview.count == 0 && overview.summary.block_issues == 0 {
        "no io_uring completions were captured for this session"
    } else {
        "percentiles are interpolated from the persisted log2 histogram; max is the highest bucket upper bound"
    }
}

pub(crate) fn uring_summary(conn: &Connection, session_id: &str) -> Result<UringSummary> {
    let config_json: String = conn
        .query_row(
            "SELECT config_json FROM sessions WHERE id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .with_context(|| format!("loading config_json for {session_id}"))?;
    let value: Value = serde_json::from_str(&config_json).unwrap_or(Value::Null);
    let Some(summary) = value.get("io_uring_summary") else {
        return Ok(UringSummary::default());
    };
    let u64_field = |name: &str| {
        summary
            .get(name)
            .and_then(Value::as_u64)
            .unwrap_or_default()
    };
    Ok(UringSummary {
        uring_dropped_events: u64_field("uring_dropped_events"),
        uring_stack_failures: u64_field("uring_stack_failures"),
        uring_stack_lookup_missing: u64_field("uring_stack_lookup_missing"),
        page_cache_completions: u64_field("page_cache_completions"),
        block_io_completions: u64_field("block_io_completions"),
        async_wq_completions: u64_field("async_wq_completions"),
        block_issues: u64_field("block_issues"),
        block_completions: u64_field("block_completions"),
        block_total_latency_ns: u64_field("block_total_latency_ns"),
        unmatched_block_completions: u64_field("unmatched_block_completions"),
    })
}

/// Build the `get_uring_outliers` response for MCP tool #6.
///
/// The page is the slowest `limit` rows starting at `offset`; the
/// `stack_aggregate` is computed over *every* persisted outlier so the caller
/// can see the JUring/JDK frame distribution without transferring 120k rows.
pub fn uring_outliers(
    conn: &Connection,
    session_id: &str,
    limit: u32,
    offset: u32,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    if limit == 0 || limit > MAX_URING_OUTLIERS {
        bail!("limit must be between 1 and {MAX_URING_OUTLIERS}");
    }
    if offset > MAX_URING_OUTLIER_OFFSET {
        bail!("offset must be at most {MAX_URING_OUTLIER_OFFSET}");
    }
    let rows = jprof_common::load_uring_outliers_page(conn, session_id, limit, offset)?;
    let aggregate = jprof_common::aggregate_uring_outlier_stacks(conn, session_id)?;
    let summary = uring_summary(conn, session_id)?;
    let total = i64::try_from(aggregate.total_outliers).unwrap_or(i64::MAX);
    let outliers: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "opcode": row.opcode,
                "latency_us": row.latency_ns as f64 / 1000.0,
                "latency_ns": row.latency_ns,
                "went_async_wq": row.went_async_wq,
                "block_latency_ns": row.block_latency_ns,
                "block_latency_us": row.block_latency_ns.map(|ns| ns as f64 / 1000.0),
                "block_latency_stitched": row.block_latency_ns.is_some(),
                "user_data": row.user_data,
                "submit_tid": row.submit_tid,
                "submit_ts_ns": row.submit_ts_ns,
                "complete_ts_ns": row.complete_ts_ns,
                "submit_stack_text": row.submit_stack_text,
                "submit_stack_source": row.submit_stack_source,
                "res": row.res,
            })
        })
        .collect();
    let returned = outliers.len() as u32;
    let next = offset.saturating_add(returned);
    let next_offset = if u64::from(next) < aggregate.total_outliers {
        Some(next)
    } else {
        None
    };
    Ok(json!({
        "session_id": session_id,
        "limit": limit,
        "offset": offset,
        "count": outliers.len(),
        "returned": outliers.len(),
        "next_offset": next_offset,
        "total_outliers": total,
        "stack_aggregate": aggregate.to_json(),
        "block_stitch": block_stitch_json(&summary, &aggregate),
        "outliers": outliers,
    }))
}

fn top_threads(
    conn: &Connection,
    session_id: &str,
    kind: &str,
    order_by_time: bool,
) -> Result<Vec<ThreadKpi>> {
    let order = if order_by_time {
        "total_ns DESC, samples DESC"
    } else {
        "samples DESC, total_ns DESC"
    };
    let sql = format!(
        "SELECT tid, thread_name, SUM(sample_count) AS samples, SUM(total_ns) AS total_ns
         FROM folded_stacks
         WHERE session_id = ?1 AND kind = ?2
         GROUP BY tid, thread_name
         ORDER BY {order}
         LIMIT 5"
    );
    let mut stmt = conn
        .prepare(&sql)
        .with_context(|| format!("preparing top-{kind} threads query"))?;
    let rows = stmt
        .query_map(params![session_id, kind], |row| {
            Ok(ThreadKpi {
                tid: row.get(0)?,
                thread_name: row.get(1)?,
                sample_count: row.get(2)?,
                total_ns: row.get(3)?,
            })
        })
        .with_context(|| format!("querying top-{kind} threads"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading top-thread rows")?;
    Ok(rows)
}

fn thread_json(thread: ThreadKpi, population: i64, by_time: bool) -> Value {
    let pct = if population > 0 {
        if by_time {
            thread.total_ns as f64 * 100.0 / population as f64
        } else {
            thread.sample_count as f64 * 100.0 / population as f64
        }
    } else {
        0.0
    };
    json!({
        "tid": thread.tid,
        "thread_name": thread.thread_name,
        "sample_count": thread.sample_count,
        "total_ns": thread.total_ns,
        "total_ms": thread.total_ns as f64 / 1_000_000.0,
        "pct": pct,
    })
}

pub(crate) fn psi_overview(conn: &Connection, session_id: &str) -> Result<Value> {
    let mut obj = serde_json::Map::new();
    for resource in crate::psi::RESOURCES {
        let mut stmt = conn
            .prepare(
                "SELECT ts_mono_ns, some_avg10, full_avg10, some_total_us, full_total_us
                 FROM psi_samples
                 WHERE session_id = ?1 AND resource = ?2
                 ORDER BY ts_mono_ns ASC",
            )
            .context("preparing PSI overview query")?;
        let rows = stmt
            .query_map(params![session_id, resource], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, f64>(1)?,
                    row.get::<_, Option<f64>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            })
            .context("querying PSI overview")?
            .collect::<rusqlite::Result<Vec<_>>>()
            .context("reading PSI rows")?;

        let value = if rows.is_empty() {
            json!({
                "samples": 0,
                "some_total_us_delta": Value::Null,
                "max_some_avg10": Value::Null,
                "max_full_avg10": Value::Null,
                "last_ts_mono_ns": Value::Null,
            })
        } else {
            let first = rows.first().expect("non-empty");
            let last = rows.last().expect("non-empty");
            let max_some = rows
                .iter()
                .map(|row| row.1)
                .fold(f64::NEG_INFINITY, f64::max);
            let max_full = rows
                .iter()
                .filter_map(|row| row.2)
                .fold(None::<f64>, |acc, v| Some(acc.map_or(v, |a| a.max(v))));
            json!({
                "samples": rows.len(),
                "some_total_us_delta": (last.3 - first.3).max(0),
                "some_total_us_first": first.3,
                "some_total_us_last": last.3,
                "max_some_avg10": max_some,
                "max_full_avg10": max_full,
                "last_ts_mono_ns": last.0,
            })
        };
        obj.insert(resource.to_string(), value);
    }
    Ok(Value::Object(obj))
}

/// Build the pruned folded-stack response for MCP tool #4.
///
/// `total_samples` is the population *after* `thread_filter`, before
/// `frame_prefix`/`min_pct` pruning; `pruned_pct` is the share of that
/// population dropped by the frame threshold.
pub fn folded_stacks(
    conn: &Connection,
    session_id: &str,
    kind: &str,
    thread_filter: Option<&str>,
    frame_prefix: Option<&str>,
    min_pct: f64,
) -> Result<Value> {
    ensure_session(conn, session_id)?;
    if kind == "jfr_cpu" {
        return jfr_cputime_folded_stacks(conn, session_id, thread_filter, frame_prefix, min_pct);
    }
    if !KINDS.contains(&kind) {
        bail!(
            "invalid kind {kind:?}; expected one of {}, jfr_cpu (JEP 509 CPU-time samples)",
            KINDS.join(", ")
        );
    }
    if !(0.0..=100.0).contains(&min_pct) || !min_pct.is_finite() {
        bail!("min_pct must be between 0 and 100");
    }

    let mut stmt = conn
        .prepare(
            "SELECT tid, thread_name, stack_text, sample_count, total_ns
             FROM folded_stacks
             WHERE session_id = ?1 AND kind = ?2
             ORDER BY sample_count DESC, total_ns DESC",
        )
        .context("preparing folded-stack query")?;
    let rows = stmt
        .query_map(params![session_id, kind], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })
        .context("querying folded stacks")?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading folded-stack rows")?;

    let filtered: Vec<_> = rows
        .into_iter()
        .filter(|(tid, thread_name, _, _, _)| match thread_filter {
            None => true,
            Some(filter) => match filter.trim().parse::<i64>() {
                Ok(wanted_tid) => *tid == wanted_tid,
                Err(_) => thread_name
                    .to_lowercase()
                    .contains(&filter.trim().to_lowercase()),
            },
        })
        .collect();

    let total_samples: i64 = filtered.iter().map(|row| row.3).sum();
    let prefix = frame_prefix.unwrap_or("");
    let mut lines = Vec::new();
    let mut returned_samples = 0i64;
    let mut returned_rows = 0usize;
    for (_tid, _thread, stack_text, sample_count, _total_ns) in &filtered {
        let pct = if total_samples > 0 {
            *sample_count as f64 * 100.0 / total_samples as f64
        } else {
            0.0
        };
        if pct < min_pct {
            continue;
        }
        if !prefix.is_empty() && !stack_text.split(';').any(|frame| frame.starts_with(prefix)) {
            continue;
        }
        lines.push(format!("{stack_text} {sample_count}"));
        returned_samples += *sample_count;
        returned_rows += 1;
    }

    let pruned_pct = if total_samples > 0 {
        (total_samples - returned_samples) as f64 * 100.0 / total_samples as f64
    } else {
        0.0
    };

    Ok(json!({
        "session_id": session_id,
        "kind": kind,
        "thread_filter": thread_filter,
        "frame_prefix": frame_prefix,
        "min_pct": min_pct,
        "total_samples": total_samples,
        "returned_samples": returned_samples,
        "returned_rows": returned_rows,
        "pruned_pct": pruned_pct,
        "lines": lines,
        // JEP 509 is a separate sampling mechanism; surface its availability
        // here so a CPU-folding reader never mistakes a missing JFR channel for
        // zero CPU time.
        "jfr_cputime": if kind == "cpu" { jfr_cputime_summary(conn, session_id)? } else { Value::Null },
    }))
}

fn session_config_for_stacks(conn: &Connection, session_id: &str) -> Result<String> {
    Ok(conn.query_row(
        "SELECT config_json FROM sessions WHERE id = ?1",
        params![session_id],
        |row| row.get(0),
    )?)
}

fn jfr_cputime_json(conn: &Connection, session_id: &str) -> Result<Value> {
    let config_json = session_config_for_stacks(conn, session_id)?;
    Ok(jprof_common::jfr_config_from_json(&config_json)
        .and_then(|jfr| jfr.get("cputime").cloned())
        .unwrap_or(Value::Null))
}

fn jfr_cputime_summary(conn: &Connection, session_id: &str) -> Result<Value> {
    let cputime = jfr_cputime_json(conn, session_id)?;
    if cputime.is_null() {
        return Ok(json!({
            "available": false,
            "reason": "this session did not record a JFR cputime block (JFR was not enabled or the session predates JEP 509 support)",
            "kind": "jfr_cpu",
        }));
    }
    Ok(json!({
        "available": cputime.get("available").cloned().unwrap_or(Value::Bool(false)),
        "reason": cputime.get("reason").cloned().unwrap_or(Value::Null),
        "sample_count": cputime.get("sample_count").cloned().unwrap_or(Value::Null),
        "lost_samples": cputime.get("lost_samples").cloned().unwrap_or(Value::Null),
        "lost_events": cputime.get("lost_events").cloned().unwrap_or(Value::Null),
        "sampling_period": cputime.get("sampling_period").cloned().unwrap_or(Value::Null),
        "kind": "jfr_cpu",
        "hint": "pass kind=\"jfr_cpu\" to get_folded_stacks for the JEP 509 folded stacks",
    }))
}

/// `kind = "jfr_cpu"` view: folded `jdk.CPUTimeSample` stacks persisted in
/// `sessions.config_json.jfr.cputime`.  JFR's per-thread stacks are aggregated
/// globally, so `thread_filter` is rejected rather than ignored.
fn jfr_cputime_folded_stacks(
    conn: &Connection,
    session_id: &str,
    thread_filter: Option<&str>,
    frame_prefix: Option<&str>,
    min_pct: f64,
) -> Result<Value> {
    if !(0.0..=100.0).contains(&min_pct) || !min_pct.is_finite() {
        bail!("min_pct must be between 0 and 100");
    }
    if thread_filter.is_some() {
        bail!(
            "thread_filter is not supported for kind \"jfr_cpu\": jdk.CPUTimeSample stacks are \
             aggregated across threads; omit thread_filter"
        );
    }
    let cputime = jfr_cputime_json(conn, session_id)?;
    if cputime.is_null() {
        return Ok(json!({
            "session_id": session_id,
            "kind": "jfr_cpu",
            "available": false,
            "reason": "this session did not record a JFR cputime block (JFR was not enabled or the session predates JEP 509 support)",
            "thread_filter": thread_filter,
            "frame_prefix": frame_prefix,
            "min_pct": min_pct,
            "total_samples": 0,
            "returned_samples": 0,
            "returned_rows": 0,
            "pruned_pct": 0.0,
            "lines": [],
        }));
    }
    let available = cputime
        .get("available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let total_samples = cputime
        .get("sample_count")
        .or_else(|| cputime.get("event_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as i64;
    let prefix = frame_prefix.unwrap_or("");
    let mut lines = Vec::new();
    let mut returned_samples = 0i64;
    let mut returned_rows = 0usize;
    let mut push_stack = |text: &str, samples: i64| {
        let pct = if total_samples > 0 {
            samples as f64 * 100.0 / total_samples as f64
        } else {
            0.0
        };
        if pct < min_pct {
            return;
        }
        if !prefix.is_empty() && !text.split(';').any(|frame| frame.starts_with(prefix)) {
            return;
        }
        lines.push(format!("{text} {samples}"));
        returned_samples += samples;
        returned_rows += 1;
    };
    if let Some(stacks) = cputime.get("top_stacks").and_then(Value::as_array) {
        for stack in stacks {
            let Some(text) = stack.get("stack").and_then(Value::as_str) else {
                continue;
            };
            let samples = stack.get("samples").and_then(Value::as_i64).unwrap_or(0);
            push_stack(text, samples);
        }
    } else if let Some(stacks) = cputime.get("stacks").and_then(Value::as_object) {
        // Tolerate a persisted summary that stored the full stack -> count map
        // instead of the bounded top_stacks array.
        let mut stacks: Vec<(&String, i64)> = stacks
            .iter()
            .map(|(stack, samples)| (stack, samples.as_i64().unwrap_or(0)))
            .collect();
        stacks.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        for (text, samples) in stacks.into_iter().take(20) {
            push_stack(text, samples);
        }
    }
    let pruned_pct = if total_samples > 0 {
        (total_samples - returned_samples) as f64 * 100.0 / total_samples as f64
    } else {
        0.0
    };
    Ok(json!({
        "session_id": session_id,
        "kind": "jfr_cpu",
        "available": available,
        "reason": cputime.get("reason").cloned().unwrap_or(Value::Null),
        "thread_filter": thread_filter,
        "frame_prefix": frame_prefix,
        "min_pct": min_pct,
        "total_samples": total_samples,
        "returned_samples": returned_samples,
        "returned_rows": returned_rows,
        "pruned_pct": pruned_pct,
        "lines": lines,
        "lost_samples": cputime.get("lost_samples").cloned().unwrap_or(Value::Null),
        "lost_events": cputime.get("lost_events").cloned().unwrap_or(Value::Null),
        "sampling_period": cputime.get("sampling_period").cloned().unwrap_or(Value::Null),
        "source": "sessions.config_json.jfr.cputime",
        "note": "stacks come from jdk.CPUTimeSample (JEP 509, Linux + JDK 25+); at most the top 20 folded stacks are persisted, and JFR does not attach a per-sample duration so no nanoseconds are invented",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psi::{PsiReading, PsiSample};
    use jprof_common::{
        create_session, finish_session, insert_folded_stacks, insert_handoff_latency,
        insert_uring_histograms, insert_uring_outliers, open_db, EnvSnapshot, FoldedStackRow,
        HandoffLatencyRow, UringHistogramRow, UringOutlierRow, HANDOFF_BUCKETS,
    };

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    fn seed(conn: &mut Connection) -> String {
        let session = create_session(
            conn,
            4242,
            Some("overview-test"),
            &json!({"command": "test"}),
            &env(),
        )
        .unwrap();
        insert_folded_stacks(
            conn,
            &session.id,
            &[
                FoldedStackRow {
                    kind: "cpu".into(),
                    tid: 10,
                    thread_name: "main".into(),
                    stack_text: "pkg.C.m(C.java:1)".into(),
                    sample_count: 90,
                    total_ns: 9_000_000,
                },
                FoldedStackRow {
                    kind: "cpu".into(),
                    tid: 11,
                    thread_name: "worker".into(),
                    stack_text: "pkg.C.w(C.java:2);pkg.C.x(C.java:3)[inlined]".into(),
                    sample_count: 10,
                    total_ns: 1_000_000,
                },
                FoldedStackRow {
                    kind: "off_cpu".into(),
                    tid: 10,
                    thread_name: "main".into(),
                    stack_text: "syscall;futex".into(),
                    sample_count: 3,
                    total_ns: 7_500_000,
                },
            ],
        )
        .unwrap();
        insert_psi_samples(
            conn,
            &session.id,
            &[
                PsiSample {
                    ts_mono_ns: 1_000,
                    reading: PsiReading {
                        resource: "cpu".into(),
                        some_avg10: 1.0,
                        full_avg10: None,
                        some_total_us: 100,
                        full_total_us: None,
                    },
                },
                PsiSample {
                    ts_mono_ns: 2_000,
                    reading: PsiReading {
                        resource: "cpu".into(),
                        some_avg10: 4.0,
                        full_avg10: None,
                        some_total_us: 350,
                        full_total_us: None,
                    },
                },
                PsiSample {
                    ts_mono_ns: 2_000,
                    reading: PsiReading {
                        resource: "memory".into(),
                        some_avg10: 2.0,
                        full_avg10: Some(0.5),
                        some_total_us: 50,
                        full_total_us: Some(20),
                    },
                },
            ],
        )
        .unwrap();
        let mut histogram = vec![0i64; HANDOFF_BUCKETS];
        histogram[10] = 8; // [1024, 2048) ns
        insert_handoff_latency(
            conn,
            &session.id,
            &[HandoffLatencyRow {
                producer_tgid: 10,
                consumer_tgid: 20,
                producer_tid: 11,
                consumer_tid: 21,
                count: 8,
                total_ns: 12_000,
                max_ns: 2_000,
                histogram,
            }],
        )
        .unwrap();
        finish_session(conn, &session.id, 10_000_000, 7).unwrap();
        session.id
    }

    fn in_memory() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        jprof_common::init_schema(&conn).unwrap();
        let sid = seed(&mut conn);
        assert!(!sid.is_empty());
        conn
    }

    #[test]
    fn overview_reports_kpis_and_unimplemented_phases() {
        let conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        let overview = session_overview(&conn, &sid).unwrap();
        assert_eq!(overview["cpu"]["sample_count"], 100);
        assert_eq!(overview["off_cpu"]["total_ms"], 7.5);
        assert_eq!(overview["dropped_events"], 7);
        assert_eq!(overview["io_uring"]["p50_us"], Value::Null);
        assert_eq!(overview["io_uring"]["io_wq_fallback_count"], 0);
        assert_eq!(overview["pmu"]["ipc"], Value::Null);
        assert_eq!(overview["io_uring"]["outlier_stacks"]["total_outliers"], 0);
        assert_eq!(overview["io_uring"]["outlier_stacks"]["resolved_pct"], 0.0);
        assert_eq!(overview["io_uring"]["unmatched_block_completions"], 0);
        assert_eq!(overview["pmu"]["implemented"], true);
        assert_eq!(overview["pmu"]["available"], false);
        assert!(overview["pmu"]["reason"]
            .as_str()
            .unwrap()
            .contains("pmu_windows"));
        assert_eq!(overview["futex"]["count"], 0);
        assert!(overview["jfr"]["available"] == false);
        assert!(overview["jfr"]["reason"]
            .as_str()
            .unwrap()
            .contains("not enabled"));
        assert_eq!(overview["jfr"]["execution_samples"], Value::Null);
        assert_eq!(overview["jfr"]["top_methods"], Value::Null);
        assert_eq!(overview["psi"]["cpu"]["some_total_us_delta"], 250);
        assert_eq!(overview["psi"]["cpu"]["max_some_avg10"], 4.0);
        assert_eq!(overview["psi"]["memory"]["max_full_avg10"], 0.5);
        assert_eq!(overview["psi"]["io"]["samples"], 0);
        assert_eq!(overview["cpu"]["top_threads"][0]["thread_name"], "main");
        assert_eq!(overview["cpu"]["top_threads"][0]["sample_count"], 90);
        assert_eq!(overview["off_cpu"]["top_threads"][0]["total_ns"], 7_500_000);
        assert_eq!(overview["target_pids"], json!([4242]));
        assert_eq!(overview["handoffs"]["implemented"], true);
        assert_eq!(overview["handoffs"]["pairs"], 1);
        assert_eq!(overview["handoffs"]["count"], 8);
        assert_eq!(overview["handoffs"]["top_pairs"][0]["producer_tgid"], 10);
        assert_eq!(overview["handoffs"]["top_pairs"][0]["consumer_tgid"], 20);
        assert_eq!(overview["handoffs"]["top_pairs"][0]["avg_ns"], 1_500.0);
        assert_eq!(overview["handoffs"]["top_pairs"][0]["max_ns"], 2_000);
        assert!(
            overview["handoffs"]["top_pairs"][0]["p50_ns"]
                .as_f64()
                .unwrap()
                > 0.0
        );
    }

    #[test]
    fn folded_stacks_prunes_below_min_pct_and_reports_percentage() {
        let conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        let result = folded_stacks(&conn, &sid, "cpu", None, None, 20.0).unwrap();
        assert_eq!(result["total_samples"], 100);
        assert_eq!(result["returned_samples"], 90);
        assert_eq!(result["returned_rows"], 1);
        assert_eq!(result["pruned_pct"], 10.0);
        let lines = result["lines"].as_array().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0], "pkg.C.m(C.java:1) 90");
    }

    #[test]
    fn folded_stacks_filters_by_thread_and_frame_prefix() {
        let conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        let by_tid = folded_stacks(&conn, &sid, "cpu", Some("11"), None, 0.0).unwrap();
        assert_eq!(by_tid["total_samples"], 10);
        assert_eq!(by_tid["returned_rows"], 1);
        assert!(by_tid["lines"][0].as_str().unwrap().contains("[inlined]"));

        let by_name = folded_stacks(&conn, &sid, "cpu", Some("MAIN"), None, 0.0).unwrap();
        assert_eq!(by_name["total_samples"], 90);

        let by_prefix = folded_stacks(&conn, &sid, "cpu", None, Some("pkg.C.w"), 0.0).unwrap();
        assert_eq!(by_prefix["returned_rows"], 1);
        assert_eq!(by_prefix["total_samples"], 100);
        assert_eq!(by_prefix["returned_samples"], 10);
    }

    #[test]
    fn folded_stacks_validates_kind_and_min_pct() {
        let conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        assert!(folded_stacks(&conn, &sid, "bogus", None, None, 0.5).is_err());
        assert!(folded_stacks(&conn, &sid, "cpu", None, None, -1.0).is_err());
        assert!(folded_stacks(&conn, "missing", "cpu", None, None, 0.5).is_err());
    }

    #[test]
    fn overview_reports_uring_percentiles_fallbacks_and_counters() {
        let mut conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        insert_uring_histograms(
            &mut conn,
            &sid,
            &[
                UringHistogramRow {
                    opcode: 22,
                    bucket_us: 8,
                    count: 100,
                    async_worker_count: 0,
                },
                UringHistogramRow {
                    opcode: 3,
                    bucket_us: 1024,
                    count: 100,
                    async_worker_count: 1,
                },
            ],
        )
        .unwrap();
        insert_uring_outliers(
            &mut conn,
            &sid,
            &[UringOutlierRow {
                submit_ts_ns: 100,
                complete_ts_ns: 1_100,
                latency_ns: 1_000,
                opcode: 3,
                user_data: 9,
                submit_tid: 7,
                went_async_wq: true,
                block_latency_ns: Some(900),
                submit_stack_text: Some(
                    "[unknown]@0x1;libc.so.6;IoBench.main(IoBench.java:12)".into(),
                ),
                submit_stack_source: Some("bpf-ffm-unwind".into()),
                res: 0,
            }],
        )
        .unwrap();
        // Counter summary is stored in config_json, not a schema column.
        conn.execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            rusqlite::params![
                json!({
                    "io_uring_summary": {
                        "page_cache_completions": 100,
                        "block_io_completions": 100,
                        "async_wq_completions": 100,
                        "block_issues": 100,
                        "block_completions": 100,
                        "block_total_latency_ns": 5_000,
                        "unmatched_block_completions": 3
                    }
                })
                .to_string(),
                sid
            ],
        )
        .unwrap();

        let overview = session_overview(&conn, &sid).unwrap();
        assert_eq!(overview["io_uring"]["implemented"], true);
        assert_eq!(overview["io_uring"]["count"], 200);
        assert_eq!(overview["io_uring"]["p50_us"], 8.0);
        assert_eq!(overview["io_uring"]["p95_us"], 972.8);
        assert_eq!(overview["io_uring"]["p99_us"], 1013.76);
        assert_eq!(overview["io_uring"]["max_us"], 1024.0);
        assert_eq!(overview["io_uring"]["io_wq_fallback_count"], 100);
        assert_eq!(overview["io_uring"]["outlier_count"], 1);
        assert_eq!(overview["io_uring"]["page_cache_completions"], 100);
        assert_eq!(overview["io_uring"]["block_io_completions"], 100);
        assert_eq!(overview["io_uring"]["unmatched_block_completions"], 3);
        assert_eq!(
            overview["io_uring"]["block_stitch"]["unmatched_block_completions"],
            3
        );
        assert_eq!(overview["io_uring"]["outlier_stacks"]["total_outliers"], 1);
        assert_eq!(
            overview["io_uring"]["outlier_stacks"]["resolved_outliers"],
            1
        );
        assert_eq!(
            overview["io_uring"]["outlier_stacks"]["top_frames"][0]["method"],
            "IoBench.main"
        );
        assert_eq!(overview["pmu"]["ipc"], Value::Null);

        let outliers = uring_outliers(&conn, &sid, 10, 0).unwrap();
        assert_eq!(outliers["count"], 1);
        assert_eq!(outliers["offset"], 0);
        assert_eq!(outliers["total_outliers"], 1);
        assert_eq!(outliers["next_offset"], Value::Null);
        assert_eq!(outliers["outliers"][0]["opcode"], 3);
        assert_eq!(outliers["outliers"][0]["latency_us"], 1.0);
        assert_eq!(outliers["outliers"][0]["block_latency_us"], 0.9);
        assert_eq!(outliers["outliers"][0]["block_latency_stitched"], true);
        assert_eq!(outliers["outliers"][0]["went_async_wq"], true);
        assert_eq!(outliers["outliers"][0]["user_data"], 9);
        assert_eq!(
            outliers["outliers"][0]["submit_stack_text"],
            "[unknown]@0x1;libc.so.6;IoBench.main(IoBench.java:12)"
        );
        assert_eq!(
            outliers["outliers"][0]["submit_stack_source"],
            "bpf-ffm-unwind"
        );
        assert_eq!(
            outliers["stack_aggregate"]["submit_stack_sources"]["bpf-ffm-unwind"],
            1
        );
        assert_eq!(outliers["stack_aggregate"]["jvmti_entry_outliers"], 0);
        assert_eq!(outliers["stack_aggregate"]["resolved_pct"], 100.0);
        assert_eq!(outliers["stack_aggregate"]["resolved_frames"], 1);
        assert_eq!(outliers["stack_aggregate"]["unknown_frames"], 1);
        assert_eq!(outliers["block_stitch"]["block_issues"], 100);
        assert_eq!(outliers["block_stitch"]["unmatched_block_completions"], 3);
        assert!(uring_outliers(&conn, &sid, 0, 0).is_err());
        assert!(uring_outliers(&conn, &sid, MAX_URING_OUTLIERS + 1, 0).is_err());
        assert!(uring_outliers(&conn, &sid, 10, MAX_URING_OUTLIER_OFFSET + 1).is_err());
        assert!(uring_outliers(&conn, "missing", 10, 0).is_err());
    }

    #[test]
    fn uring_outlier_offset_pages_without_losing_the_full_aggregate() {
        let mut conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        let rows: Vec<UringOutlierRow> = (0..5)
            .map(|index| UringOutlierRow {
                submit_ts_ns: index,
                complete_ts_ns: index + 1,
                latency_ns: (index + 1) * 1_000,
                opcode: 4,
                user_data: index,
                submit_tid: 1,
                went_async_wq: false,
                block_latency_ns: None,
                submit_stack_text: Some(format!(
                    "com.acme.JUring.submitAndWaitForBatchResult(JUring.java:{})",
                    2400 + index
                )),
                submit_stack_source: Some("jvmti-entry".into()),
                res: 0,
            })
            .collect();
        insert_uring_outliers(&mut conn, &sid, &rows).unwrap();

        let first = uring_outliers(&conn, &sid, 2, 0).unwrap();
        assert_eq!(first["count"], 2);
        assert_eq!(first["next_offset"], 2);
        assert_eq!(first["outliers"][0]["latency_ns"], 5_000);
        assert_eq!(first["outliers"][0]["submit_stack_source"], "jvmti-entry");
        assert_eq!(first["stack_aggregate"]["total_outliers"], 5);
        assert_eq!(first["stack_aggregate"]["jvmti_entry_outliers"], 5);
        assert_eq!(
            first["stack_aggregate"]["submit_stack_sources"]["jvmti-entry"],
            5
        );
        assert_eq!(first["stack_aggregate"]["top_frames"][0]["count"], 5);

        let second = uring_outliers(&conn, &sid, 2, 2).unwrap();
        assert_eq!(second["offset"], 2);
        assert_eq!(second["outliers"][0]["latency_ns"], 3_000);
        assert_eq!(second["next_offset"], 4);
        // Same full-DB aggregate on every page.
        assert_eq!(second["stack_aggregate"], first["stack_aggregate"]);

        let last = uring_outliers(&conn, &sid, 2, 4).unwrap();
        assert_eq!(last["count"], 1);
        assert_eq!(last["next_offset"], Value::Null);
        let beyond = uring_outliers(&conn, &sid, 2, 100).unwrap();
        assert_eq!(beyond["count"], 0);
        assert_eq!(beyond["stack_aggregate"]["total_outliers"], 5);
    }

    #[test]
    fn overview_reports_phase4_pmu_futex_and_jfr() {
        use std::collections::BTreeMap;

        let mut conn = in_memory();
        let sid: String = conn
            .query_row("SELECT id FROM sessions LIMIT 1", [], |row| row.get(0))
            .unwrap();
        insert_folded_stacks(
            &mut conn,
            &sid,
            &[FoldedStackRow {
                kind: "futex".into(),
                tid: 42,
                thread_name: "LockBench-worker".into(),
                stack_text:
                    "libc.so.6;Unsafe.park;LockSupport.park;ReentrantLock.lock;LockBench.worker(LockBench.java:77)"
                        .into(),
                sample_count: 5,
                total_ns: 50_000_000,
            }],
        )
        .unwrap();
        let pmu = jprof_common::PmuCapture {
            availability: jprof_common::PmuAvailability {
                available: true,
                reason: "collected 2 events".into(),
                vendor: "intel".into(),
                virtualization: "none".into(),
                perf_event_paranoid: Some(1),
                target_pids: vec![4242],
                threads_targeted: 2,
                threads_opened: 2,
                threads_failed: 0,
                counters: BTreeMap::new(),
            },
            counters: jprof_common::PmuCounters {
                cycles: Some(1_000),
                instructions: Some(500),
                llc_misses: Some(20),
                branch_misses: Some(3),
                dtlb_loads: Some(400),
                dtlb_load_misses: Some(8),
                dtlb_store_misses: Some(2),
            },
            threads: BTreeMap::new(),
            thread_tgids: BTreeMap::new(),
            duration_ms: 5_000.0,
        };
        jprof_common::persist_pmu_window(&mut conn, &sid, &pmu).unwrap();
        let mut config: serde_json::Value = serde_json::from_str(
            &conn
                .query_row(
                    "SELECT config_json FROM sessions WHERE id = ?1",
                    params![sid],
                    |row| row.get::<_, String>(0),
                )
                .unwrap(),
        )
        .unwrap();
        config["pmu"] = pmu.to_json();
        config["jfr"] = json!({
            "enabled": true,
            "available": true,
            "reason": "JFR captured 1 of 1 target JVM(s)",
            "target_pids": [4242],
            "captured_pids": [4242],
            "duration_ms": 5000.0,
            "gc_phase_pause": {"count": 3, "total_ns": 3_000_000, "total_ms": 3.0, "max_ns": 2_000_000, "by_name": {}},
            "safepoint": {
                "begin": {"count": 2, "total_ns": 100_000, "total_ms": 0.1, "max_ns": 80_000, "by_name": {}},
                "end": {"count": 2, "total_ns": 20_000, "total_ms": 0.02, "max_ns": 12_000, "by_name": {}},
                "pause_total_ns": 100_000,
                "pause_total_ms": 0.1,
            },
            "method_timing": {"available": true, "reason": null, "max_methods": 5, "requested": [], "methods": []},
            "execution_samples": {
                "available": true,
                "reason": "parsed 8 jdk.ExecutionSample event(s)",
                "event_count": 8,
                "period": "10ms",
                "top_methods": [{"method": "Bench.run", "samples": 5, "inclusive_samples": 8}],
                "top_stacks": [{"stack": "Bench.main:1;Bench.run:2", "samples": 5}],
            },
            "top_methods": [{"method": "Bench.run", "samples": 5, "inclusive_samples": 8}],
            "top_stacks": [{"stack": "Bench.main:1;Bench.run:2", "samples": 5}],
        });
        conn.execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            params![config.to_string(), sid],
        )
        .unwrap();

        let overview = session_overview(&conn, &sid).unwrap();
        assert_eq!(overview["pmu"]["available"], true);
        assert_eq!(overview["pmu"]["ipc"], 0.5);
        assert_eq!(overview["pmu"]["cycles"], 1_000);
        assert_eq!(overview["pmu"]["instructions"], 500);
        assert_eq!(overview["pmu"]["llc_misses"], 20);
        assert_eq!(overview["pmu"]["branch_misses"], 3);
        assert_eq!(overview["pmu"]["dtlb_loads"], 400);
        assert_eq!(overview["pmu"]["dtlb_load_misses"], 8);
        assert_eq!(overview["pmu"]["dtlb_store_misses"], 2);
        assert_eq!(overview["pmu"]["dtlb_load_miss_rate"], 0.02);
        assert_eq!(overview["pmu"]["instrumentation"]["pmu_instrumented"], true);
        assert_eq!(overview["pmu"]["llc_misses_per_instruction"], 0.04);
        assert_eq!(overview["futex"]["count"], 5);
        assert_eq!(overview["futex"]["total_ns"], 50_000_000);
        assert!(overview["futex"]["lock_sites"][0]["stack_text"]
            .as_str()
            .unwrap()
            .contains("LockBench.worker"));
        assert_eq!(overview["jfr"]["available"], true);
        assert_eq!(overview["jfr"]["gc_phase_pause"]["count"], 3);
        assert_eq!(overview["jfr"]["gc_phase_pause"]["total_ns"], 3_000_000);
        assert_eq!(overview["jfr"]["safepoint"]["begin"]["count"], 2);
        assert_eq!(overview["jfr"]["safepoint"]["pause_total_ns"], 100_000);
        assert_eq!(overview["jfr"]["execution_samples"]["available"], true);
        assert_eq!(overview["jfr"]["execution_samples"]["event_count"], 8);
        assert_eq!(
            overview["jfr"]["execution_samples"]["top_methods"][0]["method"],
            "Bench.run"
        );
        assert_eq!(
            overview["jfr"]["top_stacks"][0]["stack"],
            "Bench.main:1;Bench.run:2"
        );
    }

    #[test]
    fn psi_insert_round_trips_through_open_db() {
        let dir = std::env::temp_dir().join(format!(
            "jprof-psi-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("psi.db");
        let mut conn = open_db(&path).unwrap();
        let sid = seed(&mut conn);
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM psi_samples WHERE session_id = ?1",
                params![sid],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 3);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jfr_cpu_folded_stacks_use_the_persisted_cpu_time_channel() {
        let mut conn = open_db(std::path::Path::new(":memory:")).unwrap();
        let id = seed(&mut conn);
        conn.execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            params![
                json!({
                    "command": "test",
                    "jfr": {
                        "enabled": true,
                        "available": true,
                        "cputime": {
                            "available": true,
                            "sample_count": 10,
                            "lost_samples": 3,
                            "lost_events": 1,
                            "sampling_period": "10 ms",
                            "top_stacks": [
                                {"stack": "pkg.Bench.run(Bench.java:10);libc.sendmsg", "samples": 6, "pct": 60.0},
                                {"stack": "pkg.Other.run(Other.java:20)", "samples": 4, "pct": 40.0}
                            ]
                        }
                    }
                })
                .to_string(),
                id
            ],
        )
        .unwrap();

        let jfr_cpu = folded_stacks(&conn, &id, "jfr_cpu", None, None, 50.0).unwrap();
        assert_eq!(jfr_cpu["kind"], "jfr_cpu");
        assert_eq!(jfr_cpu["available"], true);
        assert_eq!(jfr_cpu["total_samples"], 10);
        assert_eq!(jfr_cpu["returned_rows"], 1);
        assert_eq!(jfr_cpu["lost_samples"], 3);
        assert_eq!(jfr_cpu["lost_events"], 1);
        assert_eq!(jfr_cpu["sampling_period"], "10 ms");
        assert_eq!(
            jfr_cpu["lines"].as_array().unwrap()[0],
            "pkg.Bench.run(Bench.java:10);libc.sendmsg 6"
        );
        // No fabricated per-sample nanoseconds: total_ns is not part of the
        // JEP 509 view at all.
        assert!(jfr_cpu.get("total_ns").is_none());

        // The CPU view advertises the separate channel.
        let cpu = folded_stacks(&conn, &id, "cpu", None, None, 0.5).unwrap();
        assert_eq!(cpu["jfr_cputime"]["available"], true);
        assert_eq!(cpu["jfr_cputime"]["lost_samples"], 3);

        // Per-thread filtering is impossible for the aggregate CPU-time
        // stacks and is rejected rather than silently ignored.
        assert!(folded_stacks(&conn, &id, "jfr_cpu", Some("worker"), None, 0.5).is_err());
    }
}
