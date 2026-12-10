//! Session-to-session differential analysis (SPEC.md §4.5 tool #7).
//!
//! Both sessions are compared on normalized KPI values so a longer or more
//! heavily sampled capture does not look "faster" merely because it contains
//! more samples:
//!
//! * CPU and off-CPU time are reported in milliseconds (and raw sample counts),
//! * `io_uring` p50/p99 come from the persisted log2 histogram,
//! * the io-wq fallback count is the number of completions that went through
//!   an io-wq worker,
//! * IPC is `instructions / cycles` from `pmu_windows` (Phase 4; `null` when
//!   the hardware PMU was unavailable for a session),
//! * differential folded stacks compare each stack's *percentage share* of
//!   its kind's population, not raw sample counts,
//! * configured syscall presets compare count/total/p50/p99/max and pairing
//!   errors per syscall (an unconfigured syscall is `null`, not zero),
//! * per-thread PMU counters compare cycles/instructions/IPC per native tid,
//! * c2c rows compare HITM plus resolved `/proc/<pid>/maps` mappings.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::asm::{
    load_method_asm_summaries, normalize_method_key, MethodAsmRow, MAX_METHOD_ASM_ROWS,
};
use crate::cpu_accounting::{count_thread_cpu, load_thread_cpu, thread_cpu_totals};
use crate::custom_probe::{load_custom_probe_latency, load_syscall_pair_threads};
use crate::handoff::{load_handoff_latency, percentile_ns, HandoffLatencyRow, HANDOFF_BUCKETS};
use crate::pmu::PmuCounters;
use crate::session::{load_session, load_session_metadata_value};
use crate::uring::{
    async_wq_fallback_count, histogram_total, load_uring_histograms, percentile_us,
};

/// `folded_stacks.kind` values defined by SPEC.md §4.3.
pub const STACK_KINDS: [&str; 4] = ["cpu", "off_cpu", "syscall", "futex"];
/// Default differential-stack threshold in percentage points.
pub const DEFAULT_MIN_DELTA_PCT: f64 = 5.0;
const MAX_DIFFERENTIAL_STACKS: usize = 10;
const MAX_DIFF_PMU_THREADS: usize = 32;
const MAX_DIFF_CPU_THREADS: usize = 32;
const MAX_DIFF_SYSCALL_THREADS: usize = 32;
const MAX_DIFF_C2C_MAPPINGS: usize = 16;

#[derive(Debug, Clone, Copy, Default)]
struct Kpi {
    baseline: Option<f64>,
    candidate: Option<f64>,
}

impl Kpi {
    fn both(baseline: f64, candidate: f64) -> Self {
        Self {
            baseline: Some(baseline),
            candidate: Some(candidate),
        }
    }

    fn to_json(self) -> Value {
        let delta = match (self.baseline, self.candidate) {
            (Some(b), Some(c)) => Some(c - b),
            _ => None,
        };
        let delta_pct = match (self.baseline, self.candidate) {
            (Some(0.0), Some(c)) => {
                if c == 0.0 {
                    Some(0.0)
                } else {
                    None // new population: percentage change is undefined
                }
            }
            (Some(b), Some(c)) => Some((c - b) * 100.0 / b),
            _ => None,
        };
        json!({
            "baseline": self.baseline,
            "candidate": self.candidate,
            "delta": delta,
            "delta_pct": delta_pct,
        })
    }
}

/// Compare two sessions and return the structured differential report.
///
/// `kind` selects the folded-stack kind (`cpu` by default); `min_delta_pct`
/// prunes stacks whose percentage-share change is below the threshold.
pub fn diff_sessions(
    conn: &Connection,
    baseline_id: &str,
    candidate_id: &str,
    kind: Option<&str>,
    min_delta_pct: Option<f64>,
) -> Result<Value> {
    let kind = kind.unwrap_or("cpu");
    if !STACK_KINDS.contains(&kind) {
        bail!(
            "invalid diff kind {kind:?}; expected one of {}",
            STACK_KINDS.join(", ")
        );
    }
    let min_delta_pct = min_delta_pct.unwrap_or(DEFAULT_MIN_DELTA_PCT);
    if !(0.0..=100.0).contains(&min_delta_pct) || !min_delta_pct.is_finite() {
        bail!("min_delta_pct must be between 0 and 100");
    }
    if baseline_id == candidate_id {
        bail!("baseline_id and candidate_id must differ");
    }
    // Validate both sessions before doing any queries so a typo never yields a
    // half-empty diff.
    load_session(conn, baseline_id)
        .with_context(|| format!("loading baseline session {baseline_id}"))?;
    load_session(conn, candidate_id)
        .with_context(|| format!("loading candidate session {candidate_id}"))?;

    let baseline = SessionKpis::load(conn, baseline_id)?;
    let candidate = SessionKpis::load(conn, candidate_id)?;

    let (hardware, mut warnings) = hardware_block(conn, baseline_id, candidate_id)?;
    let method_asm = method_asm_block(conn, baseline_id, candidate_id)?;
    let benchmark = benchmark_block(conn, baseline_id, candidate_id)?;
    let instrumentation = json!({
        "baseline": baseline.instrumentation,
        "candidate": candidate.instrumentation,
        "pmu_comparable": !baseline.instrumentation.get("pmu_instrumented").and_then(Value::as_bool).unwrap_or(false)
            && !candidate.instrumentation.get("pmu_instrumented").and_then(Value::as_bool).unwrap_or(false),
    });
    let baseline_instrumented = baseline
        .instrumentation
        .get("pmu_instrumented")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let candidate_instrumented = candidate
        .instrumentation
        .get("pmu_instrumented")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if baseline_instrumented || candidate_instrumented {
        warnings.push(json!({
            "code": "instrumented_pmu",
            "severity": "warning",
            "baseline_instrumented": baseline_instrumented,
            "candidate_instrumented": candidate_instrumented,
            "message": "JFR and/or JEP 520 method timing instrumented at least one side; PMU counters and throughput are not a clean comparison. Keep a no-JFR/no-method-timing run for headline numbers.",
        }));
    }
    let stacks = differential_stacks(conn, baseline_id, candidate_id, kind, min_delta_pct)?;
    let futex = futex_block(&baseline, &candidate);
    let handoffs = handoff_block(&baseline, &candidate);
    let custom_events = custom_events_block(&baseline, &candidate);
    let custom_pairs = custom_pairs_block(&baseline, &candidate);
    let custom_series = custom_series_block(&baseline, &candidate);
    let syscalls = syscalls_block(&baseline, &candidate);
    let pmu = pmu_block(&baseline, &candidate);
    let cpu_accounting = cpu_accounting_block(&baseline, &candidate);
    let c2c = c2c_block(&baseline, &candidate);
    if let Some(warning) = c2c_repeat_warning(&baseline.c2c, &candidate.c2c) {
        warnings.push(warning);
    }

    Ok(json!({
        "baseline_id": baseline_id,
        "candidate_id": candidate_id,
        "kind": kind,
        "min_delta_pct": min_delta_pct,
        // Explicit guardrail warnings (clocksource/governor/affinity).  An
        // empty array means the metadata was present and clean, not that the
        // checks were skipped; `hardware.baseline_available` says which.
        "warnings": warnings,
        "hardware": hardware,
        "kpis": {
            "cpu_samples": Kpi::both(baseline.cpu_samples, candidate.cpu_samples).to_json(),
            "cpu_total_ms": Kpi::both(baseline.cpu_total_ms, candidate.cpu_total_ms).to_json(),
            "off_cpu_waits": Kpi::both(baseline.off_cpu_waits, candidate.off_cpu_waits).to_json(),
            "off_cpu_total_ms": Kpi::both(baseline.off_cpu_total_ms, candidate.off_cpu_total_ms).to_json(),
            "uring_p50_us": Kpi::optional(baseline.uring_p50_us, candidate.uring_p50_us).to_json(),
            "uring_p99_us": Kpi::optional(baseline.uring_p99_us, candidate.uring_p99_us).to_json(),
            "io_wq_fallbacks": Kpi::both(
                baseline.io_wq_fallbacks as f64,
                candidate.io_wq_fallbacks as f64,
            ).to_json(),
            "ipc": Kpi::optional(baseline.ipc, candidate.ipc).to_json(),
            "dtlb_loads": Kpi::optional(
                baseline.pmu_aggregate.dtlb_loads.map(|v| v as f64),
                candidate.pmu_aggregate.dtlb_loads.map(|v| v as f64),
            ).to_json(),
            "dtlb_load_misses": Kpi::optional(
                baseline.pmu_aggregate.dtlb_load_misses.map(|v| v as f64),
                candidate.pmu_aggregate.dtlb_load_misses.map(|v| v as f64),
            ).to_json(),
            "dtlb_store_misses": Kpi::optional(
                baseline.pmu_aggregate.dtlb_store_misses.map(|v| v as f64),
                candidate.pmu_aggregate.dtlb_store_misses.map(|v| v as f64),
            ).to_json(),
            "dropped_events": Kpi::both(
                baseline.dropped_events as f64,
                candidate.dropped_events as f64,
            ).to_json(),
        },
        "uring": {
            "baseline_completions": baseline.uring_completions,
            "candidate_completions": candidate.uring_completions,
        },
        "futex": futex,
        "handoffs": handoffs,
        "syscalls": syscalls,
        "pmu": pmu,
        "cpu_accounting": cpu_accounting,
        "jfr": {
            "custom_events": custom_events,
            "custom_pairs": custom_pairs,
            "custom_series": custom_series,
        },
        "c2c": c2c,
        "method_asm": method_asm,
        "benchmark": benchmark,
        "instrumentation": instrumentation,
        "stacks": stacks,
    }))
}

/// JMH benchmark metadata attached by the external profiler, compared
/// alongside the profiler deltas.
fn benchmark_block(conn: &Connection, baseline_id: &str, candidate_id: &str) -> Result<Value> {
    let baseline = load_session_metadata_value(conn, baseline_id, "jmh")?;
    let candidate = load_session_metadata_value(conn, candidate_id, "jmh")?;
    if baseline.is_none() && candidate.is_none() {
        return Ok(json!({
            "available": false,
            "reason": "neither session has JMH benchmark metadata; run the benchmark with the jmh-jprof ExternalProfiler to attach @Param values and scores",
            "baseline": Value::Null,
            "candidate": Value::Null,
        }));
    }
    let score = |value: &Option<Value>| {
        value
            .as_ref()
            .and_then(|value| value.pointer("/primary/score"))
            .and_then(Value::as_f64)
    };
    let unit = |value: &Option<Value>| {
        value
            .as_ref()
            .and_then(|value| value.pointer("/primary/score_unit"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    let benchmark_name = |value: &Option<Value>| {
        value
            .as_ref()
            .and_then(|value| value.get("benchmark"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };
    let params = |value: &Option<Value>| {
        value
            .as_ref()
            .and_then(|value| value.get("params"))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let baseline_score = score(&baseline);
    let candidate_score = score(&candidate);
    let baseline_unit = unit(&baseline);
    let candidate_unit = unit(&candidate);
    let baseline_params = params(&baseline);
    let candidate_params = params(&candidate);
    let params_match =
        (baseline.is_some() && candidate.is_some()).then(|| baseline_params == candidate_params);
    let benchmark_match = (baseline.is_some() && candidate.is_some())
        .then(|| benchmark_name(&baseline) == benchmark_name(&candidate));

    Ok(json!({
        "available": true,
        "baseline": baseline,
        "candidate": candidate,
        "benchmark": {
            "baseline": benchmark_name(&baseline),
            "candidate": benchmark_name(&candidate),
            "same": benchmark_match,
        },
        "score": Kpi::optional(baseline_score, candidate_score).to_json(),
        "score_unit": {
            "baseline": baseline_unit,
            "candidate": candidate_unit,
            "same": match (&baseline_unit, &candidate_unit) {
                (Some(a), Some(b)) => Some(a == b),
                _ => None,
            },
        },
        "params": {
            "baseline": baseline_params,
            "candidate": candidate_params,
            "same": params_match,
        },
        "note": "score is JMH's primary result (throughput or latency); params are the @Param values attached by jmh-jprof. A mismatched params/basis means the profiler deltas are not a controlled comparison.",
    }))
}

/// Compare persisted JIT disassembly for hot methods present in both sessions.
///
/// Only methods with `available = true` in both sessions contribute a count
/// delta.  A method that was persisted but had no machine-code bytes is listed
/// under `unavailable` with its reason; it is never compared as "0
/// instructions".
fn method_asm_block(conn: &Connection, baseline_id: &str, candidate_id: &str) -> Result<Value> {
    let baseline = load_method_asm_summaries(conn, baseline_id, MAX_METHOD_ASM_ROWS)?;
    let candidate = load_method_asm_summaries(conn, candidate_id, MAX_METHOD_ASM_ROWS)?;
    if baseline.is_empty() && candidate.is_empty() {
        return Ok(json!({
            "available": false,
            "reason": "no JIT method disassembly was persisted for either session; capture with the code-enabled JVMTI agent to enable assembly diffs",
            "methods": [],
        }));
    }

    let baseline_by_key: BTreeMap<String, &MethodAsmRow> = baseline
        .iter()
        .map(|row| (normalize_method_key(&row.method), row))
        .collect();
    let candidate_by_key: BTreeMap<String, &MethodAsmRow> = candidate
        .iter()
        .map(|row| (normalize_method_key(&row.method), row))
        .collect();

    let mut methods = Vec::new();
    let mut unavailable = Vec::new();
    for (key, baseline_row) in &baseline_by_key {
        let Some(candidate_row) = candidate_by_key.get(key) else {
            continue;
        };
        if !baseline_row.available || !candidate_row.available {
            unavailable.push(json!({
                "method": baseline_row.method,
                "baseline_reason": baseline_row.reason,
                "candidate_reason": candidate_row.reason,
            }));
            continue;
        }
        let added = key_instruction_set(&candidate_row.key_json)
            .difference(&key_instruction_set(&baseline_row.key_json))
            .cloned()
            .collect::<Vec<_>>();
        let removed = key_instruction_set(&baseline_row.key_json)
            .difference(&key_instruction_set(&candidate_row.key_json))
            .cloned()
            .collect::<Vec<_>>();
        let changed = baseline_row.instruction_count != candidate_row.instruction_count
            || baseline_row.bounds_checks != candidate_row.bounds_checks
            || baseline_row.memory_barriers != candidate_row.memory_barriers
            || baseline_row.safepoint_polls != candidate_row.safepoint_polls
            || baseline_row.null_checks != candidate_row.null_checks
            || !added.is_empty()
            || !removed.is_empty();
        methods.push(json!({
            "method": baseline_row.method,
            "samples": Kpi::both(
                baseline_row.samples as f64,
                candidate_row.samples as f64,
            ).to_json(),
            "instruction_count": count_kpi(
                baseline_row.instruction_count,
                candidate_row.instruction_count,
            ),
            "bounds_checks": count_kpi(
                baseline_row.bounds_checks,
                candidate_row.bounds_checks,
            ),
            "memory_barriers": count_kpi(
                baseline_row.memory_barriers,
                candidate_row.memory_barriers,
            ),
            "safepoint_polls": count_kpi(
                baseline_row.safepoint_polls,
                candidate_row.safepoint_polls,
            ),
            "null_checks": count_kpi(
                baseline_row.null_checks,
                candidate_row.null_checks,
            ),
            "changed": changed,
            "key_differences": {
                "added": added.into_iter().take(16).collect::<Vec<_>>(),
                "removed": removed.into_iter().take(16).collect::<Vec<_>>(),
            },
            "instructions_truncated": {
                "baseline": baseline_row
                    .instruction_count
                    .map(|count| count > baseline_row.instruction_limit),
                "candidate": candidate_row
                    .instruction_count
                    .map(|count| count > candidate_row.instruction_limit),
            },
        }));
    }
    // Hot methods first, then a stable name order for equal sample counts.
    methods.sort_by(|a, b| {
        let samples_a = a["samples"]["baseline"].as_f64().unwrap_or(0.0);
        let samples_b = b["samples"]["baseline"].as_f64().unwrap_or(0.0);
        samples_b
            .partial_cmp(&samples_a)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                a["method"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["method"].as_str().unwrap_or(""))
            })
    });
    methods.truncate(16);
    unavailable.truncate(16);

    let baseline_only = baseline_by_key
        .keys()
        .filter(|key| !candidate_by_key.contains_key(*key))
        .count();
    let candidate_only = candidate_by_key
        .keys()
        .filter(|key| !baseline_by_key.contains_key(*key))
        .count();
    Ok(json!({
        "available": true,
        "common_methods": methods.len(),
        "baseline_methods": baseline.len(),
        "candidate_methods": candidate.len(),
        "baseline_only": baseline_only,
        "candidate_only": candidate_only,
        "methods": methods,
        "unavailable": unavailable,
        "note": "instruction counts describe the decoded region; key_differences compares the classified bounds-check / memory-barrier / safepoint-poll / null-check instruction text (addresses are ignored)",
    }))
}

fn count_kpi(baseline: Option<u64>, candidate: Option<u64>) -> Value {
    Kpi::optional(
        baseline.map(|value| value as f64),
        candidate.map(|value| value as f64),
    )
    .to_json()
}

fn key_instruction_set(key_json: &str) -> BTreeSet<String> {
    let Ok(value) = serde_json::from_str::<Value>(key_json) else {
        return BTreeSet::new();
    };
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let kind = item.get("kind").and_then(Value::as_str)?;
                    let text = item.get("text").and_then(Value::as_str)?;
                    Some(format!("{kind}: {text}"))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Hardware/clock guardrail comparison for two sessions.
///
/// Returns the evidence block plus an explicit warning list.  Missing metadata
/// is reported as a warning instead of being treated as "clean": a diff that
/// cannot verify the clocksource or governor must say so.
fn hardware_block(
    conn: &Connection,
    baseline_id: &str,
    candidate_id: &str,
) -> Result<(Value, Vec<Value>)> {
    let baseline = load_session_metadata_value(conn, baseline_id, "hardware")?;
    let candidate = load_session_metadata_value(conn, candidate_id, "hardware")?;
    let mut warnings = Vec::new();

    for (role, value) in [("baseline", &baseline), ("candidate", &candidate)] {
        let Some(value) = value else {
            warnings.push(json!({
                "code": "hardware_metadata_unavailable",
                "severity": "warning",
                "role": role,
                "message": format!(
                    "{role} session {id} has no hardware/clock snapshot; clocksource, \
                     cpufreq governor and CPU-affinity guardrails could not be checked",
                    id = if role == "baseline" { baseline_id } else { candidate_id }
                ),
            }));
            continue;
        };

        match value
            .get("clocksource")
            .or_else(|| value.get("current_clocksource"))
            .and_then(Value::as_str)
        {
            Some("tsc") => {}
            Some(other) => warnings.push(json!({
                "code": "clocksource_not_tsc",
                "severity": "warning",
                "role": role,
                "clocksource": other,
                "message": format!(
                    "{role} session ran with clocksource {other:?}, not \"tsc\"; a \
                     non-TSC clocksource (for example hpet) has coarse resolution and can \
                     skew sub-microsecond latency and handoff measurements"
                ),
            })),
            None => warnings.push(json!({
                "code": "clocksource_unavailable",
                "severity": "warning",
                "role": role,
                "reason": value.get("clocksource_reason").cloned().unwrap_or(Value::Null),
                "message": format!(
                    "{role} session did not record the current clocksource; the TSC \
                     guardrail could not be evaluated"
                ),
            })),
        }

        let active = hardware_active_cpus(value);
        let governors = hardware_governors(value);
        let mut non_performance = Vec::new();
        let mut missing = Vec::new();
        for cpu in &active {
            match governors.get(cpu) {
                Some(Some(governor)) if governor == "performance" => {}
                Some(Some(governor)) => non_performance.push(format!("{cpu}={governor}")),
                _ => missing.push(*cpu),
            }
        }
        if !non_performance.is_empty() {
            warnings.push(json!({
                "code": "non_performance_governor",
                "severity": "warning",
                "role": role,
                "cpus": non_performance,
                "message": format!(
                    "{role} session had active CPU(s) {} outside the performance governor; \
                     frequency scaling adds variance to short latency measurements",
                    non_performance.join(", ")
                ),
            }));
        }
        if !missing.is_empty() && !active.is_empty() {
            warnings.push(json!({
                "code": "governor_unavailable",
                "severity": "warning",
                "role": role,
                "cpus": missing,
                "reason": value.get("governor_reason").cloned().unwrap_or(Value::Null),
                "message": format!(
                    "{role} session could not read scaling_governor for active CPU(s) {}; \
                     the performance-governor guardrail could not be evaluated",
                    missing.iter().map(u32::to_string).collect::<Vec<_>>().join(", ")
                ),
            }));
        }
    }

    if let (Some(baseline_value), Some(candidate_value)) = (&baseline, &candidate) {
        let baseline_governors = hardware_governors(baseline_value);
        let candidate_governors = hardware_governors(candidate_value);
        let mut mismatches = Vec::new();
        for (cpu, baseline_governor) in &baseline_governors {
            let Some(candidate_governor) = candidate_governors.get(cpu) else {
                continue;
            };
            if let (Some(baseline_governor), Some(candidate_governor)) =
                (baseline_governor, candidate_governor)
            {
                if baseline_governor != candidate_governor {
                    mismatches.push(format!(
                        "cpu{cpu}: {baseline_governor} -> {candidate_governor}"
                    ));
                }
            }
        }
        if !mismatches.is_empty() {
            warnings.push(json!({
                "code": "governor_mismatch",
                "severity": "warning",
                "cpus": mismatches,
                "message": format!(
                    "baseline and candidate sessions ran with different cpufreq governors \
                     ({}); their latency numbers are not directly comparable",
                    mismatches.join(", ")
                ),
            }));
        }

        let baseline_affinity = hardware_active_cpus(baseline_value);
        let candidate_affinity = hardware_active_cpus(candidate_value);
        if !baseline_affinity.is_empty()
            && !candidate_affinity.is_empty()
            && baseline_affinity != candidate_affinity
        {
            warnings.push(json!({
                "code": "affinity_mismatch",
                "severity": "warning",
                "baseline_cpus": baseline_affinity,
                "candidate_cpus": candidate_affinity,
                "message": format!(
                    "baseline and candidate sessions ran with different CPU affinity masks \
                     (baseline {} vs candidate {}); scheduler placement, LLC locality and \
                     migration differ between the runs",
                    summarize_cpu_list(&baseline_affinity),
                    summarize_cpu_list(&candidate_affinity),
                ),
            }));
        }
    }

    Ok((
        json!({
            "baseline": baseline.clone().unwrap_or(Value::Null),
            "candidate": candidate.clone().unwrap_or(Value::Null),
            "baseline_available": baseline.is_some(),
            "candidate_available": candidate.is_some(),
            "checks": [
                "clocksource must be tsc",
                "active CPUs must use the performance governor",
                "baseline/candidate governors and affinity masks must match",
            ],
        }),
        warnings,
    ))
}

fn hardware_governors(value: &Value) -> BTreeMap<u32, Option<String>> {
    let mut governors = BTreeMap::new();
    let Some(object) = value
        .get("cpu_governors")
        .or_else(|| value.get("governors"))
        .and_then(Value::as_object)
    else {
        return governors;
    };
    for (cpu, governor) in object {
        let Ok(cpu) = cpu.parse::<u32>() else {
            continue;
        };
        governors.insert(cpu, governor.as_str().map(ToOwned::to_owned));
    }
    governors
}

fn hardware_active_cpus(value: &Value) -> Vec<u32> {
    if let Some(cpus) = value.get("active_cpus").and_then(Value::as_array) {
        let mut cpus: Vec<u32> = cpus
            .iter()
            .filter_map(|cpu| cpu.as_u64().and_then(|cpu| u32::try_from(cpu).ok()))
            .collect();
        cpus.sort_unstable();
        cpus.dedup();
        if !cpus.is_empty() {
            return cpus;
        }
    }
    if let Some(affinity) = value
        .get("affinity")
        .or_else(|| value.get("affinity_masks"))
        .and_then(Value::as_object)
    {
        let mut cpus: Vec<u32> = affinity
            .values()
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|cpu| cpu.as_u64().and_then(|cpu| u32::try_from(cpu).ok()))
            .collect();
        cpus.sort_unstable();
        cpus.dedup();
        if !cpus.is_empty() {
            return cpus;
        }
    }
    let online: Vec<u32> = value
        .get("online_cpus")
        .and_then(Value::as_array)
        .map(|cpus| {
            cpus.iter()
                .filter_map(|cpu| cpu.as_u64().and_then(|cpu| u32::try_from(cpu).ok()))
                .collect()
        })
        .unwrap_or_default();
    if !online.is_empty() {
        return online;
    }
    hardware_governors(value).keys().copied().collect()
}

fn summarize_cpu_list(cpus: &[u32]) -> String {
    if cpus.len() <= 12 {
        cpus.iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    } else {
        format!(
            "{}-{} ({} CPUs)",
            cpus.first().copied().unwrap_or(0),
            cpus.last().copied().unwrap_or(0),
            cpus.len()
        )
    }
}

impl Kpi {
    fn optional(baseline: Option<f64>, candidate: Option<f64>) -> Self {
        Self {
            baseline,
            candidate,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct HandoffAggregate {
    task_pairs: u64,
    hops: u64,
    histogram: Vec<i64>,
    max_ns: u64,
}

impl HandoffAggregate {
    fn add(&mut self, row: &HandoffLatencyRow) {
        self.task_pairs = self.task_pairs.saturating_add(1);
        self.hops = self.hops.saturating_add(row.count.max(0) as u64);
        self.max_ns = self.max_ns.max(row.max_ns.max(0) as u64);
        if self.histogram.len() != HANDOFF_BUCKETS {
            self.histogram = vec![0; HANDOFF_BUCKETS];
        }
        for (index, count) in row.histogram.iter().enumerate() {
            if let Some(target) = self.histogram.get_mut(index) {
                *target = target.saturating_add(*count);
            }
        }
    }

    fn p50_us(&self) -> Option<f64> {
        percentile_ns(&self.histogram, 50.0).map(|ns| ns.min(self.max_ns as f64) / 1_000.0)
    }

    fn p99_us(&self) -> Option<f64> {
        percentile_ns(&self.histogram, 99.0).map(|ns| ns.min(self.max_ns as f64) / 1_000.0)
    }

    fn max_us(&self) -> Option<f64> {
        (self.hops > 0).then_some(self.max_ns as f64 / 1_000.0)
    }
}

#[derive(Debug, Clone, Default)]
struct CustomPairKpis {
    matched: f64,
    p50_us: Option<f64>,
    p99_us: Option<f64>,
    max_us: Option<f64>,
    unmatched_starts: f64,
    unmatched_ends: f64,
    inflight_overflow: f64,
}

#[derive(Debug, Clone, Default)]
struct CustomSeriesKpis {
    events: u64,
    groups: BTreeMap<String, CustomSeriesGroupKpis>,
}

#[derive(Debug, Clone, Default)]
struct CustomSeriesGroupKpis {
    count: u64,
    max: i64,
    last: i64,
}

/// One configured `syscall_<name>` custom-probe latency pair.
///
/// Presence in the map means the preset was configured for that session (the
/// collector emits a zeroed pair row even when no call completed), so a
/// missing entry is "not configured", not "zero calls".
#[derive(Debug, Clone, Default)]
struct SyscallKpis {
    count: i64,
    total_ns: i64,
    max_ns: i64,
    histogram: Vec<i64>,
    orphan_ends: i64,
    overwrites: i64,
    dropped_events: i64,
}

impl SyscallKpis {
    fn p50_us(&self) -> Option<f64> {
        percentile_ns(&self.histogram, 50.0).map(|ns| ns.min(self.max_ns as f64) / 1_000.0)
    }

    fn p99_us(&self) -> Option<f64> {
        percentile_ns(&self.histogram, 99.0).map(|ns| ns.min(self.max_ns as f64) / 1_000.0)
    }

    fn max_us(&self) -> f64 {
        self.max_ns as f64 / 1_000.0
    }
}

#[derive(Debug, Clone, Default)]
struct SyscallThreadKpis {
    tgid: Option<i64>,
    thread_name: String,
    count: i64,
    total_ns: i64,
    max_ns: i64,
}

impl SyscallThreadKpis {
    fn avg_us(&self) -> Option<f64> {
        (self.count > 0).then(|| self.total_ns as f64 / self.count as f64 / 1_000.0)
    }

    fn max_us(&self) -> f64 {
        self.max_ns as f64 / 1_000.0
    }
}

#[derive(Debug, Clone, Default)]
struct C2cMappingKpis {
    rows: i64,
    local_hitm: i64,
    remote_hitm: i64,
}

#[derive(Debug, Clone, Default)]
struct C2cKpis {
    available: bool,
    rows: i64,
    local_hitm: i64,
    remote_hitm: i64,
    mappings_resolved: i64,
    mappings: BTreeMap<String, C2cMappingKpis>,
    mappings_truncated: bool,
    /// Parsed `config_json.c2c.repeat`; `None` for single-run captures (and
    /// sessions recorded before repeated c2c existed).
    repeat: Option<C2cRepeatKpis>,
}

#[derive(Debug, Clone, Default)]
struct C2cRepeatKpis {
    requested: u64,
    completed: u64,
    failed: u64,
    captured_sec: Option<f64>,
    hitm_per_sec: Option<f64>,
    min_per_sec: Option<f64>,
    median_per_sec: Option<f64>,
    max_per_sec: Option<f64>,
    runs_with_hitm: u64,
    groups: BTreeMap<String, C2cRepeatGroupKpis>,
    groups_truncated: bool,
}

#[derive(Debug, Clone, Default)]
struct C2cRepeatGroupKpis {
    mapping: Option<String>,
    pid: Option<i64>,
    hitm_per_sec: Option<f64>,
    runs_present: u64,
    consistent: bool,
}

impl C2cRepeatKpis {
    /// Two completed runs are the minimum for the spread and the consistency
    /// flag to mean anything; a single run is only a point sample.
    fn evidence_sufficient(&self) -> bool {
        self.completed >= 2
    }
}

#[derive(Debug, Clone, Default)]
struct ThreadCpuKpis {
    tgid: u32,
    thread_name: String,
    user_ns: u64,
    system_ns: u64,
    total_ns: u64,
    voluntary_ctxt_switches: Option<u64>,
    involuntary_ctxt_switches: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct CpuAccountingKpis {
    available: bool,
    reason: Option<String>,
    user_ns: u64,
    system_ns: u64,
    total_ns: u64,
    voluntary_ctxt_switches: u64,
    involuntary_ctxt_switches: u64,
    threads: BTreeMap<u32, ThreadCpuKpis>,
    threads_truncated: bool,
}

#[derive(Debug, Clone, Default)]
struct SessionKpis {
    cpu_samples: f64,
    cpu_total_ms: f64,
    off_cpu_waits: f64,
    off_cpu_total_ms: f64,
    uring_p50_us: Option<f64>,
    uring_p99_us: Option<f64>,
    uring_completions: i64,
    io_wq_fallbacks: i64,
    ipc: Option<f64>,
    dropped_events: i64,
    futex_waits: Option<f64>,
    futex_total_ms: Option<f64>,
    handoffs: HandoffAggregate,
    cross_process_handoffs: HandoffAggregate,
    custom_events: BTreeMap<String, u64>,
    custom_pairs: BTreeMap<String, CustomPairKpis>,
    custom_series: BTreeMap<String, CustomSeriesKpis>,
    syscalls: BTreeMap<String, SyscallKpis>,
    syscall_threads: BTreeMap<(String, u32), SyscallThreadKpis>,
    pmu_available: Option<bool>,
    pmu_aggregate: PmuCounters,
    pmu_threads: BTreeMap<u32, PmuCounters>,
    instrumentation: Value,
    cpu_accounting: CpuAccountingKpis,
    c2c: C2cKpis,
}

impl SessionKpis {
    fn load(conn: &Connection, session_id: &str) -> Result<Self> {
        let session = load_session(conn, session_id)?;
        let (cpu_samples, cpu_total_ns) = folded_totals(conn, session_id, "cpu")?;
        let (off_cpu_waits, off_cpu_total_ns) = folded_totals(conn, session_id, "off_cpu")?;
        let histogram = load_uring_histograms(conn, session_id)?;
        let ipc = ipc_for_session(conn, session_id)?;
        let config: Value = serde_json::from_str(&session.config_json).unwrap_or(Value::Null);
        let (futex_waits, futex_total_ms) = futex_kpis(&config);
        let (custom_events, custom_pairs, custom_series) = custom_kpis(&config);
        let (handoffs, cross_process_handoffs) = handoff_kpis(conn, session_id)?;
        let syscalls = syscall_kpis(conn, session_id)?;
        let syscall_threads = syscall_thread_kpis(conn, session_id)?;
        let (pmu_available, pmu_aggregate, pmu_threads) = pmu_kpis(&config);
        let instrumentation = crate::instrumentation::instrumentation_status(&config);
        let cpu_accounting = cpu_accounting_kpis(conn, session_id, &config)?;
        let c2c = c2c_kpis(conn, session_id, &config)?;
        Ok(Self {
            cpu_samples: cpu_samples as f64,
            cpu_total_ms: cpu_total_ns as f64 / 1_000_000.0,
            off_cpu_waits: off_cpu_waits as f64,
            off_cpu_total_ms: off_cpu_total_ns as f64 / 1_000_000.0,
            uring_p50_us: percentile_us(&histogram, 50.0),
            uring_p99_us: percentile_us(&histogram, 99.0),
            uring_completions: histogram_total(&histogram),
            io_wq_fallbacks: async_wq_fallback_count(&histogram),
            ipc,
            dropped_events: session.dropped_events,
            futex_waits,
            futex_total_ms,
            handoffs,
            cross_process_handoffs,
            custom_events,
            custom_pairs,
            custom_series,
            syscalls,
            syscall_threads,
            pmu_available,
            pmu_aggregate,
            pmu_threads,
            instrumentation,
            cpu_accounting,
            c2c,
        })
    }
}

fn folded_totals(conn: &Connection, session_id: &str, kind: &str) -> Result<(i64, i64)> {
    conn.query_row(
        "SELECT COALESCE(SUM(sample_count), 0), COALESCE(SUM(total_ns), 0)
         FROM folded_stacks WHERE session_id = ?1 AND kind = ?2",
        params![session_id, kind],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .with_context(|| format!("summing {kind} folded stacks for {session_id}"))
}

fn ipc_for_session(conn: &Connection, session_id: &str) -> Result<Option<f64>> {
    let (rows, cycles, instructions): (i64, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT COUNT(*), SUM(cycles), SUM(instructions)
             FROM pmu_windows WHERE session_id = ?1",
            params![session_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .with_context(|| format!("summing PMU counters for {session_id}"))?;
    if rows == 0 {
        return Ok(None);
    }
    match (cycles, instructions) {
        (Some(cycles), Some(instructions)) if cycles > 0 => {
            Ok(Some(instructions as f64 / cycles as f64))
        }
        _ => Ok(None),
    }
}

fn handoff_aggregate_json(aggregate: &HandoffAggregate) -> Value {
    json!({
        "task_pairs": aggregate.task_pairs,
        "hops": aggregate.hops,
        "p50_us": aggregate.p50_us(),
        "p99_us": aggregate.p99_us(),
        "max_us": aggregate.max_us(),
    })
}

fn handoff_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    json!({
        "all": {
            "task_pairs": Kpi::both(
                baseline.handoffs.task_pairs as f64,
                candidate.handoffs.task_pairs as f64,
            ).to_json(),
            "hops": Kpi::both(
                baseline.handoffs.hops as f64,
                candidate.handoffs.hops as f64,
            ).to_json(),
            "p50_us": Kpi::optional(
                baseline.handoffs.p50_us(),
                candidate.handoffs.p50_us(),
            ).to_json(),
            "p99_us": Kpi::optional(
                baseline.handoffs.p99_us(),
                candidate.handoffs.p99_us(),
            ).to_json(),
            "max_us": Kpi::optional(
                baseline.handoffs.max_us(),
                candidate.handoffs.max_us(),
            ).to_json(),
        },
        "cross_process": {
            "task_pairs": Kpi::both(
                baseline.cross_process_handoffs.task_pairs as f64,
                candidate.cross_process_handoffs.task_pairs as f64,
            ).to_json(),
            "hops": Kpi::both(
                baseline.cross_process_handoffs.hops as f64,
                candidate.cross_process_handoffs.hops as f64,
            ).to_json(),
            "p50_us": Kpi::optional(
                baseline.cross_process_handoffs.p50_us(),
                candidate.cross_process_handoffs.p50_us(),
            ).to_json(),
            "p99_us": Kpi::optional(
                baseline.cross_process_handoffs.p99_us(),
                candidate.cross_process_handoffs.p99_us(),
            ).to_json(),
            "max_us": Kpi::optional(
                baseline.cross_process_handoffs.max_us(),
                candidate.cross_process_handoffs.max_us(),
            ).to_json(),
        },
        "baseline_aggregate": handoff_aggregate_json(&baseline.handoffs),
        "candidate_aggregate": handoff_aggregate_json(&candidate.handoffs),
        "note": "wakeup->switch scheduler handoff; cross_process excludes JVM-internal pairs. This is not queue residence.",
    })
}

fn custom_events_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let mut names: Vec<&String> = baseline
        .custom_events
        .keys()
        .chain(candidate.custom_events.keys())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut event_types = serde_json::Map::new();
    for name in names {
        let baseline_count = baseline.custom_events.get(name).copied().unwrap_or(0) as f64;
        let candidate_count = candidate.custom_events.get(name).copied().unwrap_or(0) as f64;
        event_types.insert(
            name.clone(),
            json!({
                "events": Kpi::both(baseline_count, candidate_count).to_json(),
            }),
        );
    }
    let baseline_total: u64 = baseline.custom_events.values().copied().sum();
    let candidate_total: u64 = candidate.custom_events.values().copied().sum();
    json!({
        "baseline_total_events": baseline_total,
        "candidate_total_events": candidate_total,
        "total_events": Kpi::both(
            baseline_total as f64,
            candidate_total as f64,
        ).to_json(),
        "event_types": event_types,
        "note": "custom_events counts come from sessions.config_json.jfr.custom_events; a type absent from one session is compared as zero.",
    })
}

fn custom_pairs_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let mut names: Vec<&String> = baseline
        .custom_pairs
        .keys()
        .chain(candidate.custom_pairs.keys())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut pairs = serde_json::Map::new();
    for name in names {
        let baseline_pair = baseline.custom_pairs.get(name);
        let candidate_pair = candidate.custom_pairs.get(name);
        pairs.insert(
            name.clone(),
            json!({
                "matched": Kpi::both(
                    baseline_pair.map_or(0.0, |pair| pair.matched),
                    candidate_pair.map_or(0.0, |pair| pair.matched),
                ).to_json(),
                "p50_us": Kpi::optional(
                    baseline_pair.and_then(|pair| pair.p50_us),
                    candidate_pair.and_then(|pair| pair.p50_us),
                ).to_json(),
                "p99_us": Kpi::optional(
                    baseline_pair.and_then(|pair| pair.p99_us),
                    candidate_pair.and_then(|pair| pair.p99_us),
                ).to_json(),
                "max_us": Kpi::optional(
                    baseline_pair.and_then(|pair| pair.max_us),
                    candidate_pair.and_then(|pair| pair.max_us),
                ).to_json(),
                "unmatched_starts": Kpi::both(
                    baseline_pair.map_or(0.0, |pair| pair.unmatched_starts),
                    candidate_pair.map_or(0.0, |pair| pair.unmatched_starts),
                ).to_json(),
                "unmatched_ends": Kpi::both(
                    baseline_pair.map_or(0.0, |pair| pair.unmatched_ends),
                    candidate_pair.map_or(0.0, |pair| pair.unmatched_ends),
                ).to_json(),
                "inflight_overflow": Kpi::both(
                    baseline_pair.map_or(0.0, |pair| pair.inflight_overflow),
                    candidate_pair.map_or(0.0, |pair| pair.inflight_overflow),
                ).to_json(),
            }),
        );
    }
    json!({
        "baseline_pairs": baseline.custom_pairs.keys().collect::<Vec<_>>(),
        "candidate_pairs": candidate.custom_pairs.keys().collect::<Vec<_>>(),
        "pairs": pairs,
        "note": "custom_pairs residence comes from sessions.config_json.jfr.custom_pairs; latency is the application's start/end interval, not scheduler handoff.",
    })
}

fn custom_series_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let mut names: Vec<&String> = baseline
        .custom_series
        .keys()
        .chain(candidate.custom_series.keys())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut series = serde_json::Map::new();
    for name in names {
        let baseline_series = baseline.custom_series.get(name);
        let candidate_series = candidate.custom_series.get(name);
        let mut group_names: Vec<&String> = baseline_series
            .into_iter()
            .flat_map(|series| series.groups.keys())
            .chain(
                candidate_series
                    .into_iter()
                    .flat_map(|series| series.groups.keys()),
            )
            .collect();
        group_names.sort_unstable();
        group_names.dedup();
        let mut groups = serde_json::Map::new();
        for group in group_names {
            let baseline_group = baseline_series.and_then(|series| series.groups.get(group));
            let candidate_group = candidate_series.and_then(|series| series.groups.get(group));
            groups.insert(
                group.clone(),
                json!({
                    "count": Kpi::optional(
                        baseline_group.map(|group| group.count as f64),
                        candidate_group.map(|group| group.count as f64),
                    ).to_json(),
                    "max": Kpi::optional(
                        baseline_group.map(|group| group.max as f64),
                        candidate_group.map(|group| group.max as f64),
                    ).to_json(),
                    "last": Kpi::optional(
                        baseline_group.map(|group| group.last as f64),
                        candidate_group.map(|group| group.last as f64),
                    ).to_json(),
                }),
            );
        }
        series.insert(
            name.clone(),
            json!({
                "events": Kpi::optional(
                    baseline_series.map(|series| series.events as f64),
                    candidate_series.map(|series| series.events as f64),
                ).to_json(),
                "groups": groups,
            }),
        );
    }
    json!({
        "baseline_series": baseline.custom_series.keys().collect::<Vec<_>>(),
        "candidate_series": candidate.custom_series.keys().collect::<Vec<_>>(),
        "series": series,
        "note": "custom_series comes from sessions.config_json.jfr.custom_series; max/last are per group and a group absent from one session is null, not zero. Compare the series in get_jfr for the bucket curve.",
    })
}

fn c2c_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let kpi = |b: i64, c: i64, b_available: bool, c_available: bool| {
        Kpi::optional(
            b_available.then_some(b as f64),
            c_available.then_some(c as f64),
        )
        .to_json()
    };
    let mapping_rows = |c2c: &C2cKpis| -> Vec<Value> {
        c2c.mappings
            .iter()
            .map(|(mapping, counts)| {
                json!({
                    "mapping": mapping,
                    "rows": counts.rows,
                    "local_hitm": counts.local_hitm,
                    "remote_hitm": counts.remote_hitm,
                })
            })
            .collect()
    };
    json!({
        "baseline_available": baseline.c2c.available,
        "candidate_available": candidate.c2c.available,
        "rows": kpi(
            baseline.c2c.rows,
            candidate.c2c.rows,
            baseline.c2c.available,
            candidate.c2c.available,
        ),
        "local_hitm": kpi(
            baseline.c2c.local_hitm,
            candidate.c2c.local_hitm,
            baseline.c2c.available,
            candidate.c2c.available,
        ),
        "remote_hitm": kpi(
            baseline.c2c.remote_hitm,
            candidate.c2c.remote_hitm,
            baseline.c2c.available,
            candidate.c2c.available,
        ),
        "mappings_resolved": kpi(
            baseline.c2c.mappings_resolved,
            candidate.c2c.mappings_resolved,
            baseline.c2c.available,
            candidate.c2c.available,
        ),
        "baseline_mappings": mapping_rows(&baseline.c2c),
        "candidate_mappings": mapping_rows(&candidate.c2c),
        "mappings_truncated": {
            "baseline": baseline.c2c.mappings_truncated,
            "candidate": candidate.c2c.mappings_truncated,
        },
        "repeat": c2c_repeat_block(&baseline.c2c, &candidate.c2c),
        "note": "c2c HITM counts and mapping resolution are sampled; null means perf c2c was unavailable, not zero. \
                 Per-mapping rows are listed per session rather than compared: a mapping missing from one side may be \
                 unresolved (process exited or non-user address) rather than idle.",
    })
}

/// Compare the repeated-capture evidence of two sessions.
///
/// A single c2c window is a point sample; two or more runs on *both* sides are
/// what makes `hitm_per_sec` and the `consistent` flag comparable.  The
/// transitions list is ordered so a contention line that stopped being
/// consistent (`stopped`) is the first thing a reader sees.
fn c2c_repeat_block(baseline: &C2cKpis, candidate: &C2cKpis) -> Value {
    let side = |repeat: Option<&C2cRepeatKpis>| match repeat {
        Some(repeat) => json!({
            "present": true,
            "requested": repeat.requested,
            "completed": repeat.completed,
            "failed": repeat.failed,
            "captured_sec": repeat.captured_sec,
            "runs_with_hitm": repeat.runs_with_hitm,
            "evidence_sufficient": repeat.evidence_sufficient(),
            "hitm_per_sec": repeat.hitm_per_sec,
            "run_rate_stats": {
                "min_per_sec": repeat.min_per_sec,
                "median_per_sec": repeat.median_per_sec,
                "max_per_sec": repeat.max_per_sec,
            },
            "groups_total": repeat.groups.len(),
            "groups_truncated": repeat.groups_truncated,
        }),
        None => json!({
            "present": false,
            "evidence_sufficient": false,
            "reason": "no repeated c2c capture on this session; run `jprof c2c --repeat N` to compare hitm_per_sec and consistency",
        }),
    };

    let baseline_repeat = baseline.repeat.as_ref();
    let candidate_repeat = candidate.repeat.as_ref();

    let mut keys: BTreeSet<&String> = BTreeSet::new();
    if let Some(repeat) = baseline_repeat {
        keys.extend(repeat.groups.keys());
    }
    if let Some(repeat) = candidate_repeat {
        keys.extend(repeat.groups.keys());
    }

    let mut transitions: Vec<(u8, f64, Value)> = Vec::new();
    for key in keys {
        let baseline_group = baseline_repeat.and_then(|repeat| repeat.groups.get(key));
        let candidate_group = candidate_repeat.and_then(|repeat| repeat.groups.get(key));
        let baseline_consistent = baseline_group
            .map(|group| group.consistent)
            .unwrap_or(false);
        let candidate_consistent = candidate_group
            .map(|group| group.consistent)
            .unwrap_or(false);
        let transition = match (baseline_consistent, candidate_consistent) {
            (true, true) => "still_consistent",
            (true, false) => "stopped",
            (false, true) => "started",
            (false, false) => "not_consistent",
        };
        // A contention line that disappears from one side is a real signal, not
        // a missing measurement, so the row keeps a null rate rather than zero.
        let baseline_rate = baseline_group.and_then(|group| group.hitm_per_sec);
        let candidate_rate = candidate_group.and_then(|group| group.hitm_per_sec);
        let delta_per_sec = match (baseline_rate, candidate_rate) {
            (Some(baseline), Some(candidate)) => Some(candidate - baseline),
            _ => None,
        };
        let mapping = baseline_group
            .and_then(|group| group.mapping.clone())
            .or_else(|| candidate_group.and_then(|group| group.mapping.clone()));
        let pid = baseline_group
            .and_then(|group| group.pid)
            .or_else(|| candidate_group.and_then(|group| group.pid));
        let rank = match transition {
            "stopped" => 0,
            "started" => 1,
            "still_consistent" => 2,
            _ => 3,
        };
        let magnitude = delta_per_sec.map(f64::abs).unwrap_or(0.0);
        transitions.push((
            rank,
            magnitude,
            json!({
                "mapping": mapping,
                "pid": pid,
                "transition": transition,
                "baseline_consistent": baseline_consistent,
                "candidate_consistent": candidate_consistent,
                "baseline_hitm_per_sec": baseline_rate,
                "candidate_hitm_per_sec": candidate_rate,
                "delta_per_sec": delta_per_sec,
                "baseline_runs_present": baseline_group.map(|group| group.runs_present),
                "candidate_runs_present": candidate_group.map(|group| group.runs_present),
                "in_baseline": baseline_group.is_some(),
                "in_candidate": candidate_group.is_some(),
            }),
        ));
    }
    transitions.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.total_cmp(&a.1)));
    let transitions: Vec<Value> = transitions
        .into_iter()
        .take(MAX_DIFF_C2C_MAPPINGS)
        .map(|(_, _, value)| value)
        .collect();

    let comparable = baseline_repeat
        .map(C2cRepeatKpis::evidence_sufficient)
        .unwrap_or(false)
        && candidate_repeat
            .map(C2cRepeatKpis::evidence_sufficient)
            .unwrap_or(false);

    json!({
        "baseline": side(baseline_repeat),
        "candidate": side(candidate_repeat),
        "comparable": comparable,
        "hitm_per_sec": Kpi::optional(
            baseline_repeat.and_then(|repeat| repeat.hitm_per_sec),
            candidate_repeat.and_then(|repeat| repeat.hitm_per_sec),
        )
        .to_json(),
        "transitions": transitions,
        "note": "repeated-c2c comparison: `comparable` requires at least two completed runs on both sides. \
                 `hitm_per_sec` is the comparable number (hotspot rows are summed across runs), and a \
                 `stopped` transition means contention on that mapping was consistent in the baseline and \
                 no longer consistent in the candidate.",
    })
}

/// Warn when repeated-c2c evidence cannot support a comparison.
fn c2c_repeat_warning(baseline: &C2cKpis, candidate: &C2cKpis) -> Option<Value> {
    let baseline_repeat = baseline.repeat.as_ref();
    let candidate_repeat = candidate.repeat.as_ref();
    match (baseline_repeat, candidate_repeat) {
        (None, None) => None,
        (Some(baseline), Some(candidate)) => {
            if baseline.evidence_sufficient() && candidate.evidence_sufficient() {
                return None;
            }
            Some(json!({
                "code": "c2c_repeat_insufficient",
                "severity": "warning",
                "baseline_completed": baseline.completed,
                "candidate_completed": candidate.completed,
                "message": "at least one side has fewer than two completed c2c runs; hitm_per_sec and group consistency are a point sample, not a comparison. Re-capture with --repeat 2 or more.",
            }))
        }
        _ => Some(json!({
            "code": "c2c_repeat_one_sided",
            "severity": "warning",
            "message": "only one side has a repeated c2c capture; run `jprof c2c --repeat N` on both sessions before quoting hitm_per_sec or a consistency change.",
        })),
    }
}

fn syscalls_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let mut names: Vec<&String> = baseline
        .syscalls
        .keys()
        .chain(candidate.syscalls.keys())
        .collect();
    names.sort_unstable();
    names.dedup();
    let mut rows = serde_json::Map::new();
    for name in names {
        let baseline_syscall = baseline.syscalls.get(name);
        let candidate_syscall = candidate.syscalls.get(name);
        let count = |value: Option<&SyscallKpis>, field: fn(&SyscallKpis) -> i64| {
            value.map(|syscall| field(syscall) as f64)
        };
        rows.insert(
            name.clone(),
            json!({
                "count": Kpi::optional(
                    count(baseline_syscall, |syscall| syscall.count),
                    count(candidate_syscall, |syscall| syscall.count),
                ).to_json(),
                "total_ms": Kpi::optional(
                    baseline_syscall.map(|syscall| syscall.total_ns as f64 / 1_000_000.0),
                    candidate_syscall.map(|syscall| syscall.total_ns as f64 / 1_000_000.0),
                ).to_json(),
                "p50_us": Kpi::optional(
                    baseline_syscall.and_then(SyscallKpis::p50_us),
                    candidate_syscall.and_then(SyscallKpis::p50_us),
                ).to_json(),
                "p99_us": Kpi::optional(
                    baseline_syscall.and_then(SyscallKpis::p99_us),
                    candidate_syscall.and_then(SyscallKpis::p99_us),
                ).to_json(),
                "max_us": Kpi::optional(
                    baseline_syscall.map(SyscallKpis::max_us),
                    candidate_syscall.map(SyscallKpis::max_us),
                ).to_json(),
                "orphan_ends": Kpi::optional(
                    count(baseline_syscall, |syscall| syscall.orphan_ends),
                    count(candidate_syscall, |syscall| syscall.orphan_ends),
                ).to_json(),
                "overwrites": Kpi::optional(
                    count(baseline_syscall, |syscall| syscall.overwrites),
                    count(candidate_syscall, |syscall| syscall.overwrites),
                ).to_json(),
                "dropped_events": Kpi::optional(
                    count(baseline_syscall, |syscall| syscall.dropped_events),
                    count(candidate_syscall, |syscall| syscall.dropped_events),
                ).to_json(),
            }),
        );
    }
    let mut thread_keys: Vec<(String, u32)> = baseline
        .syscall_threads
        .keys()
        .chain(candidate.syscall_threads.keys())
        .cloned()
        .collect();
    thread_keys.sort();
    thread_keys.dedup();
    let thread_rows_total = thread_keys.len();
    thread_keys.sort_by(|a, b| {
        let total = |key: &(String, u32)| {
            baseline
                .syscall_threads
                .get(key)
                .map(|thread| thread.total_ns)
                .unwrap_or(0)
                .max(
                    candidate
                        .syscall_threads
                        .get(key)
                        .map(|thread| thread.total_ns)
                        .unwrap_or(0),
                )
        };
        total(b).cmp(&total(a)).then_with(|| a.cmp(b))
    });
    thread_keys.truncate(MAX_DIFF_SYSCALL_THREADS);
    thread_keys.sort();
    let mut thread_rows = Vec::with_capacity(thread_keys.len());
    for key in &thread_keys {
        let baseline_thread = baseline.syscall_threads.get(key);
        let candidate_thread = candidate.syscall_threads.get(key);
        thread_rows.push(json!({
            "syscall": key.0,
            "tid": key.1,
            "tgid": baseline_thread
                .or(candidate_thread)
                .and_then(|thread| thread.tgid),
            "thread_name": baseline_thread
                .or(candidate_thread)
                .map(|thread| thread.thread_name.clone())
                .unwrap_or_default(),
            "count": Kpi::optional(
                baseline_thread.map(|thread| thread.count as f64),
                candidate_thread.map(|thread| thread.count as f64),
            ).to_json(),
            "total_ms": Kpi::optional(
                baseline_thread.map(|thread| thread.total_ns as f64 / 1_000_000.0),
                candidate_thread.map(|thread| thread.total_ns as f64 / 1_000_000.0),
            ).to_json(),
            "avg_us": Kpi::optional(
                baseline_thread.and_then(SyscallThreadKpis::avg_us),
                candidate_thread.and_then(SyscallThreadKpis::avg_us),
            ).to_json(),
            "max_us": Kpi::optional(
                baseline_thread.map(SyscallThreadKpis::max_us),
                candidate_thread.map(SyscallThreadKpis::max_us),
            ).to_json(),
        }));
    }
    json!({
        "baseline_configured": baseline.syscalls.keys().collect::<Vec<_>>(),
        "candidate_configured": candidate.syscalls.keys().collect::<Vec<_>>(),
        "syscalls": rows,
        "thread_rows": thread_rows,
        "thread_rows_truncated": thread_rows_total > MAX_DIFF_SYSCALL_THREADS,
        "note": "one row per configured syscall_ preset; null means the syscall was not configured in that session, \
                 0 means configured but no completed call. Latency is enter->exit syscall residence, not queue time. \
                 thread_rows are per (syscall, tid) slices (top 12 per preset per session, top 32 across both); a \
                 null side means the slice was not in that session's top list, not necessarily zero calls.",
    })
}

fn pmu_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let mut ranked: Vec<(u32, u64)> = baseline
        .pmu_threads
        .keys()
        .chain(candidate.pmu_threads.keys())
        .map(|tid| {
            let cycles = |threads: &BTreeMap<u32, PmuCounters>| {
                threads
                    .get(tid)
                    .and_then(|counters| counters.cycles)
                    .unwrap_or(0)
            };
            (
                *tid,
                cycles(&baseline.pmu_threads).max(cycles(&candidate.pmu_threads)),
            )
        })
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let threads_truncated = ranked.len() > MAX_DIFF_PMU_THREADS;
    ranked.truncate(MAX_DIFF_PMU_THREADS);
    ranked.sort_unstable_by_key(|(tid, _)| *tid);

    let mut threads = serde_json::Map::new();
    for (tid, _) in ranked {
        let baseline_thread = baseline.pmu_threads.get(&tid);
        let candidate_thread = candidate.pmu_threads.get(&tid);
        let counter = |value: Option<&PmuCounters>, field: fn(&PmuCounters) -> Option<u64>| {
            value.and_then(field).map(|counter| counter as f64)
        };
        threads.insert(
            tid.to_string(),
            json!({
                "cycles": Kpi::optional(
                    counter(baseline_thread, |counters| counters.cycles),
                    counter(candidate_thread, |counters| counters.cycles),
                ).to_json(),
                "instructions": Kpi::optional(
                    counter(baseline_thread, |counters| counters.instructions),
                    counter(candidate_thread, |counters| counters.instructions),
                ).to_json(),
                "ipc": Kpi::optional(
                    baseline_thread.and_then(PmuCounters::ipc),
                    candidate_thread.and_then(PmuCounters::ipc),
                ).to_json(),
                "llc_misses": Kpi::optional(
                    counter(baseline_thread, |counters| counters.llc_misses),
                    counter(candidate_thread, |counters| counters.llc_misses),
                ).to_json(),
                "dtlb_loads": Kpi::optional(
                    counter(baseline_thread, |counters| counters.dtlb_loads),
                    counter(candidate_thread, |counters| counters.dtlb_loads),
                ).to_json(),
                "dtlb_load_misses": Kpi::optional(
                    counter(baseline_thread, |counters| counters.dtlb_load_misses),
                    counter(candidate_thread, |counters| counters.dtlb_load_misses),
                ).to_json(),
                "dtlb_store_misses": Kpi::optional(
                    counter(baseline_thread, |counters| counters.dtlb_store_misses),
                    counter(candidate_thread, |counters| counters.dtlb_store_misses),
                ).to_json(),
            }),
        );
    }
    json!({
        "baseline_available": baseline.pmu_available,
        "candidate_available": candidate.pmu_available,
        "aggregate": {
            "dtlb_loads": Kpi::optional(
                baseline.pmu_aggregate.dtlb_loads.map(|v| v as f64),
                candidate.pmu_aggregate.dtlb_loads.map(|v| v as f64),
            ).to_json(),
            "dtlb_load_misses": Kpi::optional(
                baseline.pmu_aggregate.dtlb_load_misses.map(|v| v as f64),
                candidate.pmu_aggregate.dtlb_load_misses.map(|v| v as f64),
            ).to_json(),
            "dtlb_store_misses": Kpi::optional(
                baseline.pmu_aggregate.dtlb_store_misses.map(|v| v as f64),
                candidate.pmu_aggregate.dtlb_store_misses.map(|v| v as f64),
            ).to_json(),
            "dtlb_load_miss_rate": Kpi::optional(
                baseline.pmu_aggregate.dtlb_load_miss_rate(),
                candidate.pmu_aggregate.dtlb_load_miss_rate(),
            ).to_json(),
        },
        "baseline_threads": baseline.pmu_threads.len(),
        "candidate_threads": candidate.pmu_threads.len(),
        "threads": threads,
        "threads_truncated": threads_truncated,
        "note": "per-thread counters from sessions.config_json.pmu.threads, top threads by cycles; null means the \
                 thread or the whole PMU was absent in that session, never zero",
    })
}

fn cpu_accounting_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    let total = |b: u64, c: u64| {
        Kpi::optional(
            baseline
                .cpu_accounting
                .available
                .then_some(b as f64 / 1_000_000.0),
            candidate
                .cpu_accounting
                .available
                .then_some(c as f64 / 1_000_000.0),
        )
        .to_json()
    };
    let base = &baseline.cpu_accounting;
    let cand = &candidate.cpu_accounting;

    let mut tids: Vec<u32> = base
        .threads
        .keys()
        .chain(cand.threads.keys())
        .copied()
        .collect();
    tids.sort_unstable();
    tids.dedup();
    let mut threads = serde_json::Map::new();
    for tid in tids {
        let b = base.threads.get(&tid);
        let c = cand.threads.get(&tid);
        let counter = |value: Option<&ThreadCpuKpis>, field: fn(&ThreadCpuKpis) -> u64| {
            value.map(|thread| field(thread) as f64)
        };
        let switches = |value: Option<&ThreadCpuKpis>, field: fn(&ThreadCpuKpis) -> Option<u64>| {
            value.and_then(field).map(|count| count as f64)
        };
        threads.insert(
            tid.to_string(),
            json!({
                "tgid": b.or(c).map(|thread| thread.tgid).unwrap_or(0),
                "thread_name": b.or(c).map(|thread| thread.thread_name.clone()).unwrap_or_default(),
                "user_ms": Kpi::optional(
                    counter(b, |thread| thread.user_ns).map(|ns| ns / 1_000_000.0),
                    counter(c, |thread| thread.user_ns).map(|ns| ns / 1_000_000.0),
                ).to_json(),
                "system_ms": Kpi::optional(
                    counter(b, |thread| thread.system_ns).map(|ns| ns / 1_000_000.0),
                    counter(c, |thread| thread.system_ns).map(|ns| ns / 1_000_000.0),
                ).to_json(),
                "total_ms": Kpi::optional(
                    counter(b, |thread| thread.total_ns).map(|ns| ns / 1_000_000.0),
                    counter(c, |thread| thread.total_ns).map(|ns| ns / 1_000_000.0),
                ).to_json(),
                "voluntary_ctxt_switches": Kpi::optional(
                    switches(b, |thread| thread.voluntary_ctxt_switches),
                    switches(c, |thread| thread.voluntary_ctxt_switches),
                ).to_json(),
                "involuntary_ctxt_switches": Kpi::optional(
                    switches(b, |thread| thread.involuntary_ctxt_switches),
                    switches(c, |thread| thread.involuntary_ctxt_switches),
                ).to_json(),
            }),
        );
    }
    json!({
        "baseline_available": base.available,
        "candidate_available": cand.available,
        "baseline_reason": base.reason,
        "candidate_reason": cand.reason,
        "user_ms": total(base.user_ns, cand.user_ns),
        "system_ms": total(base.system_ns, cand.system_ns),
        "total_ms": total(base.total_ns, cand.total_ns),
        "voluntary_ctxt_switches": Kpi::optional(
            base.available.then_some(base.voluntary_ctxt_switches as f64),
            cand.available.then_some(cand.voluntary_ctxt_switches as f64),
        ).to_json(),
        "involuntary_ctxt_switches": Kpi::optional(
            base.available.then_some(base.involuntary_ctxt_switches as f64),
            cand.available.then_some(cand.involuntary_ctxt_switches as f64),
        ).to_json(),
        "threads": threads,
        "threads_truncated": {
            "baseline": base.threads_truncated,
            "candidate": cand.threads_truncated,
        },
        "note": "OS utime+stime and ctxt-switch snapshot deltas over the window. A session captured before the sidecar, \
                 a thread outside that side's top-32 view, or a thread absent from one snapshot is null, never zero. \
                 This is kernel accounting, not hardware cycles (see pmu).",
    })
}

fn futex_block(baseline: &SessionKpis, candidate: &SessionKpis) -> Value {
    json!({
        "waits": Kpi::optional(baseline.futex_waits, candidate.futex_waits).to_json(),
        "total_ms": Kpi::optional(baseline.futex_total_ms, candidate.futex_total_ms).to_json(),
        "note": "futex waits/time from sessions.config_json.futex; null means futex tracking was disabled or unavailable.",
    })
}

fn futex_kpis(config: &Value) -> (Option<f64>, Option<f64>) {
    let Some(futex) = config.get("futex") else {
        return (None, None);
    };
    let waits = futex.get("count").and_then(Value::as_u64).map(|v| v as f64);
    let total_ms = futex
        .get("total_ns")
        .and_then(Value::as_u64)
        .map(|ns| ns as f64 / 1_000_000.0);
    (waits, total_ms)
}

fn custom_kpis(
    config: &Value,
) -> (
    BTreeMap<String, u64>,
    BTreeMap<String, CustomPairKpis>,
    BTreeMap<String, CustomSeriesKpis>,
) {
    let mut events = BTreeMap::new();
    if let Some(event_types) = config
        .pointer("/jfr/custom_events/event_types")
        .and_then(Value::as_object)
    {
        for (name, summary) in event_types {
            let count = summary
                .get("event_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            events.insert(name.clone(), count);
        }
    }

    let mut pairs = BTreeMap::new();
    if let Some(pair_map) = config
        .pointer("/jfr/custom_pairs/pairs")
        .and_then(Value::as_object)
    {
        for (name, summary) in pair_map {
            pairs.insert(
                name.clone(),
                CustomPairKpis {
                    matched: summary.get("matched").and_then(Value::as_u64).unwrap_or(0) as f64,
                    p50_us: summary.get("p50_us").and_then(Value::as_f64),
                    p99_us: summary.get("p99_us").and_then(Value::as_f64),
                    max_us: summary.get("max_us").and_then(Value::as_f64),
                    unmatched_starts: summary
                        .get("unmatched_starts")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as f64,
                    unmatched_ends: summary
                        .get("unmatched_ends")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as f64,
                    inflight_overflow: summary
                        .get("inflight_overflow")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as f64,
                },
            );
        }
    }
    let mut series = BTreeMap::new();
    if let Some(series_map) = config
        .pointer("/jfr/custom_series/series")
        .and_then(Value::as_object)
    {
        for (name, summary) in series_map {
            let mut groups = BTreeMap::new();
            if let Some(group_map) = summary.get("groups").and_then(Value::as_object) {
                for (group, aggregate) in group_map {
                    groups.insert(
                        group.clone(),
                        CustomSeriesGroupKpis {
                            count: aggregate.get("count").and_then(Value::as_u64).unwrap_or(0),
                            max: aggregate.get("max").and_then(Value::as_i64).unwrap_or(0),
                            last: aggregate.get("last").and_then(Value::as_i64).unwrap_or(0),
                        },
                    );
                }
            }
            series.insert(
                name.clone(),
                CustomSeriesKpis {
                    events: summary.get("events").and_then(Value::as_u64).unwrap_or(0),
                    groups,
                },
            );
        }
    }
    (events, pairs, series)
}

fn handoff_kpis(
    conn: &Connection,
    session_id: &str,
) -> Result<(HandoffAggregate, HandoffAggregate)> {
    let rows = load_handoff_latency(conn, session_id, 100_000)?;
    let mut all = HandoffAggregate::default();
    let mut cross_process = HandoffAggregate::default();
    for row in &rows {
        all.add(row);
        if row.producer_tgid != row.consumer_tgid {
            cross_process.add(row);
        }
    }
    Ok((all, cross_process))
}

fn c2c_kpis(conn: &Connection, session_id: &str, config: &Value) -> Result<C2cKpis> {
    let (rows, local_hitm, remote_hitm, mappings_resolved): (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(local_hitm), 0), COALESCE(SUM(remote_hitm), 0),
                    COALESCE(SUM(mapping IS NOT NULL), 0)
             FROM c2c_hotspots WHERE session_id = ?1",
            params![session_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .with_context(|| format!("summing c2c hotspots for {session_id}"))?;
    let distinct_mappings: i64 = conn
        .query_row(
            "SELECT COUNT(DISTINCT mapping) FROM c2c_hotspots
             WHERE session_id = ?1 AND mapping IS NOT NULL",
            params![session_id],
            |row| row.get(0),
        )
        .with_context(|| format!("counting c2c mappings for {session_id}"))?;
    let mut mappings = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT mapping, COUNT(*), COALESCE(SUM(local_hitm), 0),
                        COALESCE(SUM(remote_hitm), 0)
                 FROM c2c_hotspots
                 WHERE session_id = ?1 AND mapping IS NOT NULL
                 GROUP BY mapping
                 ORDER BY COUNT(*) DESC, mapping ASC
                 LIMIT ?2",
            )
            .context("preparing c2c mapping summary query")?;
        let rows = stmt
            .query_map(params![session_id, MAX_DIFF_C2C_MAPPINGS as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    C2cMappingKpis {
                        rows: row.get(1)?,
                        local_hitm: row.get(2)?,
                        remote_hitm: row.get(3)?,
                    },
                ))
            })
            .with_context(|| format!("querying c2c mappings for {session_id}"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .context("reading c2c mapping rows")?;
        mappings.extend(rows);
    }
    let available = config
        .pointer("/c2c/available")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok(C2cKpis {
        available,
        rows,
        local_hitm,
        remote_hitm,
        mappings_resolved,
        mappings_truncated: distinct_mappings > MAX_DIFF_C2C_MAPPINGS as i64,
        mappings,
        repeat: c2c_repeat_kpis(config),
    })
}

/// Parse the repeated-capture block written by `jprof c2c --repeat N`.
///
/// Returns `None` when the session has no repeated capture, so the diff can say
/// "one side did not repeat" instead of inventing zeros.
fn c2c_repeat_kpis(config: &Value) -> Option<C2cRepeatKpis> {
    let repeat = config.pointer("/c2c/repeat")?;
    if !repeat.is_object() {
        return None;
    }
    let u64_field = |value: &Value, key: &str| value.get(key).and_then(Value::as_u64).unwrap_or(0);
    let f64_field = |value: &Value, key: &str| value.get(key).and_then(Value::as_f64);
    let mut groups: BTreeMap<String, C2cRepeatGroupKpis> = BTreeMap::new();
    let mut groups_truncated = false;
    if let Some(list) = repeat.get("groups").and_then(Value::as_array) {
        for group in list {
            if groups.len() >= MAX_DIFF_C2C_MAPPINGS {
                groups_truncated = true;
                break;
            }
            let mapping = group
                .get("mapping")
                .and_then(Value::as_str)
                .map(str::to_string);
            let pid = group.get("pid").and_then(Value::as_i64);
            groups.insert(
                c2c_repeat_group_key(mapping.as_deref(), pid),
                C2cRepeatGroupKpis {
                    mapping,
                    pid,
                    hitm_per_sec: f64_field(group, "hitm_per_sec"),
                    runs_present: u64_field(group, "runs_present"),
                    consistent: group
                        .get("consistent")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                },
            );
        }
    }
    let rate = repeat.get("run_rate_stats");
    Some(C2cRepeatKpis {
        requested: u64_field(repeat, "requested"),
        completed: u64_field(repeat, "completed"),
        failed: u64_field(repeat, "failed"),
        captured_sec: f64_field(repeat, "captured_sec"),
        hitm_per_sec: repeat
            .pointer("/totals/hitm_per_sec")
            .and_then(Value::as_f64),
        min_per_sec: rate
            .and_then(|stats| stats.get("min_per_sec"))
            .and_then(Value::as_f64),
        median_per_sec: rate
            .and_then(|stats| stats.get("median_per_sec"))
            .and_then(Value::as_f64),
        max_per_sec: rate
            .and_then(|stats| stats.get("max_per_sec"))
            .and_then(Value::as_f64),
        runs_with_hitm: u64_field(repeat, "runs_with_hitm"),
        groups,
        groups_truncated,
    })
}

fn c2c_repeat_group_key(mapping: Option<&str>, pid: Option<i64>) -> String {
    match (mapping, pid) {
        (Some(mapping), Some(pid)) => format!("{mapping}#pid={pid}"),
        (Some(mapping), None) => mapping.to_string(),
        (None, Some(pid)) => format!("<unmapped>#pid={pid}"),
        (None, None) => "<unmapped>".to_string(),
    }
}

/// Per-thread OS CPU accounting persisted in `thread_cpu`.
fn cpu_accounting_kpis(
    conn: &Connection,
    session_id: &str,
    config: &Value,
) -> Result<CpuAccountingKpis> {
    let totals = thread_cpu_totals(conn, session_id)?;
    let count = count_thread_cpu(conn, session_id)?;
    let meta = config.get("cpu_accounting");
    let reason = (count == 0).then(|| {
        meta.and_then(|value| value.get("reason"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                if meta.is_some() {
                    "captured, but no thread existed in both snapshots".to_string()
                } else {
                    "session predates per-thread CPU accounting".to_string()
                }
            })
    });
    let mut cpu = CpuAccountingKpis {
        available: count > 0,
        reason,
        user_ns: totals.user_ns,
        system_ns: totals.system_ns,
        total_ns: totals.total_ns,
        voluntary_ctxt_switches: totals.voluntary_ctxt_switches,
        involuntary_ctxt_switches: totals.involuntary_ctxt_switches,
        threads_truncated: count > MAX_DIFF_CPU_THREADS as u64,
        ..CpuAccountingKpis::default()
    };
    for row in load_thread_cpu(conn, session_id, MAX_DIFF_CPU_THREADS as u32, 0)? {
        cpu.threads.insert(
            row.tid,
            ThreadCpuKpis {
                tgid: row.tgid,
                thread_name: row.thread_name,
                user_ns: row.user_ns,
                system_ns: row.system_ns,
                total_ns: row.total_ns,
                voluntary_ctxt_switches: row.voluntary_ctxt_switches,
                involuntary_ctxt_switches: row.involuntary_ctxt_switches,
            },
        );
    }
    Ok(cpu)
}

/// Configured syscall presets in a session.
///
/// The collector records one zeroed `custom_probe_latency` row per configured
/// pair, so a row's presence distinguishes "configured but unused" (count 0)
/// from "not configured" (no row).
fn syscall_kpis(conn: &Connection, session_id: &str) -> Result<BTreeMap<String, SyscallKpis>> {
    let rows = load_custom_probe_latency(conn, session_id, None)?;
    let mut syscalls = BTreeMap::new();
    for row in rows {
        let Some(name) = row.pair_name.strip_prefix("syscall_") else {
            continue;
        };
        syscalls.insert(
            name.to_string(),
            SyscallKpis {
                count: row.count,
                total_ns: row.total_ns,
                max_ns: row.max_ns,
                histogram: row.histogram,
                orphan_ends: row.orphan_ends,
                overwrites: row.overwrites,
                dropped_events: row.dropped_events,
            },
        );
    }
    Ok(syscalls)
}

/// Per-thread PMU counters persisted under `sessions.config_json.pmu.threads`.
/// Per-thread syscall slices (top 12 threads of each preset).
fn syscall_thread_kpis(
    conn: &Connection,
    session_id: &str,
) -> Result<BTreeMap<(String, u32), SyscallThreadKpis>> {
    let rows = load_syscall_pair_threads(conn, session_id, 12)?;
    let mut threads = BTreeMap::new();
    for row in rows {
        let name = row
            .pair_name
            .strip_prefix("syscall_")
            .unwrap_or(&row.pair_name)
            .to_string();
        threads.insert(
            (name, row.tid.max(0) as u32),
            SyscallThreadKpis {
                tgid: row.tgid,
                thread_name: row.thread_name,
                count: row.count,
                total_ns: row.total_ns,
                max_ns: row.max_ns,
            },
        );
    }
    Ok(threads)
}

fn pmu_kpis(config: &Value) -> (Option<bool>, PmuCounters, BTreeMap<u32, PmuCounters>) {
    let Some(pmu) = config.get("pmu") else {
        return (None, PmuCounters::default(), BTreeMap::new());
    };
    let available = pmu.get("available").and_then(Value::as_bool);
    let aggregate = PmuCounters {
        cycles: pmu.get("cycles").and_then(Value::as_u64),
        instructions: pmu.get("instructions").and_then(Value::as_u64),
        llc_misses: pmu.get("llc_misses").and_then(Value::as_u64),
        branch_misses: pmu.get("branch_misses").and_then(Value::as_u64),
        dtlb_loads: pmu.get("dtlb_loads").and_then(Value::as_u64),
        dtlb_load_misses: pmu.get("dtlb_load_misses").and_then(Value::as_u64),
        dtlb_store_misses: pmu.get("dtlb_store_misses").and_then(Value::as_u64),
    };
    let mut threads = BTreeMap::new();
    if let Some(map) = pmu.get("threads").and_then(Value::as_object) {
        for (tid, counters) in map {
            let Ok(tid) = tid.parse::<u32>() else {
                continue;
            };
            threads.insert(
                tid,
                PmuCounters {
                    cycles: counters.get("cycles").and_then(Value::as_u64),
                    instructions: counters.get("instructions").and_then(Value::as_u64),
                    llc_misses: counters.get("llc_misses").and_then(Value::as_u64),
                    branch_misses: counters.get("branch_misses").and_then(Value::as_u64),
                    dtlb_loads: counters.get("dtlb_loads").and_then(Value::as_u64),
                    dtlb_load_misses: counters.get("dtlb_load_misses").and_then(Value::as_u64),
                    dtlb_store_misses: counters.get("dtlb_store_misses").and_then(Value::as_u64),
                },
            );
        }
    }
    (available, aggregate, threads)
}

fn differential_stacks(
    conn: &Connection,
    baseline_id: &str,
    candidate_id: &str,
    kind: &str,
    min_delta_pct: f64,
) -> Result<Value> {
    let baseline = stack_counts(conn, baseline_id, kind)?;
    let candidate = stack_counts(conn, candidate_id, kind)?;
    let baseline_total: i64 = baseline.values().sum();
    let candidate_total: i64 = candidate.values().sum();

    let mut stack_names: Vec<&String> = baseline.keys().chain(candidate.keys()).collect();
    stack_names.sort_unstable();
    stack_names.dedup();

    let mut positive = Vec::new();
    let mut negative = Vec::new();
    for name in stack_names {
        let baseline_samples = *baseline.get(name).unwrap_or(&0);
        let candidate_samples = *candidate.get(name).unwrap_or(&0);
        let baseline_pct = if baseline_total > 0 {
            baseline_samples as f64 * 100.0 / baseline_total as f64
        } else {
            0.0
        };
        let candidate_pct = if candidate_total > 0 {
            candidate_samples as f64 * 100.0 / candidate_total as f64
        } else {
            0.0
        };
        let delta_pct = candidate_pct - baseline_pct;
        if delta_pct.abs() < min_delta_pct {
            continue;
        }
        let entry = json!({
            "stack_text": name,
            "baseline_samples": baseline_samples,
            "candidate_samples": candidate_samples,
            "baseline_pct": baseline_pct,
            "candidate_pct": candidate_pct,
            "delta_pct": delta_pct,
        });
        if delta_pct > 0.0 {
            positive.push((delta_pct, entry));
        } else if delta_pct < 0.0 {
            negative.push((delta_pct, entry));
        }
    }
    positive.sort_by(|a, b| b.0.total_cmp(&a.0));
    negative.sort_by(|a, b| a.0.total_cmp(&b.0));
    positive.truncate(MAX_DIFFERENTIAL_STACKS);
    negative.truncate(MAX_DIFFERENTIAL_STACKS);

    Ok(json!({
        "kind": kind,
        "baseline_total_samples": baseline_total,
        "candidate_total_samples": candidate_total,
        "positive": positive.into_iter().map(|(_, value)| value).collect::<Vec<_>>(),
        "negative": negative.into_iter().map(|(_, value)| value).collect::<Vec<_>>(),
    }))
}

fn stack_counts(
    conn: &Connection,
    session_id: &str,
    kind: &str,
) -> Result<std::collections::BTreeMap<String, i64>> {
    let mut stmt = conn
        .prepare(
            "SELECT stack_text, SUM(sample_count)
             FROM folded_stacks
             WHERE session_id = ?1 AND kind = ?2
             GROUP BY stack_text",
        )
        .context("preparing differential stack query")?;
    let rows = stmt
        .query_map(params![session_id, kind], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .with_context(|| format!("querying differential stacks for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading differential stack rows")?;
    Ok(rows.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asm::{insert_method_asm, MethodAsmRow, MAX_ASM_INSTRUCTIONS_PERSISTED};
    use crate::c2c::{insert_c2c_hotspots, C2cHotspotRow};
    use crate::cpu_accounting::{insert_thread_cpu, CpuAccountingRow};
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
    use crate::handoff::{bucket_index, insert_handoff_latency};
    use crate::session::{
        create_session, finish_session, insert_folded_stacks, upsert_session_metadata,
        FoldedStackRow,
    };
    use crate::uring::{insert_uring_histograms, UringHistogramRow};

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    fn seed(
        conn: &mut Connection,
        label: &str,
        cpu: &[(&str, i64)],
        offcpu_ns: i64,
        hist: &[(i64, i64, i64)],
        ipc: Option<f64>,
    ) -> String {
        let session =
            create_session(conn, 1, Some(label), &json!({"command": "test"}), &env()).unwrap();
        let rows: Vec<FoldedStackRow> = cpu
            .iter()
            .map(|(stack, count)| FoldedStackRow {
                kind: "cpu".into(),
                tid: 1,
                thread_name: "main".into(),
                stack_text: (*stack).to_string(),
                sample_count: *count,
                total_ns: *count * 1_000_000,
            })
            .chain(std::iter::once(FoldedStackRow {
                kind: "off_cpu".into(),
                tid: 1,
                thread_name: "main".into(),
                stack_text: "syscall".into(),
                sample_count: 1,
                total_ns: offcpu_ns,
            }))
            .collect();
        insert_folded_stacks(conn, &session.id, &rows).unwrap();
        let hist_rows: Vec<UringHistogramRow> = hist
            .iter()
            .map(|(opcode, bucket_us, count)| UringHistogramRow {
                opcode: *opcode,
                bucket_us: *bucket_us,
                count: *count,
                async_worker_count: if *opcode == 3 { 1 } else { 0 },
            })
            .collect();
        insert_uring_histograms(conn, &session.id, &hist_rows).unwrap();
        if let Some(ipc) = ipc {
            conn.execute(
                "INSERT INTO pmu_windows (session_id, cycles, instructions, ipc) VALUES (?1, ?2, ?3, ?4)",
                params![session.id, 1_000, (ipc * 1_000.0) as i64, ipc],
            )
            .unwrap();
        }
        finish_session(conn, &session.id, 10, 0).unwrap();
        session.id
    }

    fn db() -> (Connection, String, String) {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let baseline = seed(
            &mut conn,
            "baseline",
            &[
                ("App.read(App.java:10)", 80),
                ("App.write(App.java:20)", 20),
            ],
            1_000_000,
            &[(22, 8, 100)],
            Some(1.0),
        );
        let candidate = seed(
            &mut conn,
            "candidate",
            &[
                ("App.read(App.java:10)", 40),
                ("App.write(App.java:20)", 60),
            ],
            4_000_000,
            &[(22, 8, 40), (3, 1024, 60)],
            Some(2.0),
        );
        (conn, baseline, candidate)
    }

    fn seed_extras(
        conn: &mut Connection,
        session_id: &str,
        config: Value,
        handoffs: &[HandoffLatencyRow],
        c2c: &[C2cHotspotRow],
    ) {
        conn.execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            params![config.to_string(), session_id],
        )
        .unwrap();
        insert_handoff_latency(conn, session_id, handoffs).unwrap();
        insert_c2c_hotspots(conn, session_id, c2c).unwrap();
    }

    fn handoff_row(
        producer_tgid: i64,
        consumer_tgid: i64,
        count: i64,
        bucket: usize,
    ) -> HandoffLatencyRow {
        let mut histogram = vec![0i64; HANDOFF_BUCKETS];
        histogram[bucket] = count;
        HandoffLatencyRow {
            producer_tgid,
            consumer_tgid,
            producer_tid: producer_tgid + 1,
            consumer_tid: consumer_tgid + 1,
            count,
            total_ns: count * 10_000,
            max_ns: 20_000,
            histogram,
        }
    }

    fn hotspot(local: i64, remote: i64) -> C2cHotspotRow {
        C2cHotspotRow {
            cacheline: 0x1000,
            pid: Some(1),
            tid: Some(2),
            symbol: Some("test".into()),
            module: Some("test".into()),
            code_addr: None,
            java_method: None,
            local_hitm: local,
            remote_hitm: remote,
            loads: None,
            stores: None,
            source: "test".into(),
            mapping: None,
            mapping_offset: None,
        }
    }

    fn mapped_hotspot(mapping: &str, offset: i64, local: i64, remote: i64) -> C2cHotspotRow {
        C2cHotspotRow {
            mapping: Some(mapping.to_string()),
            mapping_offset: Some(offset),
            ..hotspot(local, remote)
        }
    }

    fn cpu_row(
        tid: u32,
        user_ns: u64,
        system_ns: u64,
        voluntary: Option<u64>,
        involuntary: Option<u64>,
    ) -> CpuAccountingRow {
        CpuAccountingRow {
            tgid: 1,
            tid,
            thread_name: format!("thread-{tid}"),
            user_ns,
            system_ns,
            total_ns: user_ns + system_ns,
            voluntary_ctxt_switches: voluntary,
            involuntary_ctxt_switches: involuntary,
        }
    }

    /// Insert one configured syscall pair row.  `count` may be zero: the
    /// collector emits a zeroed row for every configured pair, which is how the
    /// diff distinguishes "configured but unused" from "not configured".
    fn seed_syscall(
        conn: &mut Connection,
        session_id: &str,
        pair_id: i64,
        name: &str,
        count: i64,
        total_ns: i64,
        max_ns: i64,
        bucket: usize,
        orphan_ends: i64,
    ) {
        let mut histogram = vec![0i64; 64];
        if let Some(slot) = histogram.get_mut(bucket) {
            *slot = count;
        }
        conn.execute(
            "INSERT INTO custom_probe_latency
                 (session_id, pair_id, pair_name, count, total_ns, max_ns,
                  histogram_json, orphan_ends, overwrites, dropped_events)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0)",
            params![
                session_id,
                pair_id,
                format!("syscall_{name}"),
                count,
                total_ns,
                max_ns,
                serde_json::to_string(&histogram).unwrap(),
                orphan_ends,
            ],
        )
        .unwrap();
    }

    #[test]
    fn diff_includes_futex_handoffs_custom_jfr_and_c2c() {
        let (mut conn, baseline, candidate) = db();
        let baseline_config = json!({
            "command": "test",
            "futex": {"count": 100, "total_ns": 1_000_000_000u64},
            "c2c": {"available": true},
            "jfr": {
                "custom_events": {"event_types": {
                    "com.example.Start": {"event_count": 10},
                    "com.example.End": {"event_count": 10}
                }},
                "custom_pairs": {"pairs": {"ring": {
                    "matched": 10, "p50_us": 100.0, "p99_us": 200.0, "max_us": 250.0,
                    "unmatched_starts": 1, "unmatched_ends": 0, "inflight_overflow": 0
                }}},
                "custom_series": {"series": {"backlog": {
                    "events": 100,
                    "groups": {"ring-0": {"count": 100, "max": 65536, "last": 1024}}
                }}}
            }
        });
        let candidate_config = json!({
            "command": "test",
            "futex": {"count": 50, "total_ns": 500_000_000u64},
            "c2c": {"available": true},
            "jfr": {
                "custom_events": {"event_types": {
                    "com.example.Start": {"event_count": 20},
                    "com.example.End": {"event_count": 20}
                }},
                "custom_pairs": {"pairs": {"ring": {
                    "matched": 20, "p50_us": 50.0, "p99_us": 75.0, "max_us": 100.0,
                    "unmatched_starts": 0, "unmatched_ends": 2, "inflight_overflow": 1
                }}},
                "custom_series": {"series": {"backlog": {
                    "events": 200,
                    "groups": {"ring-0": {"count": 200, "max": 32768, "last": 512}}
                }}}
            }
        });
        let bucket = bucket_index(10_000);
        seed_extras(
            &mut conn,
            &baseline,
            baseline_config,
            &[
                handoff_row(10, 20, 10, bucket),
                handoff_row(10, 10, 5, bucket),
            ],
            &[hotspot(2, 3)],
        );
        seed_extras(
            &mut conn,
            &candidate,
            candidate_config,
            &[
                handoff_row(10, 20, 20, bucket),
                handoff_row(10, 10, 5, bucket),
            ],
            &[hotspot(1, 1)],
        );

        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        assert_eq!(report["futex"]["waits"]["baseline"], 100.0);
        assert_eq!(report["futex"]["waits"]["candidate"], 50.0);
        assert_eq!(report["futex"]["waits"]["delta"], -50.0);
        assert_eq!(
            report["handoffs"]["cross_process"]["hops"]["baseline"],
            10.0
        );
        assert_eq!(
            report["handoffs"]["cross_process"]["hops"]["candidate"],
            20.0
        );
        assert_eq!(report["handoffs"]["all"]["hops"]["baseline"], 15.0);
        assert!(
            report["handoffs"]["cross_process"]["p50_us"]["baseline"]
                .as_f64()
                .unwrap()
                > 0.0
        );
        assert_eq!(
            report["jfr"]["custom_events"]["total_events"]["baseline"],
            20.0
        );
        assert_eq!(
            report["jfr"]["custom_events"]["total_events"]["candidate"],
            40.0
        );
        assert_eq!(
            report["jfr"]["custom_pairs"]["pairs"]["ring"]["matched"]["delta"],
            10.0
        );
        assert_eq!(
            report["jfr"]["custom_pairs"]["pairs"]["ring"]["p50_us"]["delta"],
            -50.0
        );
        assert_eq!(
            report["jfr"]["custom_pairs"]["pairs"]["ring"]["unmatched_ends"]["delta"],
            2.0
        );
        assert_eq!(
            report["jfr"]["custom_series"]["series"]["backlog"]["events"]["delta"],
            100.0
        );
        assert_eq!(
            report["jfr"]["custom_series"]["series"]["backlog"]["groups"]["ring-0"]["max"]["delta"],
            -32768.0
        );
        assert_eq!(
            report["jfr"]["custom_series"]["series"]["backlog"]["groups"]["ring-0"]["last"]
                ["delta"],
            -512.0
        );
        assert_eq!(report["c2c"]["remote_hitm"]["baseline"], 3.0);
        assert_eq!(report["c2c"]["remote_hitm"]["candidate"], 1.0);
        assert_eq!(report["c2c"]["remote_hitm"]["delta"], -2.0);
    }

    fn seed_syscall_thread(
        conn: &mut Connection,
        session_id: &str,
        pair_id: i64,
        name: &str,
        tid: i64,
        tgid: i64,
        thread_name: &str,
        count: i64,
        total_ns: i64,
        max_ns: i64,
    ) {
        conn.execute(
            "INSERT INTO custom_probe_pair_threads
                 (session_id, pair_id, pair_name, tid, tgid, thread_name,
                  count, total_ns, max_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                session_id,
                pair_id,
                format!("syscall_{name}"),
                tid,
                tgid,
                thread_name,
                count,
                total_ns,
                max_ns,
            ],
        )
        .unwrap();
    }

    #[test]
    fn diff_includes_syscalls_pmu_threads_and_c2c_mappings() {
        let (mut conn, baseline, candidate) = db();
        seed_extras(
            &mut conn,
            &baseline,
            json!({
                "command": "test",
                "c2c": {"available": true},
                "cpu_accounting": {"enabled": true, "available": true, "rows": 2},
                "pmu": {"available": true, "threads": {
                    "101": {"cycles": 1000, "instructions": 2000, "llc_misses": 5},
                    "102": {"cycles": 500, "instructions": 250}
                }}
            }),
            &[],
            &[
                mapped_hotspot("/dev/shm/ring", 0, 2, 3),
                mapped_hotspot("/dev/shm/ring", 64, 1, 4),
                hotspot(1, 1),
            ],
        );
        seed_extras(
            &mut conn,
            &candidate,
            json!({
                "command": "test",
                "c2c": {"available": true},
                "cpu_accounting": {"enabled": true, "available": true, "rows": 1},
                "pmu": {"available": true, "threads": {
                    "101": {"cycles": 3000, "instructions": 9000, "llc_misses": 10},
                    "103": {"cycles": 100, "instructions": 300}
                }}
            }),
            &[],
            &[mapped_hotspot("/dev/shm/ring", 0, 5, 5)],
        );
        seed_syscall(
            &mut conn, &baseline, 1, "futex", 100, 2_000_000, 40_000, 14, 2,
        );
        seed_syscall(&mut conn, &baseline, 2, "clock_gettime", 0, 0, 0, 0, 0);
        seed_syscall(
            &mut conn, &candidate, 1, "futex", 50, 500_000, 20_000, 12, 0,
        );
        seed_syscall(
            &mut conn,
            &candidate,
            3,
            "sched_yield",
            7,
            70_000,
            12_000,
            5,
            0,
        );
        insert_thread_cpu(
            &mut conn,
            &baseline,
            &[
                cpu_row(101, 1_000_000, 500_000, Some(3), Some(1)),
                cpu_row(102, 1_000_000, 0, Some(1), Some(0)),
            ],
        )
        .unwrap();
        insert_thread_cpu(
            &mut conn,
            &candidate,
            &[cpu_row(101, 3_000_000, 1_000_000, Some(5), Some(2))],
        )
        .unwrap();
        seed_syscall_thread(
            &mut conn, &baseline, 1, "futex", 10, 100, "producer", 100, 2_000_000, 40_000,
        );
        seed_syscall_thread(
            &mut conn, &baseline, 1, "futex", 20, 200, "consumer", 50, 1_000_000, 30_000,
        );
        seed_syscall_thread(
            &mut conn, &candidate, 1, "futex", 10, 100, "producer", 50, 500_000, 20_000,
        );

        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();

        let thread_rows = report["syscalls"]["thread_rows"].as_array().unwrap();
        assert_eq!(thread_rows.len(), 2);
        let producer = thread_rows.iter().find(|row| row["tid"] == 10).unwrap();
        assert_eq!(producer["syscall"], "futex");
        assert_eq!(producer["thread_name"], "producer");
        assert_eq!(producer["count"]["baseline"], 100.0);
        assert_eq!(producer["count"]["delta"], -50.0);
        assert_eq!(producer["total_ms"]["delta"], -1.5);
        assert_eq!(producer["avg_us"]["baseline"], 20.0);
        let consumer = thread_rows.iter().find(|row| row["tid"] == 20).unwrap();
        assert_eq!(consumer["count"]["candidate"], Value::Null);
        assert_eq!(report["syscalls"]["thread_rows_truncated"], false);

        assert_eq!(report["cpu_accounting"]["baseline_available"], true);
        assert_eq!(report["cpu_accounting"]["candidate_available"], true);
        assert_eq!(report["cpu_accounting"]["user_ms"]["baseline"], 2.0);
        assert_eq!(report["cpu_accounting"]["user_ms"]["candidate"], 3.0);
        assert_eq!(report["cpu_accounting"]["user_ms"]["delta"], 1.0);
        assert_eq!(report["cpu_accounting"]["system_ms"]["delta"], 0.5);
        assert_eq!(
            report["cpu_accounting"]["threads"]["101"]["total_ms"]["baseline"],
            1.5
        );
        assert_eq!(
            report["cpu_accounting"]["threads"]["101"]["total_ms"]["delta"],
            2.5
        );
        assert_eq!(
            report["cpu_accounting"]["threads"]["101"]["voluntary_ctxt_switches"]["delta"],
            2.0
        );
        assert_eq!(
            report["cpu_accounting"]["threads"]["102"]["total_ms"]["candidate"],
            Value::Null
        );
        assert_eq!(
            report["cpu_accounting"]["threads_truncated"]["baseline"],
            json!(false)
        );

        assert_eq!(
            report["syscalls"]["syscalls"]["futex"]["count"]["delta"],
            -50.0
        );
        assert_eq!(
            report["syscalls"]["syscalls"]["futex"]["total_ms"]["delta"],
            -1.5
        );
        let baseline_p50 = report["syscalls"]["syscalls"]["futex"]["p50_us"]["baseline"]
            .as_f64()
            .unwrap();
        let candidate_p50 = report["syscalls"]["syscalls"]["futex"]["p50_us"]["candidate"]
            .as_f64()
            .unwrap();
        assert!(
            baseline_p50 > candidate_p50,
            "baseline p50 {baseline_p50} should exceed candidate {candidate_p50}"
        );
        assert_eq!(
            report["syscalls"]["syscalls"]["futex"]["orphan_ends"]["delta"],
            -2.0
        );
        assert_eq!(
            report["syscalls"]["syscalls"]["clock_gettime"]["count"]["baseline"], 0.0,
            "a configured syscall with no calls is zero, not null"
        );
        assert_eq!(
            report["syscalls"]["syscalls"]["clock_gettime"]["count"]["candidate"],
            Value::Null,
            "an unconfigured syscall is null, not zero"
        );
        assert_eq!(
            report["syscalls"]["syscalls"]["sched_yield"]["count"]["baseline"],
            Value::Null
        );
        assert_eq!(
            report["syscalls"]["syscalls"]["sched_yield"]["count"]["candidate"],
            7.0
        );

        assert_eq!(report["pmu"]["threads"]["101"]["cycles"]["delta"], 2000.0);
        assert_eq!(report["pmu"]["threads"]["101"]["ipc"]["baseline"], 2.0);
        assert_eq!(report["pmu"]["threads"]["101"]["ipc"]["candidate"], 3.0);
        assert_eq!(report["pmu"]["threads"]["101"]["ipc"]["delta"], 1.0);
        assert_eq!(
            report["pmu"]["threads"]["102"]["cycles"]["candidate"],
            Value::Null
        );
        assert_eq!(
            report["pmu"]["threads"]["103"]["cycles"]["baseline"],
            Value::Null
        );
        assert_eq!(report["pmu"]["baseline_threads"], json!(2));
        assert_eq!(report["pmu"]["candidate_threads"], json!(2));
        assert_eq!(report["pmu"]["threads_truncated"], json!(false));

        assert_eq!(report["c2c"]["mappings_resolved"]["baseline"], 2.0);
        assert_eq!(report["c2c"]["mappings_resolved"]["candidate"], 1.0);
        assert_eq!(report["c2c"]["mappings_resolved"]["delta"], -1.0);
        let mappings = report["c2c"]["baseline_mappings"].as_array().unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0]["mapping"], "/dev/shm/ring");
        assert_eq!(mappings[0]["rows"], json!(2));
        assert_eq!(mappings[0]["local_hitm"], json!(3));
        assert_eq!(mappings[0]["remote_hitm"], json!(7));
        assert_eq!(
            report["c2c"]["mappings_truncated"]["baseline"],
            json!(false)
        );
    }

    #[test]
    fn diff_reports_kpis_and_differential_stacks() {
        let (conn, baseline, candidate) = db();
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        assert_eq!(report["baseline_id"], baseline);
        assert_eq!(report["candidate_id"], candidate);
        assert_eq!(report["kind"], "cpu");
        assert_eq!(report["kpis"]["cpu_samples"]["baseline"], 100.0);
        assert_eq!(report["kpis"]["cpu_samples"]["candidate"], 100.0);
        assert_eq!(report["kpis"]["cpu_samples"]["delta"], 0.0);
        assert_eq!(report["kpis"]["off_cpu_total_ms"]["delta"], 3.0);
        assert_eq!(report["kpis"]["io_wq_fallbacks"]["baseline"], 0.0);
        assert_eq!(report["kpis"]["io_wq_fallbacks"]["candidate"], 60.0);
        let baseline_p50 = report["kpis"]["uring_p50_us"]["baseline"].as_f64().unwrap();
        assert!((baseline_p50 - 6.0).abs() < 1e-6, "p50={baseline_p50}");
        let candidate_p50 = report["kpis"]["uring_p50_us"]["candidate"]
            .as_f64()
            .unwrap();
        assert!(
            (candidate_p50 - 597.333_333).abs() < 1e-4,
            "p50={candidate_p50}"
        );
        assert_eq!(report["kpis"]["ipc"]["baseline"], 1.0);
        assert_eq!(report["kpis"]["ipc"]["candidate"], 2.0);
        assert_eq!(report["futex"]["waits"]["baseline"], Value::Null);
        assert_eq!(report["c2c"]["rows"]["baseline"], Value::Null);
        assert_eq!(report["handoffs"]["all"]["hops"]["baseline"], 0.0);
        assert_eq!(
            report["jfr"]["custom_pairs"]["pairs"],
            json!({}),
            "no custom pair data must be an empty map, not a fabricated row"
        );

        let positive = report["stacks"]["positive"].as_array().unwrap();
        let negative = report["stacks"]["negative"].as_array().unwrap();
        assert_eq!(positive.len(), 1);
        assert_eq!(positive[0]["stack_text"], "App.write(App.java:20)");
        assert!((positive[0]["delta_pct"].as_f64().unwrap() - 40.0).abs() < 1e-6);
        assert_eq!(negative.len(), 1);
        assert_eq!(negative[0]["stack_text"], "App.read(App.java:10)");
        assert!((negative[0]["delta_pct"].as_f64().unwrap() + 40.0).abs() < 1e-6);
    }

    #[test]
    fn min_delta_pct_prunes_small_changes() {
        let (conn, baseline, candidate) = db();
        let report = diff_sessions(&conn, &baseline, &candidate, Some("cpu"), Some(50.0)).unwrap();
        assert!(report["stacks"]["positive"].as_array().unwrap().is_empty());
        assert!(report["stacks"]["negative"].as_array().unwrap().is_empty());
    }

    #[test]
    fn diff_validates_inputs_and_missing_sessions() {
        let (conn, baseline, _candidate) = db();
        assert!(diff_sessions(&conn, &baseline, &baseline, None, None).is_err());
        assert!(diff_sessions(&conn, &baseline, "missing", None, None).is_err());
        assert!(diff_sessions(&conn, &baseline, "missing", Some("nope"), None).is_err());
        assert!(diff_sessions(&conn, &baseline, "missing", None, Some(101.0)).is_err());
    }

    fn asm_row(
        method: &str,
        samples: u64,
        instructions: u64,
        bounds: u64,
        barriers: u64,
        safepoints: u64,
        key: serde_json::Value,
    ) -> MethodAsmRow {
        MethodAsmRow {
            method: method.into(),
            code_addr: 0x1000,
            code_size: 0x100,
            load_ts_ns: 10,
            instruction_count: Some(instructions),
            bounds_checks: Some(bounds),
            memory_barriers: Some(barriers),
            safepoint_polls: Some(safepoints),
            null_checks: Some(0),
            available: true,
            bytes_available: true,
            samples,
            instruction_limit: MAX_ASM_INSTRUCTIONS_PERSISTED as u64,
            instructions_json: "[]".into(),
            key_json: key.to_string(),
            reason: None,
        }
    }

    #[test]
    fn diff_compares_jmh_scores_and_params() {
        let (conn, baseline, candidate) = db();
        upsert_session_metadata(
            &conn,
            &baseline,
            "jmh",
            &json!({
                "benchmark": "pkg.Bench.run",
                "params": {"threads": "4", "size": "1024"},
                "primary": {"label": "throughput", "score": 1000.0, "score_unit": "ops/s"},
            }),
        )
        .unwrap();
        upsert_session_metadata(
            &conn,
            &candidate,
            "jmh",
            &json!({
                "benchmark": "pkg.Bench.run",
                "params": {"threads": "4", "size": "2048"},
                "primary": {"label": "throughput", "score": 1250.0, "score_unit": "ops/s"},
            }),
        )
        .unwrap();
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        let benchmark = &report["benchmark"];
        assert_eq!(benchmark["available"], true);
        assert_eq!(benchmark["score"]["baseline"], 1000.0);
        assert_eq!(benchmark["score"]["candidate"], 1250.0);
        assert_eq!(benchmark["score"]["delta_pct"], 25.0);
        assert_eq!(benchmark["benchmark"]["same"], true);
        assert_eq!(benchmark["params"]["same"], false);
        assert_eq!(benchmark["params"]["candidate"]["size"], "2048");
    }

    #[test]
    fn diff_compares_hot_method_assembly_counts_and_keys() {
        let (mut conn, baseline, candidate) = db();
        insert_method_asm(
            &mut conn,
            &baseline,
            &[
                asm_row(
                    "pkg.C.hot",
                    20,
                    100,
                    2,
                    0,
                    3,
                    json!([
                        {"kind": "bounds_check", "text": "cmp rdx,[rax+10h]"},
                        {"kind": "safepoint_poll", "text": "test [r15+20h],eax"}
                    ]),
                ),
                asm_row("pkg.C.baseline_only", 1, 10, 0, 0, 0, json!([])),
            ],
        )
        .unwrap();
        insert_method_asm(
            &mut conn,
            &candidate,
            &[
                asm_row(
                    "pkg.C.hot",
                    20,
                    120,
                    1,
                    2,
                    4,
                    json!([
                        {"kind": "memory_barrier", "text": "lock add [rdi],1"},
                        {"kind": "safepoint_poll", "text": "test [r15+20h],eax"}
                    ]),
                ),
                asm_row("pkg.C.candidate_only", 1, 10, 0, 0, 0, json!([])),
            ],
        )
        .unwrap();

        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        let asm = &report["method_asm"];
        assert_eq!(asm["available"], true);
        assert_eq!(asm["baseline_only"], 1);
        assert_eq!(asm["candidate_only"], 1);
        let methods = asm["methods"].as_array().unwrap();
        assert_eq!(methods.len(), 1, "{methods:?}");
        let hot = &methods[0];
        assert_eq!(hot["method"], "pkg.C.hot");
        assert_eq!(hot["changed"], true);
        assert_eq!(hot["instruction_count"]["delta"], 20.0);
        assert_eq!(hot["bounds_checks"]["baseline"], 2.0);
        assert_eq!(hot["bounds_checks"]["candidate"], 1.0);
        assert_eq!(hot["memory_barriers"]["delta"], 2.0);
        let added = hot["key_differences"]["added"].as_array().unwrap();
        assert!(added
            .iter()
            .any(|item| item.as_str().unwrap().contains("memory_barrier")));
        let removed = hot["key_differences"]["removed"].as_array().unwrap();
        assert!(!removed.is_empty());
    }

    #[test]
    fn diff_emits_hardware_and_clock_warnings() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let baseline = seed(
            &mut conn,
            "baseline",
            &[("App.read(App.java:10)", 20)],
            0,
            &[],
            None,
        );
        let candidate = seed(
            &mut conn,
            "candidate",
            &[("App.read(App.java:10)", 20)],
            0,
            &[],
            None,
        );
        upsert_session_metadata(
            &conn,
            &baseline,
            "hardware",
            &json!({
                "clocksource": "hpet",
                "online_cpus": [0, 1],
                "cpu_governors": {"0": "powersave", "1": "performance"},
                "affinity": {"pid:1": [0]},
                "active_cpus": [0],
            }),
        )
        .unwrap();
        upsert_session_metadata(
            &conn,
            &candidate,
            "hardware",
            &json!({
                "clocksource": "tsc",
                "online_cpus": [0, 1],
                "cpu_governors": {"0": "performance", "1": "performance"},
                "affinity": {"pid:1": [0, 1]},
                "active_cpus": [0, 1],
            }),
        )
        .unwrap();

        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        let warnings = report["warnings"].as_array().unwrap();
        let codes: Vec<&str> = warnings
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(codes.contains(&"clocksource_not_tsc"), "{codes:?}");
        assert!(codes.contains(&"non_performance_governor"), "{codes:?}");
        assert!(codes.contains(&"governor_mismatch"), "{codes:?}");
        assert!(codes.contains(&"affinity_mismatch"), "{codes:?}");
        // The warning text names the concrete skew source.
        let clocksource = warnings
            .iter()
            .find(|warning| warning["code"] == "clocksource_not_tsc")
            .unwrap();
        assert!(clocksource["message"].as_str().unwrap().contains("hpet"));
        assert_eq!(report["hardware"]["baseline_available"], true);
        assert_eq!(report["hardware"]["candidate_available"], true);
    }

    #[test]
    fn diff_marks_instrumented_runs_and_compares_tlb() {
        let (conn, baseline, candidate) = db();
        let baseline_config = json!({
            "command": "test",
            "enable_jfr": true,
            "jfr_methods": ["pkg.Bench::work"],
            "pmu": {
                "available": true,
                "cycles": 1_000,
                "instructions": 1_000,
                "llc_misses": 20,
                "branch_misses": 10,
                "dtlb_loads": 1_000,
                "dtlb_load_misses": 10,
                "dtlb_store_misses": 2
            }
        });
        let candidate_config = json!({
            "command": "test",
            "enable_jfr": false,
            "jfr_methods": [],
            "pmu": {
                "available": true,
                "cycles": 1_000,
                "instructions": 2_000,
                "llc_misses": 20,
                "branch_misses": 10,
                "dtlb_loads": 2_000,
                "dtlb_load_misses": 30,
                "dtlb_store_misses": 4
            }
        });
        conn.execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            params![baseline_config.to_string(), baseline],
        )
        .unwrap();
        conn.execute(
            "UPDATE sessions SET config_json = ?1 WHERE id = ?2",
            params![candidate_config.to_string(), candidate],
        )
        .unwrap();

        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        assert_eq!(report["kpis"]["dtlb_loads"]["baseline"], 1_000.0);
        assert_eq!(report["kpis"]["dtlb_loads"]["candidate"], 2_000.0);
        assert_eq!(report["kpis"]["dtlb_load_misses"]["delta"], 20.0);
        assert_eq!(
            report["pmu"]["aggregate"]["dtlb_store_misses"]["candidate"],
            4.0
        );
        assert_eq!(
            report["instrumentation"]["baseline"]["pmu_instrumented"],
            true
        );
        assert_eq!(
            report["instrumentation"]["candidate"]["pmu_instrumented"],
            false
        );
        assert_eq!(report["instrumentation"]["pmu_comparable"], false);
        let codes: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(codes.contains(&"instrumented_pmu"), "{codes:?}");
    }

    #[test]
    fn diff_reports_missing_hardware_metadata_instead_of_clean() {
        let (conn, baseline, candidate) = db();
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        let codes: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(
            codes.contains(&"hardware_metadata_unavailable"),
            "{codes:?}"
        );
        assert_eq!(report["hardware"]["baseline_available"], false);
    }

    #[test]
    fn kpi_delta_pct_handles_zero_baselines() {
        assert_eq!(Kpi::both(0.0, 0.0).to_json()["delta_pct"], 0.0);
        assert_eq!(Kpi::both(0.0, 5.0).to_json()["delta_pct"], Value::Null);
        assert_eq!(Kpi::both(10.0, 15.0).to_json()["delta_pct"], 50.0);
        assert_eq!(
            Kpi::optional(None, Some(1.0)).to_json()["delta"],
            Value::Null
        );
    }
}

#[cfg(test)]
mod repeat_c2c_diff_tests {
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

    fn seed(conn: &mut Connection, label: &str, repeat: Option<Value>) -> String {
        let mut config = json!({"command": "test", "c2c": {"available": true}});
        if let Some(repeat) = repeat {
            config["c2c"]["repeat"] = repeat;
        }
        let session = create_session(conn, 1, Some(label), &config, &env()).unwrap();
        finish_session(conn, &session.id, 10, 0).unwrap();
        session.id
    }

    fn repeat_block(hitm_per_sec: f64, completed: u64, groups: Value) -> Value {
        json!({
            "requested": completed,
            "completed": completed,
            "failed": 0,
            "captured_sec": completed as f64 * 2.0,
            "runs_with_hitm": completed,
            "totals": {"hitm_per_sec": hitm_per_sec},
            "run_rate_stats": {
                "min_per_sec": hitm_per_sec * 0.8,
                "median_per_sec": hitm_per_sec,
                "max_per_sec": hitm_per_sec * 1.2,
            },
            "groups": groups,
        })
    }

    fn ring_group(hitm_per_sec: f64, runs_present: u64, consistent: bool) -> Value {
        json!({
            "mapping": "/dev/shm/ring",
            "mapping_kind": "shared_memory",
            "pid": 1,
            "hitm_per_sec": hitm_per_sec,
            "runs_present": runs_present,
            "runs_total": 5,
            "consistent": consistent,
        })
    }

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        conn
    }

    #[test]
    fn repeat_c2c_reports_rate_delta_and_consistency_transition() {
        let mut conn = db();
        let baseline = seed(
            &mut conn,
            "baseline",
            Some(repeat_block(6.1, 5, json!([ring_group(6.1, 5, true)]))),
        );
        let candidate = seed(
            &mut conn,
            "candidate",
            Some(repeat_block(2.3, 5, json!([ring_group(2.3, 2, false)]))),
        );
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        let repeat = &report["c2c"]["repeat"];
        assert_eq!(repeat["comparable"], true);
        assert_eq!(repeat["baseline"]["hitm_per_sec"], 6.1);
        assert_eq!(repeat["candidate"]["hitm_per_sec"], 2.3);
        assert_eq!(repeat["baseline"]["evidence_sufficient"], true);
        let transition = &repeat["transitions"][0];
        assert_eq!(transition["mapping"], "/dev/shm/ring");
        assert_eq!(transition["transition"], "stopped");
        assert_eq!(transition["baseline_consistent"], true);
        assert_eq!(transition["candidate_consistent"], false);
        assert!((transition["delta_per_sec"].as_f64().unwrap() + 3.8).abs() < 1e-9);
        let codes: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(!codes.contains(&"c2c_repeat_insufficient"), "{codes:?}");
        assert!(!codes.contains(&"c2c_repeat_one_sided"), "{codes:?}");
    }

    #[test]
    fn repeat_c2c_flags_a_single_run_as_insufficient_evidence() {
        let mut conn = db();
        let baseline = seed(
            &mut conn,
            "baseline",
            Some(repeat_block(6.1, 1, json!([ring_group(6.1, 1, false)]))),
        );
        let candidate = seed(
            &mut conn,
            "candidate",
            Some(repeat_block(2.3, 5, json!([ring_group(2.3, 2, false)]))),
        );
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        let repeat = &report["c2c"]["repeat"];
        assert_eq!(repeat["comparable"], false);
        assert_eq!(repeat["baseline"]["evidence_sufficient"], false);
        let codes: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(codes.contains(&"c2c_repeat_insufficient"), "{codes:?}");
    }

    #[test]
    fn repeat_c2c_warns_when_only_one_side_repeated() {
        let mut conn = db();
        let baseline = seed(&mut conn, "baseline", None);
        let candidate = seed(
            &mut conn,
            "candidate",
            Some(repeat_block(2.3, 5, json!([ring_group(2.3, 2, false)]))),
        );
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        assert_eq!(report["c2c"]["repeat"]["comparable"], false);
        assert_eq!(report["c2c"]["repeat"]["baseline"]["present"], false);
        let codes: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(codes.contains(&"c2c_repeat_one_sided"), "{codes:?}");
    }

    #[test]
    fn repeat_c2c_absent_on_both_sides_is_not_a_warning() {
        let mut conn = db();
        let baseline = seed(&mut conn, "baseline", None);
        let candidate = seed(&mut conn, "candidate", None);
        let report = diff_sessions(&conn, &baseline, &candidate, None, None).unwrap();
        assert_eq!(report["c2c"]["repeat"]["comparable"], false);
        assert_eq!(report["c2c"]["repeat"]["baseline"]["present"], false);
        let codes: Vec<&str> = report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|warning| warning["code"].as_str())
            .collect();
        assert!(!codes.contains(&"c2c_repeat_insufficient"), "{codes:?}");
        assert!(!codes.contains(&"c2c_repeat_one_sided"), "{codes:?}");
    }
}
