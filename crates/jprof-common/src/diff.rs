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

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::cpu_accounting::{count_thread_cpu, load_thread_cpu, thread_cpu_totals};
use crate::custom_probe::{load_custom_probe_latency, load_syscall_pair_threads};
use crate::handoff::{load_handoff_latency, percentile_ns, HandoffLatencyRow, HANDOFF_BUCKETS};
use crate::pmu::PmuCounters;
use crate::session::load_session;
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

    let stacks = differential_stacks(conn, baseline_id, candidate_id, kind, min_delta_pct)?;
    let futex = futex_block(&baseline, &candidate);
    let handoffs = handoff_block(&baseline, &candidate);
    let custom_events = custom_events_block(&baseline, &candidate);
    let custom_pairs = custom_pairs_block(&baseline, &candidate);
    let syscalls = syscalls_block(&baseline, &candidate);
    let pmu = pmu_block(&baseline, &candidate);
    let cpu_accounting = cpu_accounting_block(&baseline, &candidate);
    let c2c = c2c_block(&baseline, &candidate);

    Ok(json!({
        "baseline_id": baseline_id,
        "candidate_id": candidate_id,
        "kind": kind,
        "min_delta_pct": min_delta_pct,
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
        },
        "c2c": c2c,
        "stacks": stacks,
    }))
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
    syscalls: BTreeMap<String, SyscallKpis>,
    syscall_threads: BTreeMap<(String, u32), SyscallThreadKpis>,
    pmu_available: Option<bool>,
    pmu_threads: BTreeMap<u32, PmuCounters>,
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
        let (custom_events, custom_pairs) = custom_kpis(&config);
        let (handoffs, cross_process_handoffs) = handoff_kpis(conn, session_id)?;
        let syscalls = syscall_kpis(conn, session_id)?;
        let syscall_threads = syscall_thread_kpis(conn, session_id)?;
        let (pmu_available, pmu_threads) = pmu_kpis(&config);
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
            syscalls,
            syscall_threads,
            pmu_available,
            pmu_threads,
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
        "note": "c2c HITM counts and mapping resolution are sampled; null means perf c2c was unavailable, not zero. \
                 Per-mapping rows are listed per session rather than compared: a mapping missing from one side may be \
                 unresolved (process exited or non-user address) rather than idle.",
    })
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
            }),
        );
    }
    json!({
        "baseline_available": baseline.pmu_available,
        "candidate_available": candidate.pmu_available,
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

fn custom_kpis(config: &Value) -> (BTreeMap<String, u64>, BTreeMap<String, CustomPairKpis>) {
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
    (events, pairs)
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
    })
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

fn pmu_kpis(config: &Value) -> (Option<bool>, BTreeMap<u32, PmuCounters>) {
    let Some(pmu) = config.get("pmu") else {
        return (None, BTreeMap::new());
    };
    let available = pmu.get("available").and_then(Value::as_bool);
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
                },
            );
        }
    }
    (available, threads)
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
    use crate::c2c::{insert_c2c_hotspots, C2cHotspotRow};
    use crate::cpu_accounting::{insert_thread_cpu, CpuAccountingRow};
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
    use crate::handoff::{bucket_index, insert_handoff_latency};
    use crate::session::{create_session, finish_session, insert_folded_stacks, FoldedStackRow};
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
