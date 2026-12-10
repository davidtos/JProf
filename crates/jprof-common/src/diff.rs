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
//!   its kind's population, not raw sample counts.

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

use crate::session::load_session;
use crate::uring::{
    async_wq_fallback_count, histogram_total, load_uring_histograms, percentile_us,
};

/// `folded_stacks.kind` values defined by SPEC.md §4.3.
pub const STACK_KINDS: [&str; 4] = ["cpu", "off_cpu", "syscall", "futex"];
/// Default differential-stack threshold in percentage points.
pub const DEFAULT_MIN_DELTA_PCT: f64 = 5.0;
const MAX_DIFFERENTIAL_STACKS: usize = 10;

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
            (Some(b), Some(c)) if b == 0.0 => {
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
}

impl SessionKpis {
    fn load(conn: &Connection, session_id: &str) -> Result<Self> {
        let session = load_session(conn, session_id)?;
        let (cpu_samples, cpu_total_ns) = folded_totals(conn, session_id, "cpu")?;
        let (off_cpu_waits, off_cpu_total_ns) = folded_totals(conn, session_id, "off_cpu")?;
        let histogram = load_uring_histograms(conn, session_id)?;
        let ipc = ipc_for_session(conn, session_id)?;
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

fn differential_stacks(
    conn: &Connection,
    baseline_id: &str,
    candidate_id: &str,
    kind: &str,
    min_delta_pct: f64,
) -> Result<Value> {
    let baseline = stack_counts(conn, baseline_id, kind)?;
    let candidate = stack_counts(conn, candidate_id, kind)?;
    let baseline_total: i64 = baseline.iter().map(|(_, count)| count).sum();
    let candidate_total: i64 = candidate.iter().map(|(_, count)| count).sum();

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
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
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
