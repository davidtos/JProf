//! Per-thread OS CPU accounting from `/proc`.
//!
//! `/proc/<tgid>/task/<tid>/stat` reports cumulative `utime`/`stime` ticks and
//! `/proc/<tgid>/task/<tid>/status` reports context-switch counters, all
//! cumulative since thread start.  A capture takes a snapshot immediately
//! before and after the window and stores the delta.
//!
//! Only threads present in both snapshots get a row: a thread that appeared or
//! exited inside the window has no well-defined window delta and is counted in
//! `threads_new`/`threads_exited` instead of being reported as zero.
//!
//! This complements the hardware PMU (cycles/instructions) with the kernel's
//! own CPU-time and scheduling accounting; it needs no capabilities and no
//! BPF program.

use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context, Result};
use rusqlite::{params, Connection};

/// Hard cap on persisted rows per session (largest `total_ns` first).
pub const MAX_CPU_ACCOUNTING_THREADS: usize = 1024;
/// Maximum page size for the typed tool.
pub const MAX_CPU_ACCOUNTING_LIMIT: u32 = 2_000;
/// Default page size for the typed tool.
pub const DEFAULT_CPU_ACCOUNTING_LIMIT: u32 = 100;

/// One thread's cumulative counters at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadCpuSample {
    pub tgid: u32,
    pub tid: u32,
    pub thread_name: String,
    pub user_ns: u64,
    pub system_ns: u64,
    /// `None` when the thread's status file could not be read.
    pub voluntary_ctxt_switches: Option<u64>,
    pub involuntary_ctxt_switches: Option<u64>,
}

impl ThreadCpuSample {
    fn total_ns(&self) -> u64 {
        self.user_ns.saturating_add(self.system_ns)
    }
}

/// Window delta for one thread that existed at both snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuAccountingRow {
    pub tgid: u32,
    pub tid: u32,
    pub thread_name: String,
    pub user_ns: u64,
    pub system_ns: u64,
    pub total_ns: u64,
    pub voluntary_ctxt_switches: Option<u64>,
    pub involuntary_ctxt_switches: Option<u64>,
}

/// Result of a start/end snapshot pair.
#[derive(Debug, Clone, Default)]
pub struct CpuAccountingCapture {
    pub rows: Vec<CpuAccountingRow>,
    pub threads_start: usize,
    pub threads_end: usize,
    pub threads_new: u64,
    pub threads_exited: u64,
    pub rows_truncated: u64,
    /// False only when there was nothing to sample (no target pids).
    pub enabled: bool,
    pub reason: Option<String>,
    pub missing_pids_start: Vec<u32>,
    pub missing_pids_end: Vec<u32>,
}

impl CpuAccountingCapture {
    /// Structured "not attempted" capture.
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            enabled: false,
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    /// Stable JSON shape stored in `sessions.config_json.cpu_accounting`.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": self.enabled,
            "available": self.enabled && !self.rows.is_empty(),
            "reason": self.reason,
            "rows": self.rows.len(),
            "rows_truncated": self.rows_truncated,
            "threads_start": self.threads_start,
            "threads_end": self.threads_end,
            "threads_new": self.threads_new,
            "threads_exited": self.threads_exited,
            "missing_pids_start": self.missing_pids_start,
            "missing_pids_end": self.missing_pids_end,
        })
    }
}

/// Open accounting window.  Dropping without [`finish`](Self::finish) simply
/// discards the start snapshot.
pub struct CpuAccountingSession {
    target_pids: Vec<u32>,
    start: BTreeMap<(u32, u32), ThreadCpuSample>,
    missing_pids_start: Vec<u32>,
}

impl CpuAccountingSession {
    /// Snapshot every thread of `target_pids` before the capture window.
    pub fn start(target_pids: &[u32]) -> Self {
        let (start, missing_pids_start) = snapshot(target_pids);
        Self {
            target_pids: target_pids.to_vec(),
            start,
            missing_pids_start,
        }
    }

    /// Thread identities (tgid, name) observed at capture start.
    ///
    /// Used to attribute custom-probe rows to threads that have already exited
    /// by the time the session is persisted.
    pub fn identities(&self) -> std::collections::BTreeMap<u32, (u32, String)> {
        self.start
            .values()
            .map(|sample| (sample.tid, (sample.tgid, sample.thread_name.clone())))
            .collect()
    }

    /// Snapshot again after the window and compute per-thread deltas.
    pub fn finish(self) -> CpuAccountingCapture {
        if self.target_pids.is_empty() {
            return CpuAccountingCapture::unavailable("no target pids were configured");
        }
        let (end, missing_pids_end) = snapshot(&self.target_pids);
        let mut capture = CpuAccountingCapture {
            threads_start: self.start.len(),
            threads_end: end.len(),
            enabled: true,
            missing_pids_start: self.missing_pids_start,
            missing_pids_end,
            ..CpuAccountingCapture::default()
        };

        for (key, start) in &self.start {
            let Some(finish) = end.get(key) else {
                capture.threads_exited = capture.threads_exited.saturating_add(1);
                continue;
            };
            capture.rows.push(CpuAccountingRow {
                tgid: start.tgid,
                tid: start.tid,
                thread_name: finish.thread_name.clone(),
                user_ns: finish.user_ns.saturating_sub(start.user_ns),
                system_ns: finish.system_ns.saturating_sub(start.system_ns),
                total_ns: finish.total_ns().saturating_sub(start.total_ns()),
                voluntary_ctxt_switches: subtract_optional(
                    finish.voluntary_ctxt_switches,
                    start.voluntary_ctxt_switches,
                ),
                involuntary_ctxt_switches: subtract_optional(
                    finish.involuntary_ctxt_switches,
                    start.involuntary_ctxt_switches,
                ),
            });
        }
        capture.threads_new = end
            .keys()
            .filter(|key| !self.start.contains_key(key))
            .count() as u64;

        capture
            .rows
            .sort_by(|a, b| b.total_ns.cmp(&a.total_ns).then_with(|| a.tid.cmp(&b.tid)));
        if capture.rows.len() > MAX_CPU_ACCOUNTING_THREADS {
            capture.rows_truncated = (capture.rows.len() - MAX_CPU_ACCOUNTING_THREADS) as u64;
            capture.rows.truncate(MAX_CPU_ACCOUNTING_THREADS);
        }
        if capture.rows.is_empty() {
            capture.reason = Some(format!(
                "no thread was readable in both snapshots ({0} at start, {1} at end; \
                 {2} new, {3} exited)",
                capture.threads_start,
                capture.threads_end,
                capture.threads_new,
                capture.threads_exited
            ));
        }
        capture
    }
}

fn subtract_optional(end: Option<u64>, start: Option<u64>) -> Option<u64> {
    match (end, start) {
        (Some(end), Some(start)) => Some(end.saturating_sub(start)),
        _ => None,
    }
}

fn snapshot(target_pids: &[u32]) -> (BTreeMap<(u32, u32), ThreadCpuSample>, Vec<u32>) {
    let mut samples = BTreeMap::new();
    let mut missing = Vec::new();
    for tgid in target_pids {
        let task_dir = format!("/proc/{tgid}/task");
        let entries = match fs::read_dir(&task_dir) {
            Ok(entries) => entries,
            Err(_) => {
                missing.push(*tgid);
                continue;
            }
        };
        let mut readable = false;
        for entry in entries.flatten() {
            let Some(tid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if let Some(sample) = read_thread(*tgid, tid) {
                readable = true;
                samples.insert((*tgid, tid), sample);
            }
        }
        if !readable {
            missing.push(*tgid);
        }
    }
    (samples, missing)
}

/// Read one thread's cumulative counters.  Returns `None` when the stat file
/// is unreadable (the thread exited, or the pid is gone).
fn read_thread(tgid: u32, tid: u32) -> Option<ThreadCpuSample> {
    let stat_path = format!("/proc/{tid}/stat");
    let stat = fs::read_to_string(&stat_path).ok()?;
    let (user_ticks, system_ticks) = parse_proc_stat(&stat)?;
    let tick_hz = clock_ticks_per_second();
    let status = fs::read_to_string(format!("/proc/{tid}/status")).ok();
    let (voluntary, involuntary, name) = status
        .as_deref()
        .map(parse_proc_status)
        .unwrap_or((None, None, None));
    let thread_name = name
        .or_else(|| {
            fs::read_to_string(format!("/proc/{tid}/comm"))
                .ok()
                .map(|comm| comm.trim().to_string())
                .filter(|comm| !comm.is_empty())
        })
        .unwrap_or_else(|| format!("tid-{tid}"));
    Some(ThreadCpuSample {
        tgid,
        tid,
        thread_name,
        user_ns: ticks_to_ns(user_ticks, tick_hz),
        system_ns: ticks_to_ns(system_ticks, tick_hz),
        voluntary_ctxt_switches: voluntary,
        involuntary_ctxt_switches: involuntary,
    })
}

fn clock_ticks_per_second() -> u64 {
    // SAFETY: sysconf(_SC_CLK_TCK) has no preconditions and only reads a
    // process-wide constant.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz > 0 {
        hz as u64
    } else {
        100
    }
}

/// Convert clock ticks to nanoseconds without saturating at realistic values.
pub fn ticks_to_ns(ticks: u64, hz: u64) -> u64 {
    if hz == 0 {
        return 0;
    }
    ((ticks as u128 * 1_000_000_000u128) / hz as u128) as u64
}

/// Parse the `utime`/`stime` fields (14 and 15) out of a `/proc/<tid>/stat`
/// line.  The command name may contain spaces and parentheses, so split after
/// the last `)`.
pub fn parse_proc_stat(raw: &str) -> Option<(u64, u64)> {
    let close = raw.rfind(')')?;
    let fields: Vec<&str> = raw[close + 1..].split_whitespace().collect();
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    Some((utime, stime))
}

/// Parse voluntary/involuntary context switches and the thread name from
/// `/proc/<tid>/status`.
pub fn parse_proc_status(raw: &str) -> (Option<u64>, Option<u64>, Option<String>) {
    let mut voluntary = None;
    let mut involuntary = None;
    let mut name = None;
    for line in raw.lines() {
        if let Some(value) = line.strip_prefix("voluntary_ctxt_switches:") {
            voluntary = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("nonvoluntary_ctxt_switches:") {
            involuntary = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("Name:") {
            let value = value.trim();
            if !value.is_empty() {
                name = Some(value.to_string());
            }
        }
    }
    (voluntary, involuntary, name)
}

/// Replace the rows attached to a session (captures write once).
pub fn insert_thread_cpu(
    conn: &mut Connection,
    session_id: &str,
    rows: &[CpuAccountingRow],
) -> Result<()> {
    let tx = conn
        .transaction()
        .context("starting thread_cpu transaction")?;
    tx.execute(
        "DELETE FROM thread_cpu WHERE session_id = ?1",
        params![session_id],
    )
    .with_context(|| format!("deleting old thread_cpu rows for {session_id}"))?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO thread_cpu
                     (session_id, tgid, tid, thread_name, user_ns, system_ns, total_ns,
                      voluntary_ctxt_switches, involuntary_ctxt_switches)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .context("preparing thread_cpu insert")?;
        for row in rows {
            stmt.execute(params![
                session_id,
                row.tgid,
                row.tid,
                row.thread_name,
                i64::try_from(row.user_ns).unwrap_or(i64::MAX),
                i64::try_from(row.system_ns).unwrap_or(i64::MAX),
                i64::try_from(row.total_ns).unwrap_or(i64::MAX),
                row.voluntary_ctxt_switches
                    .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                row.involuntary_ctxt_switches
                    .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
            ])
            .with_context(|| format!("inserting thread_cpu tid={}", row.tid))?;
        }
    }
    tx.commit().context("committing thread_cpu rows")?;
    Ok(())
}

fn row_from_sql(row: &rusqlite::Row<'_>) -> rusqlite::Result<CpuAccountingRow> {
    Ok(CpuAccountingRow {
        tgid: row.get(1)?,
        tid: row.get(2)?,
        thread_name: row.get(3)?,
        user_ns: row.get::<_, i64>(4)?.max(0) as u64,
        system_ns: row.get::<_, i64>(5)?.max(0) as u64,
        total_ns: row.get::<_, i64>(6)?.max(0) as u64,
        voluntary_ctxt_switches: row
            .get::<_, Option<i64>>(7)?
            .map(|value| value.max(0) as u64),
        involuntary_ctxt_switches: row
            .get::<_, Option<i64>>(8)?
            .map(|value| value.max(0) as u64),
    })
}

/// Load one page of per-thread rows, largest CPU time first.
pub fn load_thread_cpu(
    conn: &Connection,
    session_id: &str,
    limit: u32,
    offset: u32,
) -> Result<Vec<CpuAccountingRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT session_id, tgid, tid, thread_name, user_ns, system_ns, total_ns,
                    voluntary_ctxt_switches, involuntary_ctxt_switches
             FROM thread_cpu
             WHERE session_id = ?1
             ORDER BY total_ns DESC, tid ASC
             LIMIT ?2 OFFSET ?3",
        )
        .context("preparing thread_cpu query")?;
    let rows = stmt
        .query_map(
            params![session_id, limit as i64, offset as i64],
            row_from_sql,
        )
        .with_context(|| format!("querying thread_cpu for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading thread_cpu rows")?;
    Ok(rows)
}

pub fn count_thread_cpu(conn: &Connection, session_id: &str) -> Result<u64> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM thread_cpu WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        )
        .with_context(|| format!("counting thread_cpu rows for {session_id}"))?;
    Ok(count.max(0) as u64)
}

/// Session-wide totals across every persisted thread.
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuAccountingTotals {
    pub threads: u64,
    pub user_ns: u64,
    pub system_ns: u64,
    pub total_ns: u64,
    pub voluntary_ctxt_switches: u64,
    pub involuntary_ctxt_switches: u64,
}

pub fn thread_cpu_totals(conn: &Connection, session_id: &str) -> Result<CpuAccountingTotals> {
    let (threads, user_ns, system_ns, total_ns, voluntary, involuntary): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(user_ns), 0), COALESCE(SUM(system_ns), 0),
                    COALESCE(SUM(total_ns), 0), COALESCE(SUM(voluntary_ctxt_switches), 0),
                    COALESCE(SUM(involuntary_ctxt_switches), 0)
             FROM thread_cpu WHERE session_id = ?1",
            params![session_id],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .with_context(|| format!("summing thread_cpu for {session_id}"))?;
    Ok(CpuAccountingTotals {
        threads: threads.max(0) as u64,
        user_ns: user_ns.max(0) as u64,
        system_ns: system_ns.max(0) as u64,
        total_ns: total_ns.max(0) as u64,
        voluntary_ctxt_switches: voluntary.max(0) as u64,
        involuntary_ctxt_switches: involuntary.max(0) as u64,
    })
}

/// One process (thread-group) aggregate.
#[derive(Debug, Clone, Default)]
pub struct ProcessCpuAccounting {
    pub tgid: u32,
    pub threads: u64,
    pub user_ns: u64,
    pub system_ns: u64,
    pub total_ns: u64,
    pub voluntary_ctxt_switches: u64,
    pub involuntary_ctxt_switches: u64,
}

pub fn thread_cpu_per_process(
    conn: &Connection,
    session_id: &str,
    limit: u32,
) -> Result<Vec<ProcessCpuAccounting>> {
    let mut stmt = conn
        .prepare(
            "SELECT tgid, COUNT(*), COALESCE(SUM(user_ns), 0),
                    COALESCE(SUM(system_ns), 0), COALESCE(SUM(total_ns), 0),
                    COALESCE(SUM(voluntary_ctxt_switches), 0),
                    COALESCE(SUM(involuntary_ctxt_switches), 0)
             FROM thread_cpu WHERE session_id = ?1
             GROUP BY tgid ORDER BY SUM(total_ns) DESC, tgid ASC LIMIT ?2",
        )
        .context("preparing thread_cpu per-process query")?;
    let rows = stmt
        .query_map(params![session_id, limit as i64], |row| {
            Ok(ProcessCpuAccounting {
                tgid: row.get(0)?,
                threads: row.get::<_, i64>(1)?.max(0) as u64,
                user_ns: row.get::<_, i64>(2)?.max(0) as u64,
                system_ns: row.get::<_, i64>(3)?.max(0) as u64,
                total_ns: row.get::<_, i64>(4)?.max(0) as u64,
                voluntary_ctxt_switches: row.get::<_, i64>(5)?.max(0) as u64,
                involuntary_ctxt_switches: row.get::<_, i64>(6)?.max(0) as u64,
            })
        })
        .with_context(|| format!("querying thread_cpu per process for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading per-process thread_cpu rows")?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
    use crate::session::create_session;
    use serde_json::json;

    fn env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    fn session(conn: &mut Connection) -> String {
        create_session(conn, 1, Some("cpu"), &json!({"command": "test"}), &env())
            .unwrap()
            .id
    }

    fn row(tid: u32, user_ns: u64, system_ns: u64) -> CpuAccountingRow {
        CpuAccountingRow {
            tgid: 1,
            tid,
            thread_name: format!("thread-{tid}"),
            user_ns,
            system_ns,
            total_ns: user_ns + system_ns,
            voluntary_ctxt_switches: Some(3),
            involuntary_ctxt_switches: Some(1),
        }
    }

    #[test]
    fn parses_proc_stat_with_spaces_and_parens_in_comm() {
        // comm = "my) worker (1)"; fields after the last ')' start at state.
        let stat = "42 (my) worker (1) S 1 42 42 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 8 0 123 0 0";
        assert_eq!(parse_proc_stat(stat), Some((7, 3)));
    }

    #[test]
    fn parses_proc_status_counters_and_name() {
        let status = "Name:\tJFR Recorder\nState:\tS (sleeping)\n\
                      voluntary_ctxt_switches:\t12\nnonvoluntary_ctxt_switches:\t4\n";
        assert_eq!(
            parse_proc_status(status),
            (Some(12), Some(4), Some("JFR Recorder".into()))
        );
    }

    #[test]
    fn missing_status_fields_stay_none() {
        assert_eq!(
            parse_proc_status("Name:\tmain\nState:\tR (running)\n"),
            (None, None, Some("main".into()))
        );
    }

    #[test]
    fn ticks_to_ns_uses_clock_tick_rate() {
        assert_eq!(ticks_to_ns(1, 100), 10_000_000);
        assert_eq!(ticks_to_ns(7, 100), 70_000_000);
        assert_eq!(ticks_to_ns(1, 1000), 1_000_000);
        assert_eq!(ticks_to_ns(1, 0), 0);
    }

    #[test]
    fn deltas_are_window_based_and_missing_side_is_none() {
        let start = ThreadCpuSample {
            tgid: 1,
            tid: 10,
            thread_name: "old".into(),
            user_ns: 1_000,
            system_ns: 500,
            voluntary_ctxt_switches: Some(2),
            involuntary_ctxt_switches: None,
        };
        let finish = ThreadCpuSample {
            tgid: 1,
            tid: 10,
            thread_name: "new".into(),
            user_ns: 4_000,
            system_ns: 1_500,
            voluntary_ctxt_switches: Some(9),
            involuntary_ctxt_switches: Some(1),
        };
        let mut capture = CpuAccountingCapture::default();
        // Mirror CpuAccountingSession::finish's delta logic through the DB
        // type, which is the contract that is persisted.
        let row = CpuAccountingRow {
            tgid: start.tgid,
            tid: start.tid,
            thread_name: finish.thread_name.clone(),
            user_ns: finish.user_ns - start.user_ns,
            system_ns: finish.system_ns - start.system_ns,
            total_ns: finish.total_ns() - start.total_ns(),
            voluntary_ctxt_switches: subtract_optional(
                finish.voluntary_ctxt_switches,
                start.voluntary_ctxt_switches,
            ),
            involuntary_ctxt_switches: subtract_optional(
                finish.involuntary_ctxt_switches,
                start.involuntary_ctxt_switches,
            ),
        };
        capture.rows.push(row);
        assert_eq!(capture.rows[0].total_ns, 4_000);
        assert_eq!(capture.rows[0].voluntary_ctxt_switches, Some(7));
        assert_eq!(capture.rows[0].involuntary_ctxt_switches, None);
    }

    #[test]
    fn rows_roundtrip_and_paginate_largest_first() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let session_id = session(&mut conn);
        insert_thread_cpu(
            &mut conn,
            &session_id,
            &[row(1, 100, 10), row(2, 1_000, 20), row(3, 0, 0)],
        )
        .unwrap();

        let rows = load_thread_cpu(&conn, &session_id, 2, 0).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].tid, 2);
        assert_eq!(rows[0].thread_name, "thread-2");
        assert_eq!(rows[1].tid, 1);
        assert_eq!(count_thread_cpu(&conn, &session_id).unwrap(), 3);

        let page = load_thread_cpu(&conn, &session_id, 2, 2).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].tid, 3);

        let totals = thread_cpu_totals(&conn, &session_id).unwrap();
        assert_eq!(totals.threads, 3);
        assert_eq!(totals.user_ns, 1_100);
        assert_eq!(totals.total_ns, 1_130);
        assert_eq!(totals.voluntary_ctxt_switches, 9);

        let per_process = thread_cpu_per_process(&conn, &session_id, 10).unwrap();
        assert_eq!(per_process.len(), 1);
        assert_eq!(per_process[0].tgid, 1);
        assert_eq!(per_process[0].threads, 3);
    }

    #[test]
    fn capture_json_reports_zero_rows_with_a_reason() {
        let mut capture = CpuAccountingCapture::default();
        capture.enabled = true;
        capture.reason = Some("no thread was readable".into());
        let json = capture.to_json();
        assert_eq!(json["enabled"], true);
        assert_eq!(json["available"], false);
        assert_eq!(json["rows"], 0);
        assert!(json["reason"].as_str().unwrap().contains("readable"));
    }

    #[test]
    fn unavailable_capture_is_explicit() {
        let capture = CpuAccountingCapture::unavailable("no target pids were configured");
        let json = capture.to_json();
        assert_eq!(json["enabled"], false);
        assert_eq!(json["available"], false);
        assert_eq!(json["rows"], 0);
    }

    #[test]
    fn snapshots_the_current_process_and_measures_cpu_time() {
        let pid = std::process::id();
        let session = CpuAccountingSession::start(&[pid]);
        // Burn some user CPU so at least one tick (usually 10 ms) accumulates.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(150);
        let mut spin = 0u64;
        while std::time::Instant::now() < deadline {
            spin = spin.wrapping_add(1);
            std::hint::black_box(spin);
        }
        let capture = session.finish();
        assert!(capture.enabled);
        assert!(
            capture.threads_start >= 1,
            "expected at least one readable thread"
        );
        assert!(
            capture.rows.iter().any(|row| row.tgid == pid),
            "own process missing from rows: {:?}",
            capture.rows.iter().map(|row| row.tgid).collect::<Vec<_>>()
        );
        assert!(
            capture.rows.iter().any(|row| row.total_ns > 0),
            "expected a nonzero CPU delta, got rows {:?}",
            capture
                .rows
                .iter()
                .map(|row| (row.tid, row.total_ns))
                .collect::<Vec<_>>()
        );
    }
}
