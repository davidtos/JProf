//! SQLite session store: connection setup and the canonical schema.
//!
//! Every session lives in one SQLite database (WAL mode).  The schema below is
//! the data contract from SPEC.md §4.3 and must not drift silently.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::Connection;

/// Full session-store schema (SPEC.md §4.3).
///
/// `IF NOT EXISTS` makes `jprof env` idempotent: pointing it at an existing
/// session database must not destroy previous sessions.
pub const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    label TEXT,
    start_mono_ns INTEGER NOT NULL,
    end_mono_ns INTEGER,
    start_wall_iso TEXT NOT NULL,
    config_json TEXT NOT NULL,
    dropped_events INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS env_snapshot (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id),
    kernel_release TEXT NOT NULL,
    cpu_topology_json TEXT NOT NULL,
    block_devices_json TEXT NOT NULL,
    cgroup_limits_json TEXT NOT NULL,
    jvm_flags_text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS methods (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    method_id INTEGER NOT NULL,
    class_name TEXT NOT NULL,
    method_name TEXT NOT NULL,
    signature TEXT NOT NULL,
    source_file TEXT,
    PRIMARY KEY (session_id, method_id)
);

CREATE TABLE IF NOT EXISTS folded_stacks (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    kind TEXT NOT NULL,           -- 'cpu' | 'off_cpu' | 'syscall' | 'futex'
    tid INTEGER NOT NULL,
    thread_name TEXT NOT NULL,
    stack_text TEXT NOT NULL,     -- semicolon-delimited frames bottom->top
    sample_count INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_folded_lookup ON folded_stacks(session_id, kind, tid);

CREATE TABLE IF NOT EXISTS psi_samples (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    ts_mono_ns INTEGER NOT NULL,
    resource TEXT NOT NULL,       -- 'cpu' | 'memory' | 'io'
    some_avg10 REAL NOT NULL,
    full_avg10 REAL,
    some_total_us INTEGER NOT NULL,
    full_total_us INTEGER
);

CREATE TABLE IF NOT EXISTS uring_histograms (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    opcode INTEGER NOT NULL,
    bucket_us INTEGER NOT NULL,   -- log2 upper bound in microseconds
    count INTEGER NOT NULL,
    async_worker_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS uring_outliers (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    submit_ts_ns INTEGER NOT NULL,
    complete_ts_ns INTEGER NOT NULL,
    latency_ns INTEGER NOT NULL,
    opcode INTEGER NOT NULL,
    user_data INTEGER NOT NULL,
    submit_tid INTEGER NOT NULL,
    went_async_wq INTEGER NOT NULL,
    block_latency_ns INTEGER,
    submit_stack_text TEXT,
    submit_stack_source TEXT,     -- 'jvmti-entry' | 'bpf-ffm-unwind' | NULL
    res INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_uring_outliers_lat
    ON uring_outliers(session_id, latency_ns DESC, submit_ts_ns ASC);

CREATE TABLE IF NOT EXISTS handoff_latency (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    producer_tgid INTEGER NOT NULL,
    consumer_tgid INTEGER NOT NULL,
    producer_tid INTEGER NOT NULL,
    consumer_tid INTEGER NOT NULL,
    count INTEGER NOT NULL,
    total_ns INTEGER NOT NULL,
    max_ns INTEGER NOT NULL,
    histogram_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_handoff_session ON handoff_latency(session_id);

CREATE TABLE IF NOT EXISTS pmu_windows (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    cycles INTEGER,
    instructions INTEGER,
    llc_misses INTEGER,
    branch_misses INTEGER,
    dtlb_loads INTEGER,
    dtlb_load_misses INTEGER,
    dtlb_store_misses INTEGER,
    ipc REAL
);

-- Per-thread OS CPU accounting captured as a start/end delta around the
-- window.  utime/stime come from /proc/<tid>/stat (clock ticks converted to
-- ns); context-switch counters come from /proc/<tid>/status and stay NULL when
-- that file was unreadable rather than being defaulted to zero.
CREATE TABLE IF NOT EXISTS thread_cpu (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    tgid INTEGER NOT NULL,
    tid INTEGER NOT NULL,
    thread_name TEXT NOT NULL,
    user_ns INTEGER NOT NULL,
    system_ns INTEGER NOT NULL,
    total_ns INTEGER NOT NULL,
    voluntary_ctxt_switches INTEGER,
    involuntary_ctxt_switches INTEGER,
    PRIMARY KEY (session_id, tid)
);

CREATE INDEX IF NOT EXISTS idx_thread_cpu_total
    ON thread_cpu(session_id, total_ns DESC);

-- Cache-line contention / false-sharing hotspots from `perf c2c`.
-- `loads`/`stores` are nullable: perf's Pareto table has no per-site load and
-- store counts, so rows for a cacheline shared by several access sites store
-- NULL instead of guessing.  `source` records how the row was derived.
CREATE TABLE IF NOT EXISTS c2c_hotspots (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    cacheline INTEGER NOT NULL,
    pid INTEGER,
    tid INTEGER,
    symbol TEXT,
    module TEXT,
    code_addr INTEGER,
    java_method TEXT,
    local_hitm INTEGER NOT NULL,
    remote_hitm INTEGER NOT NULL,
    loads INTEGER,
    stores INTEGER,
    source TEXT NOT NULL,
    mapping TEXT,
    mapping_offset INTEGER
);

CREATE INDEX IF NOT EXISTS idx_c2c_hotspots_hitm
    ON c2c_hotspots(session_id, remote_hitm DESC, local_hitm DESC);

-- Declarative custom probes (uprobe/kprobe/tracepoint/USDT).  The probe spec is
-- stored verbatim so a session is self-describing; counts and attachment
-- diagnostics live here as well.
CREATE TABLE IF NOT EXISTS custom_probes (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    probe_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    count INTEGER NOT NULL,
    seen INTEGER NOT NULL,
    filtered INTEGER NOT NULL,
    hist_count INTEGER NOT NULL,
    hist_sum INTEGER NOT NULL,
    stack_rows INTEGER NOT NULL,
    dropped_events INTEGER NOT NULL,
    PRIMARY KEY (session_id, probe_id)
);

CREATE TABLE IF NOT EXISTS custom_probe_stacks (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    probe_id INTEGER NOT NULL,
    tid INTEGER NOT NULL,
    tgid INTEGER NOT NULL,
    thread_name TEXT NOT NULL,
    stack_text TEXT NOT NULL,
    count INTEGER NOT NULL,
    last_ts_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_probe_stacks
    ON custom_probe_stacks(session_id, probe_id, count DESC);

CREATE TABLE IF NOT EXISTS custom_probe_arg_histograms (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    probe_id INTEGER NOT NULL,
    arg_name TEXT NOT NULL,
    arg_index INTEGER NOT NULL,
    bucket INTEGER NOT NULL,
    count INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_probe_hist
    ON custom_probe_arg_histograms(session_id, probe_id, arg_index, bucket);

CREATE TABLE IF NOT EXISTS custom_probe_latency (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    pair_id INTEGER NOT NULL,
    pair_name TEXT NOT NULL,
    count INTEGER NOT NULL,
    total_ns INTEGER NOT NULL,
    max_ns INTEGER NOT NULL,
    histogram_json TEXT NOT NULL,
    orphan_ends INTEGER NOT NULL,
    overwrites INTEGER NOT NULL,
    dropped_events INTEGER NOT NULL,
    PRIMARY KEY (session_id, pair_id)
);

-- Per-(pair, thread) latency slice.  The BPF side is a bounded hash; a full
-- map drops new (pair, tid) combinations and reports the count rather than
-- overwriting an existing thread's counters.
CREATE TABLE IF NOT EXISTS custom_probe_pair_threads (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    pair_id INTEGER NOT NULL,
    pair_name TEXT NOT NULL,
    tid INTEGER NOT NULL,
    tgid INTEGER,
    thread_name TEXT NOT NULL,
    count INTEGER NOT NULL,
    total_ns INTEGER NOT NULL,
    max_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, pair_id, tid)
);

CREATE INDEX IF NOT EXISTS idx_custom_pair_threads_total
    ON custom_probe_pair_threads(session_id, pair_id, total_ns DESC);

CREATE TABLE IF NOT EXISTS custom_probe_outliers (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    pair_id INTEGER NOT NULL,
    start_ts_ns INTEGER NOT NULL,
    end_ts_ns INTEGER NOT NULL,
    latency_ns INTEGER NOT NULL,
    key INTEGER NOT NULL,
    start_tid INTEGER NOT NULL,
    start_tgid INTEGER NOT NULL,
    end_tid INTEGER NOT NULL,
    end_tgid INTEGER NOT NULL,
    start_stack_text TEXT,
    end_stack_text TEXT
);
CREATE INDEX IF NOT EXISTS idx_custom_probe_outliers_lat
    ON custom_probe_outliers(session_id, pair_id, latency_ns DESC);

-- Additive, self-describing session metadata.  `hardware` holds the clocksource
-- / cpufreq-governor / affinity / NUMA snapshot taken at capture start; `jmh`
-- holds benchmark @Param values and final scores attached by the JMH external
-- profiler.  Values are JSON so the schema does not need to know each consumer.
CREATE TABLE IF NOT EXISTS session_metadata (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_mono_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, key)
);

-- Disassembled JIT code for hot methods, captured while the JVMTI agent's
-- .jitbin (and therefore the code bytes) is still available.  Counts are
-- always exact for the disassembled prefix; instructions_json/key_json are
-- bounded by the persistence cap.  Missing code is NULL/0 with a reason, never
-- a fabricated empty disassembly.
CREATE TABLE IF NOT EXISTS method_asm (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    method TEXT NOT NULL,
    code_addr INTEGER NOT NULL,
    code_size INTEGER NOT NULL,
    load_ts_ns INTEGER NOT NULL,
    -- NULL (never 0) when `available = 0`: a method whose code bytes were not
    -- captured has no instruction/feature measurement, only a reason.
    instruction_count INTEGER,
    bounds_checks INTEGER,
    memory_barriers INTEGER,
    safepoint_polls INTEGER,
    null_checks INTEGER,
    available INTEGER NOT NULL,
    bytes_available INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    instruction_limit INTEGER NOT NULL,
    instructions_json TEXT NOT NULL,
    key_json TEXT NOT NULL,
    reason TEXT,
    PRIMARY KEY (session_id, method)
);

CREATE INDEX IF NOT EXISTS idx_method_asm_samples
    ON method_asm(session_id, samples DESC);

-- Generic numeric time series pushed by out-of-process collectors (`jprof
-- sample`).  One row per sample, keyed by the collector's source, series name
-- and optional group.  The core never interprets the names: ring occupancy,
-- DPDK port counters and any other external gauge look the same here.  The
-- table is bounded per session by the ingest path.
CREATE TABLE IF NOT EXISTS session_series (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    source TEXT NOT NULL,
    name TEXT NOT NULL,
    group_key TEXT NOT NULL,
    ts_mono_ns INTEGER NOT NULL,
    value REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_session_series_lookup
    ON session_series(session_id, name, group_key, ts_mono_ns);
"#;

/// Open (creating if needed) a session database, enforce WAL + NORMAL, and
/// ensure the schema exists.
pub fn open_db(path: &Path) -> Result<Connection> {
    if path != Path::new(":memory:") {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("creating session database directory {}", parent.display())
                })?;
            }
        }
    }

    let conn = Connection::open(path)
        .with_context(|| format!("opening session database {}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(5))
        .context("setting SQLite busy timeout")?;
    conn.pragma_update(None, "journal_mode", "WAL")
        .context("enabling SQLite WAL mode")?;
    conn.pragma_update(None, "synchronous", "NORMAL")
        .context("setting SQLite synchronous=NORMAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")
        .context("enabling SQLite foreign keys")?;
    init_schema(&conn)?;
    Ok(conn)
}

/// Create every table/index in [`SCHEMA_SQL`] if absent.
///
/// `CREATE TABLE IF NOT EXISTS` cannot add a column to an existing database,
/// so additive columns are upgraded explicitly here.
pub fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(SCHEMA_SQL)
        .context("initializing jprof session schema")?;
    ensure_column(conn, "uring_outliers", "submit_stack_source", "TEXT")?;
    ensure_column(conn, "c2c_hotspots", "code_addr", "INTEGER")?;
    ensure_column(conn, "c2c_hotspots", "java_method", "TEXT")?;
    ensure_column(conn, "c2c_hotspots", "mapping", "TEXT")?;
    ensure_column(conn, "c2c_hotspots", "mapping_offset", "INTEGER")?;
    ensure_column(conn, "pmu_windows", "dtlb_loads", "INTEGER")?;
    ensure_column(conn, "pmu_windows", "dtlb_load_misses", "INTEGER")?;
    ensure_column(conn, "pmu_windows", "dtlb_store_misses", "INTEGER")?;
    Ok(())
}

/// Add `column` to `table` when the column is missing.  This is the SQLite
/// equivalent of an additive migration and runs on every open.
fn ensure_column(conn: &Connection, table: &str, column: &str, column_type: &str) -> Result<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .with_context(|| format!("preparing PRAGMA table_info({table})"))?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .with_context(|| format!("reading PRAGMA table_info({table})"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .with_context(|| format!("collecting columns of {table}"))?;
    if columns.iter().any(|existing| existing == column) {
        return Ok(());
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {column_type}"),
        [],
    )
    .with_context(|| format!("adding column {table}.{column}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_upgrades_an_existing_database_with_c2c_table() {
        let conn = Connection::open_in_memory().unwrap();
        // Simulate a database created before the c2c extension existed.
        conn.execute_batch(
            "CREATE TABLE sessions (
                 id TEXT PRIMARY KEY,
                 pid INTEGER NOT NULL,
                 label TEXT,
                 start_mono_ns INTEGER NOT NULL,
                 end_mono_ns INTEGER,
                 start_wall_iso TEXT NOT NULL,
                 config_json TEXT NOT NULL,
                 dropped_events INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();
        init_schema(&conn).unwrap();
        let found: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='c2c_hotspots'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(found, 1);
        let index: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_c2c_hotspots_hitm'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index, 1);
    }

    #[test]
    fn schema_upgrades_an_existing_c2c_table_with_java_mapping_columns() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE c2c_hotspots (
                 session_id TEXT NOT NULL,
                 cacheline INTEGER NOT NULL,
                 pid INTEGER,
                 tid INTEGER,
                 symbol TEXT,
                 module TEXT,
                 local_hitm INTEGER NOT NULL,
                 remote_hitm INTEGER NOT NULL,
                 loads INTEGER,
                 stores INTEGER,
                 source TEXT NOT NULL
             );",
        )
        .unwrap();
        init_schema(&conn).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(c2c_hotspots)").unwrap();
        let columns: Vec<String> = stmt
            .query_map([], |row| row.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for expected in ["code_addr", "java_method", "mapping", "mapping_offset"] {
            assert!(
                columns.iter().any(|column| column == expected),
                "{expected} missing after upgrade: {columns:?}"
            );
        }
        // The upgrade is idempotent.
        init_schema(&conn).unwrap();
    }

    #[test]
    fn schema_upgrades_an_existing_database_with_uring_submit_stack_source() {
        let conn = Connection::open_in_memory().unwrap();
        // Simulate a database created before METHOD_ENTER attribution existed.
        conn.execute_batch(
            "CREATE TABLE uring_outliers (
                 session_id TEXT NOT NULL,
                 submit_ts_ns INTEGER NOT NULL,
                 complete_ts_ns INTEGER NOT NULL,
                 latency_ns INTEGER NOT NULL,
                 opcode INTEGER NOT NULL,
                 user_data INTEGER NOT NULL,
                 submit_tid INTEGER NOT NULL,
                 went_async_wq INTEGER NOT NULL,
                 block_latency_ns INTEGER,
                 submit_stack_text TEXT,
                 res INTEGER NOT NULL
             );",
        )
        .unwrap();
        init_schema(&conn).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(uring_outliers)").unwrap();
        let columns: Vec<String> = stmt
            .query_map([], |row| row.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            columns.iter().any(|column| column == "submit_stack_source"),
            "submit_stack_source missing after upgrade: {columns:?}"
        );
        // The upgrade is idempotent.
        init_schema(&conn).unwrap();
    }

    #[test]
    fn schema_upgrades_pmu_windows_with_tlb_columns() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pmu_windows (
                 session_id TEXT NOT NULL,
                 cycles INTEGER,
                 instructions INTEGER,
                 llc_misses INTEGER,
                 branch_misses INTEGER,
                 ipc REAL
             );",
        )
        .unwrap();
        init_schema(&conn).unwrap();
        let mut stmt = conn.prepare("PRAGMA table_info(pmu_windows)").unwrap();
        let columns: Vec<String> = stmt
            .query_map([], |row| row.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for expected in ["dtlb_loads", "dtlb_load_misses", "dtlb_store_misses"] {
            assert!(
                columns.iter().any(|column| column == expected),
                "{expected} missing after upgrade: {columns:?}"
            );
        }
        // Idempotent.
        init_schema(&conn).unwrap();
    }

    #[test]
    fn schema_creates_all_tables() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap();
        let tables: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for expected in [
            "c2c_hotspots",
            "custom_probe_arg_histograms",
            "custom_probe_latency",
            "custom_probe_outliers",
            "custom_probe_pair_threads",
            "custom_probe_stacks",
            "custom_probes",
            "env_snapshot",
            "folded_stacks",
            "handoff_latency",
            "method_asm",
            "methods",
            "pmu_windows",
            "psi_samples",
            "session_metadata",
            "sessions",
            "thread_cpu",
            "uring_histograms",
            "uring_outliers",
        ] {
            assert!(
                tables.iter().any(|t| t == expected),
                "missing table {expected}; got {tables:?}"
            );
        }
    }
}
