//! Session row creation and read-back.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use crate::clock::{mono_now_ns, wall_iso8601_now};
use crate::env::EnvSnapshot;

/// A row from the `sessions` table.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionRecord {
    pub id: String,
    pub pid: i64,
    pub label: Option<String>,
    pub start_mono_ns: i64,
    pub end_mono_ns: Option<i64>,
    pub start_wall_iso: String,
    pub config_json: String,
    pub dropped_events: i64,
}

/// Insert a new session plus its environment snapshot atomically.
///
/// `config` is serialized to JSON for `config_json`; for `jprof env` it
/// records the command that produced the session.  The session starts with
/// `end_mono_ns = NULL` and `dropped_events = 0`.
pub fn create_session(
    conn: &mut Connection,
    pid: u32,
    label: Option<&str>,
    config: &Value,
    env: &EnvSnapshot,
) -> Result<SessionRecord> {
    create_session_at(
        conn,
        pid,
        label,
        config,
        env,
        mono_now_ns(),
        &wall_iso8601_now(),
    )
}

/// Like [`create_session`], but with an explicit capture start time.
///
/// `record` captures the monotonic/wall timestamps before the sampling window
/// and uses them here so the session reflects the real start, not the time
/// after symbolization finished.
pub fn create_session_at(
    conn: &mut Connection,
    pid: u32,
    label: Option<&str>,
    config: &Value,
    env: &EnvSnapshot,
    start_mono_ns: i64,
    start_wall_iso: &str,
) -> Result<SessionRecord> {
    let record = SessionRecord {
        id: uuid::Uuid::new_v4().to_string(),
        pid: i64::from(pid),
        label: label.map(ToOwned::to_owned),
        start_mono_ns,
        end_mono_ns: None,
        start_wall_iso: start_wall_iso.to_string(),
        config_json: config.to_string(),
        dropped_events: 0,
    };

    let tx = conn.transaction().context("starting session transaction")?;
    tx.execute(
        "INSERT INTO sessions
             (id, pid, label, start_mono_ns, end_mono_ns, start_wall_iso, config_json, dropped_events)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            record.id,
            record.pid,
            record.label,
            record.start_mono_ns,
            record.end_mono_ns,
            record.start_wall_iso,
            record.config_json,
            record.dropped_events,
        ],
    )
    .context("inserting sessions row")?;
    tx.execute(
        "INSERT INTO env_snapshot
             (session_id, kernel_release, cpu_topology_json, block_devices_json,
              cgroup_limits_json, jvm_flags_text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            record.id,
            env.kernel_release,
            env.cpu_topology_json,
            env.block_devices_json,
            env.cgroup_limits_json,
            env.jvm_flags_text,
        ],
    )
    .context("inserting env_snapshot row")?;
    tx.commit().context("committing session")?;
    Ok(record)
}

/// Load one session row by id.
pub fn load_session(conn: &Connection, session_id: &str) -> Result<SessionRecord> {
    let record = conn
        .query_row(
            "SELECT id, pid, label, start_mono_ns, end_mono_ns, start_wall_iso,
                    config_json, dropped_events
             FROM sessions WHERE id = ?1",
            params![session_id],
            |row| {
                Ok(SessionRecord {
                    id: row.get(0)?,
                    pid: row.get(1)?,
                    label: row.get(2)?,
                    start_mono_ns: row.get(3)?,
                    end_mono_ns: row.get(4)?,
                    start_wall_iso: row.get(5)?,
                    config_json: row.get(6)?,
                    dropped_events: row.get(7)?,
                })
            },
        )
        .optional()
        .with_context(|| format!("loading session {session_id}"))?;
    match record {
        Some(record) => Ok(record),
        None => bail!("session {session_id} not found"),
    }
}

/// Load the environment snapshot for a session.
pub fn load_env_snapshot(conn: &Connection, session_id: &str) -> Result<EnvSnapshot> {
    let snapshot = conn
        .query_row(
            "SELECT kernel_release, cpu_topology_json, block_devices_json,
                    cgroup_limits_json, jvm_flags_text
             FROM env_snapshot WHERE session_id = ?1",
            params![session_id],
            |row| {
                Ok(EnvSnapshot {
                    kernel_release: row.get(0)?,
                    cpu_topology_json: row.get(1)?,
                    block_devices_json: row.get(2)?,
                    cgroup_limits_json: row.get(3)?,
                    jvm_flags_text: row.get(4)?,
                })
            },
        )
        .optional()
        .with_context(|| format!("loading env_snapshot for {session_id}"))?;
    match snapshot {
        Some(snapshot) => Ok(snapshot),
        None => bail!("env_snapshot for session {session_id} not found"),
    }
}

/// Insert or replace one additive metadata value for a session.
///
/// `key` names the consumer (`hardware`, `jmh`, ...).  The value is stored as
/// canonical JSON so readers never have to know a per-key schema.
pub fn upsert_session_metadata(
    conn: &Connection,
    session_id: &str,
    key: &str,
    value: &Value,
) -> Result<()> {
    if key.trim().is_empty() {
        bail!("session metadata key must not be empty");
    }
    conn.execute(
        "INSERT INTO session_metadata (session_id, key, value_json, updated_mono_ns)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(session_id, key) DO UPDATE SET
             value_json = excluded.value_json,
             updated_mono_ns = excluded.updated_mono_ns",
        params![session_id, key, value.to_string(), mono_now_ns()],
    )
    .with_context(|| format!("upserting session metadata {key} for {session_id}"))?;
    Ok(())
}

/// Load one additive metadata value; `None` means it was never recorded.
pub fn load_session_metadata_value(
    conn: &Connection,
    session_id: &str,
    key: &str,
) -> Result<Option<Value>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value_json FROM session_metadata WHERE session_id = ?1 AND key = ?2",
            params![session_id, key],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("loading session metadata {key} for {session_id}"))?;
    match raw {
        None => Ok(None),
        Some(raw) => {
            let value = serde_json::from_str(&raw)
                .with_context(|| format!("parsing session metadata {key} for {session_id}"))?;
            Ok(Some(value))
        }
    }
}

/// Load every additive metadata value for a session, keyed by metadata key.
pub fn load_session_metadata(
    conn: &Connection,
    session_id: &str,
) -> Result<BTreeMap<String, Value>> {
    let mut stmt = conn
        .prepare(
            "SELECT key, value_json FROM session_metadata
             WHERE session_id = ?1 ORDER BY key",
        )
        .context("preparing session_metadata query")?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .with_context(|| format!("querying session_metadata for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading session_metadata rows")?;
    let mut metadata = BTreeMap::new();
    for (key, raw) in rows {
        let value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing session metadata {key} for {session_id}"))?;
        metadata.insert(key, value);
    }
    Ok(metadata)
}

/// One row for the `methods` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodRow {
    pub method_id: i64,
    pub class_name: String,
    pub method_name: String,
    pub signature: String,
    pub source_file: Option<String>,
}

/// One row for the `folded_stacks` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldedStackRow {
    pub kind: String,
    pub tid: i64,
    pub thread_name: String,
    pub stack_text: String,
    pub sample_count: i64,
    pub total_ns: i64,
}

/// Insert/update all method definitions referenced by a session.
pub fn insert_methods(conn: &mut Connection, session_id: &str, rows: &[MethodRow]) -> Result<()> {
    let tx = conn.transaction().context("starting methods transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO methods
                     (session_id, method_id, class_name, method_name, signature, source_file)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .context("preparing methods insert")?;
        for row in rows {
            stmt.execute(params![
                session_id,
                row.method_id,
                row.class_name,
                row.method_name,
                row.signature,
                row.source_file,
            ])
            .with_context(|| format!("inserting method {:#x}", row.method_id))?;
        }
    }
    tx.commit().context("committing methods")?;
    Ok(())
}

/// Insert aggregated folded stacks for a session.
pub fn insert_folded_stacks(
    conn: &mut Connection,
    session_id: &str,
    rows: &[FoldedStackRow],
) -> Result<()> {
    let tx = conn
        .transaction()
        .context("starting folded_stacks transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO folded_stacks
                     (session_id, kind, tid, thread_name, stack_text, sample_count, total_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .context("preparing folded_stacks insert")?;
        for row in rows {
            stmt.execute(params![
                session_id,
                row.kind,
                row.tid,
                row.thread_name,
                row.stack_text,
                row.sample_count,
                row.total_ns,
            ])
            .with_context(|| format!("inserting {} stack for tid {}", row.kind, row.tid))?;
        }
    }
    tx.commit().context("committing folded stacks")?;
    Ok(())
}

/// Close a session: set its end timestamp and final dropped-event count.
pub fn finish_session(
    conn: &Connection,
    session_id: &str,
    end_mono_ns: i64,
    dropped_events: i64,
) -> Result<()> {
    let changed = conn
        .execute(
            "UPDATE sessions SET end_mono_ns = ?1, dropped_events = ?2 WHERE id = ?3",
            params![end_mono_ns, dropped_events, session_id],
        )
        .with_context(|| format!("finishing session {session_id}"))?;
    if changed == 0 {
        bail!("session {session_id} not found");
    }
    Ok(())
}

/// Load all folded stacks for a session, ordered by kind and weight.
pub fn load_folded_stacks(conn: &Connection, session_id: &str) -> Result<Vec<FoldedStackRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT kind, tid, thread_name, stack_text, sample_count, total_ns
             FROM folded_stacks WHERE session_id = ?1
             ORDER BY kind, sample_count DESC, total_ns DESC",
        )
        .context("preparing folded_stacks query")?;
    let rows = stmt
        .query_map(params![session_id], |row| {
            Ok(FoldedStackRow {
                kind: row.get(0)?,
                tid: row.get(1)?,
                thread_name: row.get(2)?,
                stack_text: row.get(3)?,
                sample_count: row.get(4)?,
                total_ns: row.get(5)?,
            })
        })
        .with_context(|| format!("querying folded_stacks for {session_id}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading folded_stacks rows")?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;
    use serde_json::json;

    fn test_env() -> EnvSnapshot {
        EnvSnapshot {
            kernel_release: "6.12.0-test".into(),
            cpu_topology_json: json!({"logical_cpus": 1}).to_string(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: json!({"version": 2}).to_string(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        }
    }

    #[test]
    fn session_round_trip() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let env = test_env();
        let config = json!({"command": "env"});
        let created = create_session(&mut conn, 4242, Some("test"), &config, &env).unwrap();

        let loaded = load_session(&conn, &created.id).unwrap();
        assert_eq!(loaded.pid, 4242);
        assert_eq!(loaded.label.as_deref(), Some("test"));
        assert_eq!(loaded.config_json, config.to_string());
        assert_eq!(loaded.end_mono_ns, None);
        assert_eq!(loaded.dropped_events, 0);
        assert!(!loaded.start_wall_iso.is_empty());

        let loaded_env = load_env_snapshot(&conn, &created.id).unwrap();
        assert_eq!(loaded_env, env);
    }

    #[test]
    fn missing_session_errors() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        assert!(load_session(&conn, "nope").is_err());
    }

    #[test]
    fn methods_folded_stacks_and_finish_round_trip() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let env = test_env();
        let created =
            create_session(&mut conn, 7, None, &json!({"command": "record"}), &env).unwrap();

        insert_methods(
            &mut conn,
            &created.id,
            &[MethodRow {
                method_id: 0x1234,
                class_name: "pkg.C".into(),
                method_name: "m".into(),
                signature: "()V".into(),
                source_file: Some("C.java".into()),
            }],
        )
        .unwrap();

        insert_folded_stacks(
            &mut conn,
            &created.id,
            &[
                FoldedStackRow {
                    kind: "cpu".into(),
                    tid: 10,
                    thread_name: "main".into(),
                    stack_text: "pkg.C.m(C.java:1);pkg.C.n(C.java:2)[inlined]".into(),
                    sample_count: 10,
                    total_ns: 1_000,
                },
                FoldedStackRow {
                    kind: "off_cpu".into(),
                    tid: 10,
                    thread_name: "main".into(),
                    stack_text: "syscall;futex".into(),
                    sample_count: 2,
                    total_ns: 5_000,
                },
            ],
        )
        .unwrap();

        finish_session(&conn, &created.id, 123_456, 4).unwrap();
        let loaded = load_session(&conn, &created.id).unwrap();
        assert_eq!(loaded.end_mono_ns, Some(123_456));
        assert_eq!(loaded.dropped_events, 4);

        let rows = load_folded_stacks(&conn, &created.id).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].kind, "cpu");
        assert_eq!(rows[0].sample_count, 10);
        assert_eq!(rows[1].kind, "off_cpu");
        assert_eq!(rows[1].total_ns, 5_000);
    }
}
