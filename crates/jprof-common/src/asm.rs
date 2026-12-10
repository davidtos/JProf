//! Persisted JIT machine-code disassembly (`method_asm` table).
//!
//! The symbolizer owns instruction decoding; this module only stores the
//! bounded, stable result so `get_method_asm` and `diff_sessions` keep working
//! after the target process and its `/tmp/jprof-<pid>.jitbin` are gone.
//!
//! `instruction_count` and the key-feature counts describe the whole decoded
//! region.  `instructions_json` / `key_json` are capped at
//! [`MAX_ASM_INSTRUCTIONS_PERSISTED`] instructions per method so a huge
//! compiled method cannot bloat the session database.

use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

/// Maximum hot methods persisted per session.
pub const MAX_METHOD_ASM_ROWS: usize = 32;
/// Maximum instructions stored verbatim per method (the counts still cover
/// the whole decoded region when the list is truncated).
pub const MAX_ASM_INSTRUCTIONS_PERSISTED: usize = 1024;

/// One persisted method disassembly plus its key-feature counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodAsmRow {
    pub method: String,
    pub code_addr: u64,
    pub code_size: u32,
    pub load_ts_ns: u64,
    pub instruction_count: Option<u64>,
    pub bounds_checks: Option<u64>,
    pub memory_barriers: Option<u64>,
    pub safepoint_polls: Option<u64>,
    pub null_checks: Option<u64>,
    /// `false` means the method was identified but its machine code could not
    /// be decoded; the counts are then not meaningful and readers must use
    /// `reason` rather than treating zero as a measurement.
    pub available: bool,
    pub bytes_available: bool,
    pub samples: u64,
    pub instruction_limit: u64,
    /// JSON array of decoded instruction objects (bounded).
    pub instructions_json: String,
    /// JSON array of classified key instructions (bounded).
    pub key_json: String,
    /// Why no code bytes / no disassembly was available, when applicable.
    pub reason: Option<String>,
}

/// Replace the persisted disassembly for one session.
///
/// `rows` is bounded to [`MAX_METHOD_ASM_ROWS`] (largest `samples` first) and
/// written in one transaction so readers never see a half-updated set.
pub fn insert_method_asm(
    conn: &mut Connection,
    session_id: &str,
    rows: &[MethodAsmRow],
) -> Result<()> {
    let mut rows: Vec<&MethodAsmRow> = rows.iter().collect();
    rows.sort_by(|a, b| b.samples.cmp(&a.samples).then(a.method.cmp(&b.method)));
    let tx = conn
        .transaction()
        .context("starting method_asm transaction")?;
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR REPLACE INTO method_asm
                     (session_id, method, code_addr, code_size, load_ts_ns,
                      instruction_count, bounds_checks, memory_barriers,
                      safepoint_polls, null_checks,
                      available, bytes_available, samples, instruction_limit,
                      instructions_json, key_json, reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                         ?14, ?15, ?16, ?17)",
            )
            .context("preparing method_asm insert")?;
        for row in rows.into_iter().take(MAX_METHOD_ASM_ROWS) {
            stmt.execute(params![
                session_id,
                row.method,
                row.code_addr as i64,
                i64::from(row.code_size),
                row.load_ts_ns as i64,
                row.instruction_count.map(|value| value as i64),
                row.bounds_checks.map(|value| value as i64),
                row.memory_barriers.map(|value| value as i64),
                row.safepoint_polls.map(|value| value as i64),
                row.null_checks.map(|value| value as i64),
                i64::from(row.available),
                i64::from(row.bytes_available),
                row.samples as i64,
                row.instruction_limit as i64,
                row.instructions_json,
                row.key_json,
                row.reason,
            ])
            .with_context(|| format!("inserting method_asm for {}", row.method))?;
        }
    }
    tx.commit().context("committing method_asm")?;
    Ok(())
}

fn collect_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MethodAsmRow> {
    Ok(MethodAsmRow {
        method: row.get(0)?,
        code_addr: row.get::<_, i64>(1)? as u64,
        code_size: row.get::<_, i64>(2)? as u32,
        load_ts_ns: row.get::<_, i64>(3)? as u64,
        instruction_count: row.get::<_, Option<i64>>(4)?.map(|v| v as u64),
        bounds_checks: row.get::<_, Option<i64>>(5)?.map(|v| v as u64),
        memory_barriers: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
        safepoint_polls: row.get::<_, Option<i64>>(7)?.map(|v| v as u64),
        null_checks: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        available: row.get::<_, i64>(9)? != 0,
        bytes_available: row.get::<_, i64>(10)? != 0,
        samples: row.get::<_, i64>(11)? as u64,
        instruction_limit: row.get::<_, i64>(12)? as u64,
        instructions_json: row.get(13)?,
        key_json: row.get(14)?,
        reason: row.get(15)?,
    })
}

const SELECT_COLUMNS: &str = "method, code_addr, code_size, load_ts_ns,
    instruction_count, bounds_checks, memory_barriers, safepoint_polls, null_checks,
    available, bytes_available, samples, instruction_limit, instructions_json,
    key_json, reason";

/// Load one method's persisted disassembly.
///
/// `method` accepts the canonical `pkg.Class.method` form, `pkg.Class::method`,
/// or a bare method name when it is unambiguous.
pub fn load_method_asm(
    conn: &Connection,
    session_id: &str,
    method: &str,
) -> Result<Option<MethodAsmRow>> {
    let wanted = normalize_method_key(method);
    if wanted.is_empty() {
        bail!("method must not be empty");
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT {SELECT_COLUMNS} FROM method_asm WHERE session_id = ?1 ORDER BY samples DESC, method ASC"
    ))?;
    let rows = stmt
        .query_map(params![session_id], collect_row)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading method_asm rows")?;
    let exact = rows
        .iter()
        .find(|row| normalize_method_key(&row.method) == wanted)
        .cloned();
    if exact.is_some() {
        return Ok(exact);
    }
    // A bare method name (or a class-only prefix) is accepted only when it is
    // unambiguous; guessing between two overloads would attribute one method's
    // assembly to another.
    let matches: Vec<&MethodAsmRow> = rows
        .iter()
        .filter(|row| {
            let key = normalize_method_key(&row.method);
            key.ends_with(&format!(".{wanted}")) || key.starts_with(&format!("{wanted}."))
        })
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [single] => Ok(Some((*single).clone())),
        _ => bail!(
            "method {method:?} is ambiguous for session {session_id}; candidates: {}",
            matches
                .iter()
                .take(8)
                .map(|row| row.method.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// Load the per-session disassembly summaries, largest sample count first.
pub fn load_method_asm_summaries(
    conn: &Connection,
    session_id: &str,
    limit: usize,
) -> Result<Vec<MethodAsmRow>> {
    let limit = limit.clamp(1, MAX_METHOD_ASM_ROWS);
    let mut stmt = conn.prepare(&format!(
        "SELECT {SELECT_COLUMNS} FROM method_asm
         WHERE session_id = ?1 ORDER BY samples DESC, method ASC LIMIT ?2"
    ))?;
    let rows = stmt
        .query_map(params![session_id, limit as i64], collect_row)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .context("reading method_asm summaries")?;
    Ok(rows)
}

/// Count persisted method disassemblies without loading their instruction
/// lists.
pub fn count_method_asm(conn: &Connection, session_id: &str) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM method_asm WHERE session_id = ?1",
        params![session_id],
        |row| row.get(0),
    )?)
}

/// Does a session have any persisted assembly at all?
pub fn session_has_method_asm(conn: &Connection, session_id: &str) -> Result<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM method_asm WHERE session_id = ?1 LIMIT 1",
            params![session_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

/// Normalize `pkg.Class.method`, `pkg.Class::method`, and the
/// `pkg.Class.method(File.java:12)` folded-frame form to one lookup key.
pub fn normalize_method_key(method: &str) -> String {
    let mut text = method.trim();
    if let Some(open) = text.find('(') {
        text = &text[..open];
    }
    let text = text.trim_end_matches("[inlined]").trim();
    text.replace("::", ".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;
    use crate::env::EnvSnapshot;
    use crate::session::create_session;
    use serde_json::json;

    fn seed(conn: &mut Connection) -> String {
        init_schema(conn).unwrap();
        let env = EnvSnapshot {
            kernel_release: "test".into(),
            cpu_topology_json: "{}".into(),
            block_devices_json: "[]".into(),
            cgroup_limits_json: "{}".into(),
            jvm_flags_text: "-XX:+UseG1GC".into(),
        };
        create_session(conn, 1, None, &json!({"command": "test"}), &env)
            .unwrap()
            .id
    }

    fn row(method: &str, samples: u64, instructions: u64) -> MethodAsmRow {
        MethodAsmRow {
            method: method.into(),
            code_addr: 0x1000,
            code_size: 0x40,
            load_ts_ns: 10,
            instruction_count: Some(instructions),
            bounds_checks: Some(1),
            memory_barriers: Some(0),
            safepoint_polls: Some(2),
            null_checks: Some(0),
            available: true,
            bytes_available: true,
            samples,
            instruction_limit: MAX_ASM_INSTRUCTIONS_PERSISTED as u64,
            instructions_json: "[]".into(),
            key_json: "[]".into(),
            reason: None,
        }
    }

    #[test]
    fn round_trips_and_resolves_aliases() {
        let mut conn = Connection::open_in_memory().unwrap();
        let session = seed(&mut conn);
        insert_method_asm(
            &mut conn,
            &session,
            &[row("pkg.C.hot", 10, 42), row("pkg.C.cold", 1, 7)],
        )
        .unwrap();
        assert_eq!(count_method_asm(&conn, &session).unwrap(), 2);
        assert!(session_has_method_asm(&conn, &session).unwrap());

        for alias in ["pkg.C.hot", "pkg.C::hot", "pkg.C.hot(C.java:12)", "hot"] {
            let loaded = load_method_asm(&conn, &session, alias)
                .unwrap()
                .unwrap_or_else(|| panic!("alias {alias} not resolved"));
            assert_eq!(loaded.method, "pkg.C.hot");
            assert_eq!(loaded.instruction_count, Some(42));
        }

        let summaries = load_method_asm_summaries(&conn, &session, 8).unwrap();
        assert_eq!(summaries[0].method, "pkg.C.hot");
        assert!(!session_has_method_asm(&conn, "missing").unwrap());
    }

    #[test]
    fn ambiguous_bare_name_is_rejected() {
        let mut conn = Connection::open_in_memory().unwrap();
        let session = seed(&mut conn);
        insert_method_asm(
            &mut conn,
            &session,
            &[row("a.C.hot", 1, 1), row("b.C.hot", 1, 1)],
        )
        .unwrap();
        assert!(load_method_asm(&conn, &session, "hot").is_err());
        assert!(load_method_asm(&conn, &session, "").is_err());
        assert!(load_method_asm(&conn, &session, "missing")
            .unwrap()
            .is_none());
    }

    #[test]
    fn insert_is_capped_by_sample_count() {
        let mut conn = Connection::open_in_memory().unwrap();
        let session = seed(&mut conn);
        let rows: Vec<MethodAsmRow> = (0..MAX_METHOD_ASM_ROWS + 8)
            .map(|index| row(&format!("pkg.C.m{index}"), index as u64, 1))
            .collect();
        insert_method_asm(&mut conn, &session, &rows).unwrap();
        assert_eq!(
            count_method_asm(&conn, &session).unwrap(),
            MAX_METHOD_ASM_ROWS as i64
        );
        // The lowest-sample entries are the ones dropped.
        assert!(load_method_asm(&conn, &session, "pkg.C.m0")
            .unwrap()
            .is_none());
    }
}
