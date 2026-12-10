//! Read-only SQL execution for MCP tool #5.
//!
//! Defence in depth:
//! * the SQL is scanned as a single statement and only `SELECT`/`WITH` or a
//!   table-valued `PRAGMA name(...)` is accepted before anything is prepared,
//! * write/DDL keywords are rejected even inside a `WITH` query,
//! * the connection is opened with `SQLITE_OPEN_READ_ONLY`,
//! * at most 200 rows are returned, and
//! * a SQLite progress handler aborts the statement after 2 seconds.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Map, Value};

use jprof_common::mono_now_ns;

use crate::overview::ensure_session;

/// Maximum rows returned to a client (SPEC.md §4.4).
pub const MAX_ROWS: usize = 200;
/// Maximum wall time for one query (SPEC.md §4.4).
pub const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

const FORBIDDEN_WORDS: [&str; 14] = [
    "insert", "update", "delete", "drop", "alter", "create", "attach", "detach", "vacuum",
    "reindex", "analyze", "truncate", "grant", "revoke",
];

/// SQL accepted by [`validate_sql`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSql {
    /// Statement with a single trailing semicolon removed.
    pub sql: String,
    pub is_pragma: bool,
}

/// Scan and validate one read-only SQL statement.
pub fn validate_sql(sql: &str) -> Result<ValidatedSql> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        bail!("query_sql: SQL must not be empty");
    }
    let scan = scan_sql(trimmed)?;

    if scan.semicolons > 1 || (scan.semicolons == 1 && scan.content_after_semicolon) {
        bail!("query_sql: multiple SQL statements are not allowed");
    }

    let first = scan
        .words
        .first()
        .map(String::as_str)
        .with_context(|| "query_sql: could not find a SQL keyword")?;
    let is_pragma = match first {
        "select" | "with" => false,
        "pragma" => {
            if !scan.has_open_paren {
                bail!(
                    "query_sql: only table-valued PRAGMA statements such as \
                     PRAGMA table_info('sessions') are allowed"
                );
            }
            true
        }
        other => bail!(
            "query_sql: statement type {other:?} is not allowed; only SELECT, WITH and \
             table-valued PRAGMA queries are allowed"
        ),
    };

    if let Some(word) = scan
        .words
        .iter()
        .find(|word| FORBIDDEN_WORDS.contains(&word.as_str()))
    {
        bail!("query_sql: write/DDL keyword {word:?} is not allowed; the database is read-only");
    }

    // Keep only the statement itself: everything after the first semicolon is
    // trivia (the multi-statement scan above rejected real content), and a
    // trailing comment without a semicolon is not part of the statement.
    let statement = match scan.semicolon_pos {
        Some(pos) => trimmed[..pos].trim_end(),
        None => trimmed[..scan.last_content_end].trim_end(),
    };
    if statement.is_empty() {
        bail!("query_sql: SQL must not be empty");
    }

    Ok(ValidatedSql {
        sql: statement.to_string(),
        is_pragma,
    })
}

#[derive(Debug, Default)]
struct Scan {
    words: Vec<String>,
    semicolons: usize,
    content_after_semicolon: bool,
    has_open_paren: bool,
    /// Byte offset of the first semicolon (if any).
    semicolon_pos: Option<usize>,
    /// Byte offset just past the last non-trivia token.
    last_content_end: usize,
}

/// Character scanner that ignores string literals, quoted identifiers and
/// comments, so keywords inside `'...'` are not treated as SQL.
fn scan_sql(sql: &str) -> Result<Scan> {
    let bytes = sql.as_bytes();
    let mut scan = Scan::default();
    let mut i = 0usize;
    let mut word = String::new();

    fn flush(word: &mut String, scan: &mut Scan) {
        if !word.is_empty() {
            scan.words.push(std::mem::take(word));
        }
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            word.push((b as char).to_ascii_lowercase());
            if scan.semicolons > 0 {
                scan.content_after_semicolon = true;
            }
            scan.last_content_end = i + 1;
            i += 1;
            continue;
        }
        flush(&mut word, &mut scan);

        match b {
            b'\'' | b'"' | b'`' => {
                if scan.semicolons > 0 {
                    scan.content_after_semicolon = true;
                }
                let quote = b;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == quote {
                        if i + 1 < bytes.len() && bytes[i + 1] == quote {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                scan.last_content_end = i;
            }
            b'[' => {
                if scan.semicolons > 0 {
                    scan.content_after_semicolon = true;
                }
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b']' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                scan.last_content_end = i;
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    bail!("query_sql: unterminated block comment");
                }
            }
            b';' => {
                if scan.semicolon_pos.is_none() {
                    scan.semicolon_pos = Some(i);
                }
                scan.semicolons += 1;
                scan.content_after_semicolon = false;
                i += 1;
            }
            _ => {
                if b == b'(' {
                    scan.has_open_paren = true;
                }
                if !b.is_ascii_whitespace() {
                    if scan.semicolons > 0 {
                        scan.content_after_semicolon = true;
                    }
                    scan.last_content_end = i + 1;
                }
                i += 1;
            }
        }
    }
    flush(&mut word, &mut scan);
    Ok(scan)
}

/// Execute a validated read-only query and return `{columns, rows, row_count}`.
pub fn execute_query(db_path: &Path, session_id: &str, sql: &str) -> Result<Value> {
    let validated = validate_sql(sql)?;

    let mut conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| {
        format!(
            "opening session database {} read-only for query_sql",
            db_path.display()
        )
    })?;
    conn.busy_timeout(Duration::from_secs(2))
        .context("setting query_sql busy timeout")?;
    ensure_session(&conn, session_id)?;

    let start = mono_now_ns();
    let timeout_ns = QUERY_TIMEOUT.as_nanos() as i64;
    conn.progress_handler(
        1_000,
        Some(move || mono_now_ns().saturating_sub(start) > timeout_ns),
    )
    .context("installing query_sql progress handler")?;

    // Wrapping SELECT/WITH in a subquery enforces the row cap in SQLite itself.
    // A table-valued PRAGMA is already a result set; it is capped by the loop.
    let exec_sql = if validated.is_pragma {
        validated.sql.clone()
    } else {
        format!("SELECT * FROM ({}) LIMIT {}", validated.sql, MAX_ROWS + 1)
    };

    let mut stmt = conn
        .prepare(&exec_sql)
        .with_context(|| format!("preparing query_sql statement: {}", validated.sql))?;
    let columns: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
    let mut rows = stmt
        .query([])
        .with_context(|| "executing query_sql statement")?;

    let mut out_rows: Vec<Value> = Vec::new();
    let mut truncated = false;
    loop {
        match rows.next() {
            Ok(Some(row)) => {
                if out_rows.len() >= MAX_ROWS {
                    truncated = true;
                    break;
                }
                let mut obj = Map::new();
                for (index, name) in columns.iter().enumerate() {
                    let value = row
                        .get_ref(index)
                        .with_context(|| format!("reading query_sql column {index} ({name})"))?;
                    obj.insert(name.clone(), json_value(value)?);
                }
                out_rows.push(Value::Object(obj));
            }
            Ok(None) => break,
            Err(err) => return Err(query_error(err)),
        }
    }

    Ok(json!({
        "session_id": session_id,
        "columns": columns,
        "rows": out_rows,
        "row_count": out_rows.len(),
        "limit": MAX_ROWS,
        "truncated": truncated,
        "read_only": true,
    }))
}

fn query_error(err: rusqlite::Error) -> anyhow::Error {
    if err.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) {
        anyhow::anyhow!(
            "query_sql: query exceeded the {}s timeout",
            QUERY_TIMEOUT.as_secs()
        )
    } else {
        anyhow::Error::new(err).context("query_sql: SQLite error")
    }
}

fn json_value(value: rusqlite::types::ValueRef<'_>) -> Result<Value> {
    use rusqlite::types::ValueRef;
    Ok(match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(v) => Value::from(v),
        ValueRef::Real(v) => Value::from(v),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        // JSON has no byte type; a hex string keeps blobs lossless and
        // unambiguous without inventing a schema.
        ValueRef::Blob(bytes) => Value::String(format!("0x{}", hex(bytes))),
    })
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use jprof_common::{
        create_session, finish_session, insert_folded_stacks, open_db, EnvSnapshot, FoldedStackRow,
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

    fn temp_db() -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!(
            "jprof-sql-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("query.db");
        let mut conn = open_db(&path).unwrap();
        let session =
            create_session(&mut conn, 1, None, &json!({"command": "test"}), &env()).unwrap();
        insert_folded_stacks(
            &mut conn,
            &session.id,
            &[FoldedStackRow {
                kind: "cpu".into(),
                tid: 1,
                thread_name: "main".into(),
                stack_text: "a;b".into(),
                sample_count: 5,
                total_ns: 5,
            }],
        )
        .unwrap();
        finish_session(&conn, &session.id, 10, 0).unwrap();
        let sid = session.id;
        // Keep the directory path alive alongside the id; callers remove it.
        (path, sid)
    }

    #[test]
    fn accepts_select_with_and_table_valued_pragma() {
        assert!(validate_sql("SELECT * FROM sessions").is_ok());
        assert!(validate_sql("SELECT * FROM sessions;").is_ok());
        assert!(validate_sql("WITH x AS (SELECT 1) SELECT * FROM x").is_ok());
        assert!(validate_sql("PRAGMA table_info('sessions')").is_ok());
        assert!(validate_sql("SELECT 'DROP TABLE sessions' AS text").is_ok());
    }

    #[test]
    fn rejects_writes_ddl_and_multiple_statements() {
        for sql in [
            "DROP TABLE sessions",
            "INSERT INTO sessions VALUES (1)",
            "UPDATE sessions SET label = 'x'",
            "DELETE FROM sessions",
            "ALTER TABLE sessions ADD COLUMN x",
            "CREATE TABLE x (a)",
            "ATTACH DATABASE '/tmp/x' AS x",
            "VACUUM",
            "WITH x AS (SELECT 1) DELETE FROM sessions",
            "SELECT * FROM sessions; DROP TABLE sessions",
            "SELECT * FROM sessions; SELECT * FROM sessions",
            "PRAGMA journal_mode=WAL",
            "PRAGMA table_list",
            "  ",
            "EXPLAIN SELECT 1",
        ] {
            assert!(validate_sql(sql).is_err(), "should reject: {sql}");
        }
    }

    #[test]
    fn string_and_comment_contents_are_ignored() {
        let validated = validate_sql(
            "-- INSERT INTO sessions is just a comment\n\
             SELECT /* DROP TABLE x */ 'x; DROP TABLE y' AS s",
        )
        .unwrap();
        assert!(validated.sql.contains("DROP TABLE y"));
        assert!(!validated.is_pragma);
    }

    #[test]
    fn trailing_comments_do_not_corrupt_the_statement() {
        let validated = validate_sql("SELECT 1 -- trailing\n").unwrap();
        assert_eq!(validated.sql, "SELECT 1");
        let validated = validate_sql("SELECT 1; -- trailing comment").unwrap();
        assert_eq!(validated.sql, "SELECT 1");
        let validated = validate_sql("SELECT 1 /* trailing */").unwrap();
        assert_eq!(validated.sql, "SELECT 1");
    }

    #[test]
    fn executes_read_only_select_and_returns_columns() {
        let (path, sid) = temp_db();
        let result =
            execute_query(&path, &sid, "SELECT kind, sample_count FROM folded_stacks").unwrap();
        assert_eq!(result["columns"], json!(["kind", "sample_count"]));
        assert_eq!(result["row_count"], 1);
        assert_eq!(result["rows"][0]["kind"], "cpu");
        assert_eq!(result["rows"][0]["sample_count"], 5);
        assert_eq!(result["read_only"], true);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn enforces_row_limit() {
        let (path, sid) = temp_db();
        let result = execute_query(
            &path,
            &sid,
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x < 500) \
             SELECT x FROM n",
        )
        .unwrap();
        assert_eq!(result["row_count"], MAX_ROWS);
        assert_eq!(result["truncated"], true);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rejects_writes_before_touching_sqlite() {
        let (path, sid) = temp_db();
        let err = execute_query(&path, &sid, "DROP TABLE sessions").unwrap_err();
        assert!(format!("{err:#}").contains("not allowed"));
        let err = execute_query(&path, &sid, "INSERT INTO sessions VALUES (1)").unwrap_err();
        assert!(format!("{err:#}").contains("not allowed"));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
