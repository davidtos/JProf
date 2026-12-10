//! Integration test for the `jprof series` reporting path.
//!
//! Seeds a session database with collector samples directly (no daemon or
//! collector required) and checks both the human and JSON output.

use std::path::PathBuf;
use std::process::Command;

use jprof_common::{
    create_session, finish_session, insert_series, open_db, series_summary, EnvSnapshot,
    SeriesSample,
};
use serde_json::json;

fn test_env() -> EnvSnapshot {
    EnvSnapshot {
        kernel_release: "test-kernel".into(),
        cpu_topology_json: "{}".into(),
        block_devices_json: "[]".into(),
        cgroup_limits_json: "{}".into(),
        jvm_flags_text: "-XX:+UseG1GC".into(),
    }
}

fn series_db(tag: &str) -> (PathBuf, String) {
    let db: PathBuf =
        std::env::temp_dir().join(format!("jprof-series-test-{}-{tag}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    let mut conn = open_db(&db).expect("open db");
    let session = create_session(
        &mut conn,
        4242,
        Some("series"),
        &json!({"command": "test"}),
        &test_env(),
    )
    .expect("create session");
    let samples: Vec<SeriesSample> = (0..10)
        .map(|index| SeriesSample {
            name: "occupancy".into(),
            group: Some("ring-0".into()),
            ts_mono_ns: 1_000_000 + index * 2_000_000,
            value: index as f64,
        })
        .collect();
    insert_series(&mut conn, &session.id, "spsc", &samples).expect("insert series");
    finish_session(&conn, &session.id, 10, 0).expect("finish session");
    (db, session.id)
}

#[test]
fn series_prints_percentiles_and_buckets() {
    let (db, session_id) = series_db("percentiles");
    let output = Command::new(env!("CARGO_BIN_EXE_jprof"))
        .args([
            "series",
            "--db",
            db.to_str().unwrap(),
            "--session",
            &session_id,
            "--bucket-ms",
            "1",
        ])
        .output()
        .expect("run jprof series");
    assert!(
        output.status.success(),
        "jprof series failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("series: session="), "{stdout}");
    assert!(stdout.contains("occupancy"), "{stdout}");
    assert!(stdout.contains("group=ring-0"), "{stdout}");
    assert!(stdout.contains("p50=4.000"), "{stdout}");
    assert!(stdout.contains("p95=9.000"), "{stdout}");
    assert!(stdout.contains("buckets=10"), "{stdout}");

    let json_out = Command::new(env!("CARGO_BIN_EXE_jprof"))
        .args([
            "series",
            "--db",
            db.to_str().unwrap(),
            "--session",
            &session_id,
            "--name",
            "occupancy",
            "--json",
        ])
        .output()
        .expect("run jprof series --json");
    assert!(json_out.status.success());
    let value: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("series --json is JSON");
    assert_eq!(value["available"], true);
    assert_eq!(value["row_count"], 10);
    assert_eq!(value["series"][0]["name"], "occupancy");
    assert_eq!(value["series"][0]["groups"][0]["p99"], 9.0);
    let _ = std::fs::remove_file(&db);
}

#[test]
fn series_reports_a_missing_session_as_an_error() {
    let (db, _) = series_db("missing");
    let output = Command::new(env!("CARGO_BIN_EXE_jprof"))
        .args([
            "series",
            "--db",
            db.to_str().unwrap(),
            "--session",
            "does-not-exist",
        ])
        .output()
        .expect("run jprof series");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("does not exist"), "{stderr}");
    let _ = std::fs::remove_file(&db);
}

#[test]
fn series_summary_marks_an_empty_session_unavailable() {
    let db: PathBuf = std::env::temp_dir().join(format!(
        "jprof-series-empty-{}-empty.db",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    let mut conn = open_db(&db).expect("open db");
    let session = create_session(
        &mut conn,
        4242,
        Some("empty"),
        &json!({"command": "test"}),
        &test_env(),
    )
    .expect("create session");
    let summary = series_summary(&conn, &session.id, None, None, 20).expect("summary");
    assert_eq!(summary["available"], false);
    assert!(summary["reason"].as_str().unwrap().contains("jprof sample"));
    let _ = std::fs::remove_file(&db);
}
