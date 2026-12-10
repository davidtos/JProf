//! Integration test for the `jprof summarize` reporting path.
//!
//! This seeds a session database directly (no eBPF required) and checks the
//! human-readable output. The capture path itself is tested separately.

use std::path::PathBuf;
use std::process::Command;

use jprof_common::{
    create_session, finish_session, insert_folded_stacks, insert_handoff_latency, open_db,
    parse_jfr_custom_series, parse_jfr_summary_with_execution, EnvSnapshot, FoldedStackRow,
    HandoffLatencyRow, JfrCapture, JfrPidCapture, JfrSeriesSpec, HANDOFF_BUCKETS,
};

fn test_env() -> EnvSnapshot {
    EnvSnapshot {
        kernel_release: "test-kernel".into(),
        cpu_topology_json: "{}".into(),
        block_devices_json: "[]".into(),
        cgroup_limits_json: "{}".into(),
        jvm_flags_text: "-XX:+UseG1GC".into(),
    }
}

#[test]
fn summarize_prints_aggregated_stacks_and_dropped_events() {
    let db: PathBuf =
        std::env::temp_dir().join(format!("jprof-summarize-test-{}.db", std::process::id()));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }

    let session_id = {
        let mut conn = open_db(&db).expect("open db");
        let depth_fixture =
            include_str!("../../../crates/jprof-common/tests/fixtures/jfr-java-depth.json");
        let depth = parse_jfr_summary_with_execution(depth_fixture, None, None).unwrap();
        let mut jfr = JfrCapture::not_requested(&[4242]);
        jfr.enabled = true;
        jfr.available = true;
        jfr.reason = "test JFR capture".into();
        jfr.per_jvm = vec![JfrPidCapture {
            pid: 4242,
            jdk_major: Some(25),
            file_bytes: 1,
            summary: depth.clone(),
        }];
        jfr.summary = depth;
        let series_spec = JfrSeriesSpec {
            name: "backlog".into(),
            event: "com.example.QueueEnqueue".into(),
            field: "occupancy".into(),
            group_by: Some("queue".into()),
            bucket_ms: Some(100),
        };
        jfr.summary.custom_series = parse_jfr_custom_series(
            include_str!("../../../crates/jprof-common/tests/fixtures/jfr-custom-events.json"),
            std::slice::from_ref(&series_spec),
            1_000_000_000,
        )
        .unwrap();
        jfr.custom_series_requested = vec![series_spec];
        jfr.custom_series_available = true;
        jfr.custom_series_reason = Some("parsed 2 series samples".into());
        let config = serde_json::json!({"command": "test", "jfr": jfr.to_json()});
        let session = create_session(
            &mut conn,
            4242,
            Some("summarize-test"),
            &config,
            &test_env(),
        )
        .expect("create session");
        insert_folded_stacks(
            &mut conn,
            &session.id,
            &[
                FoldedStackRow {
                    kind: "cpu".into(),
                    tid: 7,
                    thread_name: "main".into(),
                    stack_text: "pkg.C.m(C.java:1);pkg.C.n(C.java:2)[inlined]".into(),
                    sample_count: 30,
                    total_ns: 30_000,
                },
                FoldedStackRow {
                    kind: "off_cpu".into(),
                    tid: 7,
                    thread_name: "main".into(),
                    stack_text: "syscall;futex".into(),
                    sample_count: 2,
                    total_ns: 9_000_000,
                },
            ],
        )
        .expect("insert stacks");
        let mut histogram = vec![0i64; HANDOFF_BUCKETS];
        histogram[8] = 3;
        insert_handoff_latency(
            &mut conn,
            &session.id,
            &[HandoffLatencyRow {
                producer_tgid: 4242,
                consumer_tgid: 4243,
                producer_tid: 4244,
                consumer_tid: 4245,
                count: 3,
                total_ns: 9_000,
                max_ns: 4_000,
                histogram,
            }],
        )
        .expect("insert handoffs");
        finish_session(&conn, &session.id, 1_000_000, 7).expect("finish");
        session.id
    };

    let output = Command::new(env!("CARGO_BIN_EXE_jprof"))
        .args([
            "summarize",
            "--db",
            db.to_str().unwrap(),
            "--session",
            &session_id,
        ])
        .output()
        .expect("run jprof summarize");
    assert!(
        output.status.success(),
        "summarize failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("pkg.C.m(C.java:1)"), "{stdout}");
    assert!(stdout.contains("[cpu] rows=1 samples=30"), "{stdout}");
    assert!(stdout.contains("[off_cpu] rows=1 samples=2"), "{stdout}");
    assert!(
        stdout.contains("[jfr] custom_series: available=true"),
        "{stdout}"
    );
    assert!(
        stdout.contains("[jfr] custom_series_group: backlog/ring-0 count=2"),
        "{stdout}"
    );
    assert!(stdout.contains("dropped_events  = 7"), "{stdout}");
    assert!(stdout.contains("target_pids     = [4242]"), "{stdout}");
    assert!(stdout.contains("[handoffs] pairs=1 count=3"), "{stdout}");
    assert!(
        stdout.contains("producer=4242 consumer=4243"),
        "handoff pair missing from summarize output: {stdout}"
    );
    assert!(
        stdout.contains("[jfr] allocation_samples: available=true events=12"),
        "allocation summary missing from summarize output: {stdout}"
    );
    assert!(
        stdout.contains("[jfr] monitor_enter: available=true events=1"),
        "monitor summary missing from summarize output: {stdout}"
    );

    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
}
