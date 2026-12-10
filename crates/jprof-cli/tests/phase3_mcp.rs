//! Phase 3 integration test: daemon query paths and MCP tools 6-7 over a real
//! Unix socket, without eBPF.  The real io_uring capture path is covered by
//! `scripts/phase3-vm-gate.sh` in a root QEMU guest.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use jprof_common::{
    create_session, finish_session, insert_folded_stacks, insert_uring_histograms,
    insert_uring_outliers, open_db, EnvSnapshot, FoldedStackRow, UringHistogramRow,
    UringOutlierRow,
};

fn test_env() -> EnvSnapshot {
    EnvSnapshot {
        kernel_release: "phase3-test-kernel".into(),
        cpu_topology_json: "{}".into(),
        block_devices_json: "[]".into(),
        cgroup_limits_json: "{}".into(),
        jvm_flags_text: "-XX:+UseG1GC".into(),
    }
}

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "jprof-phase3-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed_session(
    conn: &mut rusqlite::Connection,
    label: &str,
    cpu: i64,
    offcpu_ns: i64,
    hist: &[(i64, i64, i64, i64)],
    outliers: &[(i64, i64, Option<i64>, bool, &str)],
) -> String {
    let session = create_session(
        conn,
        4242,
        Some(label),
        &json!({"command": "test", "io_uring_summary": {
            "page_cache_completions": 1000,
            "block_io_completions": 25,
            "async_wq_completions": 25,
            "block_issues": 25,
            "block_completions": 25,
            "block_total_latency_ns": 250_000
        }}),
        &test_env(),
    )
    .unwrap();
    insert_folded_stacks(
        conn,
        &session.id,
        &[
            FoldedStackRow {
                kind: "cpu".into(),
                tid: 100,
                thread_name: "main".into(),
                stack_text: format!("IoBench.{label}(IoBench.java:10)"),
                sample_count: cpu,
                total_ns: cpu * 1_000_000,
            },
            FoldedStackRow {
                kind: "off_cpu".into(),
                tid: 100,
                thread_name: "main".into(),
                stack_text: "io_uring_enter;syscall".into(),
                sample_count: 2,
                total_ns: offcpu_ns,
            },
        ],
    )
    .unwrap();
    let hist_rows: Vec<UringHistogramRow> = hist
        .iter()
        .map(
            |(opcode, bucket_us, count, async_count)| UringHistogramRow {
                opcode: *opcode,
                bucket_us: *bucket_us,
                count: *count,
                async_worker_count: *async_count,
            },
        )
        .collect();
    insert_uring_histograms(conn, &session.id, &hist_rows).unwrap();
    let outlier_rows: Vec<UringOutlierRow> = outliers
        .iter()
        .enumerate()
        .map(
            |(index, (latency_ns, opcode, block_latency, async_wq, stack))| UringOutlierRow {
                submit_ts_ns: 1_000 + index as i64,
                complete_ts_ns: 1_000 + index as i64 + latency_ns,
                latency_ns: *latency_ns,
                opcode: *opcode,
                user_data: index as i64 + 7,
                submit_tid: 100,
                went_async_wq: *async_wq,
                block_latency_ns: *block_latency,
                submit_stack_text: Some((*stack).to_string()),
                submit_stack_source: Some("bpf-ffm-unwind".to_string()),
                res: 0,
            },
        )
        .collect();
    insert_uring_outliers(conn, &session.id, &outlier_rows).unwrap();
    finish_session(conn, &session.id, 10_000_000, 4).unwrap();
    session.id
}

struct DaemonGuard {
    child: Child,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_daemon(socket: &Path, db: &Path) -> DaemonGuard {
    let child = Command::new(env!("CARGO_BIN_EXE_jprof"))
        .arg("daemon")
        .arg("--socket")
        .arg(socket)
        .arg("--db")
        .arg(db)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn jprof daemon");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if UnixStream::connect(socket).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not create a connectable socket at {}",
            socket.display()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    DaemonGuard { child }
}

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Mcp {
    fn spawn(socket: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_jprof"))
            .arg("mcp")
            .arg("--socket")
            .arg(socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn jprof mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let line = serde_json::to_string(&message).unwrap();
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
        let mut response = String::new();
        let read = self.stdout.read_line(&mut response).unwrap();
        assert!(read > 0, "MCP server closed stdout");
        let response: Value = serde_json::from_str(&response)
            .unwrap_or_else(|err| panic!("invalid MCP response {response:?}: {err}"));
        assert_eq!(response["id"], json!(id));
        response
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        let response = self.request("tools/call", json!({"name": name, "arguments": arguments}));
        response["result"].clone()
    }
}

fn payload(tool_result: &Value) -> Value {
    let text = tool_result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool result has no text: {tool_result}"));
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
}

#[test]
fn mcp_exposes_uring_outliers_and_session_diff() {
    let dir = scratch_dir();
    let socket = dir.join("daemon.sock");
    let db = dir.join("phase3.db");

    let (baseline_id, candidate_id) = {
        let mut conn = open_db(&db).unwrap();
        let baseline = seed_session(
            &mut conn,
            "fast",
            80,
            1_000_000,
            &[(22, 8, 900, 0)],
            &[(2_000, 22, Some(1_800), false, "libc;IoBench.fast")],
        );
        let candidate = seed_session(
            &mut conn,
            "slow",
            50,
            5_000_000,
            &[(22, 8, 100, 0), (3, 1024, 100, 1), (22, 4096, 10, 0)],
            &[
                (2_000_000, 3, None, true, "libc;IoBench.slow"),
                (4_000_000, 22, Some(3_900_000), false, "libc;IoBench.slow"),
            ],
        );
        (baseline, candidate)
    };

    let _daemon = spawn_daemon(&socket, &db);
    let mut mcp = Mcp::spawn(&socket);
    let init = mcp.request(
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "p3", "version": "1"}}),
    );
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");

    let tools = mcp.request("tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(&names[5..7], &["get_uring_outliers", "diff_sessions"]);
    assert_eq!(&names[7..9], &["capture_c2c", "get_c2c_hotspots"]);
    assert_eq!(
        &names[9..],
        &[
            "list_sessions",
            "get_session_details",
            "get_pmu",
            "get_jfr",
            "get_handoffs",
            "get_syscalls",
            "get_cpu_accounting",
            "get_custom_probes",
            "get_custom_probe_stacks",
            "get_custom_probe_histograms",
            "get_custom_probe_latency",
            "get_custom_probe_outliers",
            "get_psi",
            "get_methods",
            "get_method_asm",
            "get_outlier_stacks",
            "get_series",
        ]
    );

    // Tool 6: slowest first, limit honored, all fields present.
    let outliers_result = mcp.tool(
        "get_uring_outliers",
        json!({"session_id": candidate_id, "limit": 1}),
    );
    assert_eq!(outliers_result["isError"], false);
    let outliers = payload(&outliers_result);
    assert_eq!(outliers["count"], 1);
    assert_eq!(outliers["total_outliers"], 2);
    assert_eq!(outliers["outliers"][0]["latency_us"], 4000.0);
    assert_eq!(outliers["outliers"][0]["block_latency_us"], 3900.0);
    assert_eq!(outliers["outliers"][0]["opcode"], 22);
    assert_eq!(
        outliers["outliers"][0]["submit_stack_text"],
        "libc;IoBench.slow"
    );
    assert_eq!(outliers["outliers"][0]["went_async_wq"], false);
    assert_eq!(outliers["outliers"][0]["res"], 0);

    let all_result = mcp.tool("get_uring_outliers", json!({"session_id": candidate_id}));
    let all = payload(&all_result);
    assert_eq!(all["count"], 2);
    assert_eq!(all["outliers"][0]["went_async_wq"], false);
    assert_eq!(all["outliers"][1]["went_async_wq"], true);
    assert_eq!(all["outliers"][1]["block_latency_us"], Value::Null);

    // Tool 3: real io_uring percentiles + io-wq fallbacks from the histogram.
    let overview = payload(&mcp.tool("get_overview", json!({"session_id": candidate_id})));
    assert_eq!(overview["io_uring"]["count"], 210);
    assert_eq!(overview["io_uring"]["io_wq_fallback_count"], 100);
    assert_eq!(overview["io_uring"]["outlier_count"], 2);
    assert_eq!(overview["io_uring"]["page_cache_completions"], 1000);
    assert!(overview["io_uring"]["p50_us"].as_f64().unwrap() > 0.0);
    assert_eq!(overview["pmu"]["ipc"], Value::Null);
    assert_eq!(overview["dropped_events"], 4);

    // Tool 7: KPI deltas + differential stacks.
    let diff_result = mcp.tool(
        "diff_sessions",
        json!({"baseline_id": baseline_id, "candidate_id": candidate_id, "min_delta_pct": 0.0}),
    );
    assert_eq!(diff_result["isError"], false, "{diff_result}");
    let diff = payload(&diff_result);
    assert_eq!(diff["kpis"]["cpu_samples"]["baseline"], 80.0);
    assert_eq!(diff["kpis"]["cpu_samples"]["candidate"], 50.0);
    assert_eq!(diff["kpis"]["cpu_samples"]["delta"], -30.0);
    assert_eq!(diff["kpis"]["off_cpu_total_ms"]["delta"], 4.0);
    assert_eq!(diff["kpis"]["io_wq_fallbacks"]["candidate"], 100.0);
    assert_eq!(diff["kpis"]["ipc"]["baseline"], Value::Null);
    assert!(
        diff["kpis"]["uring_p50_us"]["candidate"].as_f64().unwrap()
            > diff["kpis"]["uring_p50_us"]["baseline"].as_f64().unwrap()
    );
    let positive = diff["stacks"]["positive"].as_array().unwrap();
    let negative = diff["stacks"]["negative"].as_array().unwrap();
    assert!(positive
        .iter()
        .any(|row| row["stack_text"] == "IoBench.slow(IoBench.java:10)"));
    assert!(negative
        .iter()
        .any(|row| row["stack_text"] == "IoBench.fast(IoBench.java:10)"));

    // Bad params are reported as tool errors, not daemon crashes.
    let bad_limit = mcp.tool(
        "get_uring_outliers",
        json!({"session_id": candidate_id, "limit": 0}),
    );
    assert_eq!(bad_limit["isError"], true);
    let missing = mcp.tool("get_uring_outliers", json!({"session_id": "missing"}));
    assert_eq!(missing["isError"], true);
    let same = mcp.tool(
        "diff_sessions",
        json!({"baseline_id": baseline_id, "candidate_id": baseline_id}),
    );
    assert_eq!(same["isError"], true);

    // CLI `jprof diff` uses the same jprof-common implementation.
    let output = Command::new(env!("CARGO_BIN_EXE_jprof"))
        .args([
            "diff",
            "--db",
            db.to_str().unwrap(),
            "--baseline",
            &baseline_id,
            "--candidate",
            &candidate_id,
            "--json",
        ])
        .output()
        .expect("run jprof diff");
    assert!(
        output.status.success(),
        "jprof diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid diff JSON");
    assert_eq!(report["baseline_id"], baseline_id);
    assert_eq!(report["kpis"]["cpu_samples"]["delta"], -30.0);

    drop(mcp);
    drop(_daemon);
    let _ = std::fs::remove_dir_all(&dir);
}
