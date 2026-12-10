//! Phase 2 integration test: spawn the real daemon and MCP server, drive the
//! MCP protocol over real stdio, and exercise the daemon socket.
//!
//! The container has no CAP_BPF/CAP_PERFMON, so `capture_window` is expected
//! to return a clean tool error here; the successful capture path is verified
//! by `scripts/phase2-vm-gate.sh` in a root QEMU guest.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use jprof_common::{
    create_session, finish_session, insert_folded_stacks, insert_methods, open_db, EnvSnapshot,
    FoldedStackRow, MethodRow,
};
use jprof_daemon::overview::insert_psi_samples;
use jprof_daemon::psi::{PsiReading, PsiSample};

fn test_env() -> EnvSnapshot {
    EnvSnapshot {
        kernel_release: "phase2-test-kernel".into(),
        cpu_topology_json: "{}".into(),
        block_devices_json: "[]".into(),
        cgroup_limits_json: "{}".into(),
        jvm_flags_text: "-XX:+UseG1GC".into(),
    }
}

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "jprof-phase2-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn seed_database(db: &Path) -> String {
    let mut conn = open_db(db).unwrap();
    let session = create_session(
        &mut conn,
        4242,
        Some("phase2-integration"),
        &json!({"command": "test"}),
        &test_env(),
    )
    .unwrap();
    insert_folded_stacks(
        &mut conn,
        &session.id,
        &[
            FoldedStackRow {
                kind: "cpu".into(),
                tid: 100,
                thread_name: "main".into(),
                stack_text: "pkg.InlineBench.main(InlineBench.java:48);\
                             pkg.InlineBench.chainA(InlineBench.java:82)[inlined]"
                    .into(),
                sample_count: 80,
                total_ns: 8_000_000,
            },
            FoldedStackRow {
                kind: "cpu".into(),
                tid: 101,
                thread_name: "worker".into(),
                stack_text: "pkg.C.work(C.java:9)".into(),
                sample_count: 20,
                total_ns: 2_000_000,
            },
            FoldedStackRow {
                kind: "off_cpu".into(),
                tid: 100,
                thread_name: "main".into(),
                stack_text: "syscall;futex".into(),
                sample_count: 2,
                total_ns: 4_000_000,
            },
        ],
    )
    .unwrap();
    insert_psi_samples(
        &mut conn,
        &session.id,
        &[
            PsiSample {
                ts_mono_ns: 1_000,
                reading: PsiReading {
                    resource: "cpu".into(),
                    some_avg10: 1.5,
                    full_avg10: None,
                    some_total_us: 10,
                    full_total_us: None,
                },
            },
            PsiSample {
                ts_mono_ns: 2_000,
                reading: PsiReading {
                    resource: "cpu".into(),
                    some_avg10: 3.5,
                    full_avg10: None,
                    some_total_us: 40,
                    full_total_us: None,
                },
            },
        ],
    )
    .unwrap();
    insert_methods(
        &mut conn,
        &session.id,
        &[
            MethodRow {
                method_id: 1,
                class_name: "pkg.InlineBench".into(),
                method_name: "main".into(),
                signature: "([Ljava/lang/String;)V".into(),
                source_file: Some("InlineBench.java".into()),
            },
            MethodRow {
                method_id: 2,
                class_name: "pkg.C".into(),
                method_name: "work".into(),
                signature: "()V".into(),
                source_file: Some("C.java".into()),
            },
        ],
    )
    .unwrap();
    finish_session(&conn, &session.id, 10_000_000, 3).unwrap();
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

    fn send_raw(&mut self, message: &Value) {
        let line = serde_json::to_string(message).unwrap();
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn read_response(&mut self) -> Value {
        let mut line = String::new();
        let read = self.stdout.read_line(&mut line).unwrap();
        assert!(read > 0, "MCP server closed stdout unexpectedly");
        serde_json::from_str(&line)
            .unwrap_or_else(|err| panic!("invalid MCP response {line:?}: {err}"))
    }

    fn request(&mut self, method: &str, params: Value) -> (u64, Value) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        let response = self.read_response();
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], json!(id), "unexpected response: {response}");
        (id, response)
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        let (_id, response) =
            self.request("tools/call", json!({"name": name, "arguments": arguments}));
        response["result"].clone()
    }
}

fn tool_payload(result: &Value) -> Value {
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool result has no text content: {result}"));
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
}

fn tool_text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool result has no text content: {result}"))
        .to_string()
}

#[test]
fn mcp_translates_tools_and_rejects_writes_and_handles_missing_bpf() {
    let dir = scratch_dir();
    let socket = dir.join("daemon.sock");
    let db = dir.join("phase2.db");
    let session_id = seed_database(&db);

    let _daemon = spawn_daemon(&socket, &db);
    let mut mcp = Mcp::spawn(&socket);

    // 1. initialize
    let (_id, init) = mcp.request(
        "initialize",
        json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "phase2-integration", "version": "1"}
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert_eq!(init["result"]["serverInfo"]["name"], "jprof-mcp");

    // 2. notifications/initialized must not produce a response. If it did,
    // the next read would return a null-id response instead of tools/list.
    mcp.send_raw(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let (list_id, list) = mcp.request("tools/list", json!({}));
    assert_eq!(list["id"], json!(list_id));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "configure_probes",
            "capture_window",
            "get_overview",
            "get_folded_stacks",
            "query_sql",
            "get_uring_outliers",
            "diff_sessions",
            "capture_c2c",
            "get_c2c_hotspots",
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
            "get_series"
        ]
    );

    // 3. configure_probes: valid config accepted; Phase 3 probes are real
    // (the actual attach happens during capture_window, which needs CAP_BPF).
    let configured = mcp.tool(
        "configure_probes",
        json!({
            "pid": std::process::id(),
            "sample_hz": 499,
            "enable_offcpu": true,
            "enable_uring": false,
            "enable_block_io": false,
            "uring_min_latency_us": 1000
        }),
    );
    assert_eq!(configured["isError"], false, "{configured}");
    let payload = tool_payload(&configured);
    assert_eq!(payload["pid"], std::process::id());
    assert_eq!(payload["sample_hz"], 499);
    assert_eq!(payload["enable_uring"], false);

    let phase3 = mcp.tool(
        "configure_probes",
        json!({
            "pid": std::process::id(),
            "enable_uring": true,
            "enable_block_io": true,
            "uring_min_latency_us": 250
        }),
    );
    assert_eq!(phase3["isError"], false, "{phase3}");
    let phase3_payload = tool_payload(&phase3);
    assert_eq!(phase3_payload["enable_uring"], true);
    assert_eq!(phase3_payload["enable_block_io"], true);
    assert_eq!(phase3_payload["uring_min_latency_us"], 250);
    // Reset so the capture below exercises the Phase 1/2 configuration.
    let _ = mcp.tool(
        "configure_probes",
        json!({
            "pid": std::process::id(),
            "enable_uring": false,
            "enable_block_io": false
        }),
    );

    let bad_hz = mcp.tool(
        "configure_probes",
        json!({"pid": std::process::id(), "sample_hz": 2000}),
    );
    assert_eq!(bad_hz["isError"], true, "{bad_hz}");

    // 4. capture_window: in the unprivileged container this must be a clean
    // tool error, never a crash or a fake session.
    let capture = mcp.tool(
        "capture_window",
        json!({"pid": std::process::id(), "duration_sec": 1, "label": "it"}),
    );
    assert_eq!(capture["isError"], true, "{capture}");
    let capture_error = tool_text(&capture);
    assert!(!capture_error.is_empty());
    assert!(
        capture_error.contains("CAP_BPF")
            || capture_error.contains("permission")
            || capture_error.contains("Operation not permitted")
            || capture_error.contains("jcmd")
            || capture_error.contains("jitbin"),
        "unexpected capture error: {capture_error}"
    );

    // 4b. Multi-PID target set: pid + pids are accepted, and a capture
    // without `pid` uses the configured set (still a clean CAP_BPF error here).
    let multi = mcp.tool(
        "configure_probes",
        json!({"pids": [std::process::id(), 1], "sample_hz": 250}),
    );
    assert_eq!(multi["isError"], false, "{multi}");
    let multi_payload = tool_payload(&multi);
    assert_eq!(multi_payload["pid"], std::process::id());
    assert_eq!(multi_payload["pids"], json!([std::process::id(), 1]));
    let multi_capture = mcp.tool("capture_window", json!({"duration_sec": 1}));
    assert_eq!(multi_capture["isError"], true, "{multi_capture}");
    let multi_error = tool_text(&multi_capture);
    assert!(
        !multi_error.contains("no probes configured"),
        "capture without pid did not use the configured set: {multi_error}"
    );

    // 5. The daemon must still be usable after the failed capture.
    let overview_result = mcp.tool("get_overview", json!({"session_id": session_id}));
    assert_eq!(overview_result["isError"], false, "{overview_result}");
    let overview = tool_payload(&overview_result);
    assert_eq!(overview["session_id"], session_id);
    assert_eq!(overview["cpu"]["sample_count"], 100);
    assert_eq!(overview["off_cpu"]["total_ms"], 4.0);
    assert_eq!(overview["dropped_events"], 3);
    assert_eq!(overview["io_uring"]["p50_us"], Value::Null);
    assert_eq!(overview["io_uring"]["io_wq_fallback_count"], 0);
    assert_eq!(overview["pmu"]["ipc"], Value::Null);
    assert_eq!(overview["psi"]["cpu"]["some_total_us_delta"], 30);

    // 5b. Direct session-data tools over the real daemon socket.
    let sessions_result = mcp.tool("list_sessions", json!({"label": "PHASE2"}));
    assert_eq!(sessions_result["isError"], false, "{sessions_result}");
    let sessions = tool_payload(&sessions_result);
    assert_eq!(sessions["count"], 1);
    assert_eq!(sessions["sessions"][0]["session_id"], session_id);
    assert_eq!(
        sessions["sessions"][0]["folded_stacks"]["kinds"]["cpu"]["sample_count"],
        100
    );
    assert_eq!(sessions["sessions"][0]["target_pids"], json!([4242]));

    let details_result = mcp.tool("get_session_details", json!({"session_id": session_id}));
    assert_eq!(details_result["isError"], false, "{details_result}");
    let details = tool_payload(&details_result);
    assert_eq!(details["session"]["pid"], 4242);
    assert_eq!(
        details["env_snapshot"]["kernel_release"],
        "phase2-test-kernel"
    );
    assert_eq!(details["folded_stacks"]["total_sample_count"], 102);
    assert_eq!(details["psi"]["total_samples"], 2);
    assert_eq!(details["handoffs"]["count"], 0);
    assert_eq!(details["c2c"]["captured"], false);
    assert_eq!(details["methods"]["count"], 2);

    let psi_result = mcp.tool(
        "get_psi",
        json!({"session_id": session_id, "resource": "cpu", "limit": 10}),
    );
    assert_eq!(psi_result["isError"], false, "{psi_result}");
    assert_eq!(tool_payload(&psi_result)["count"], 2);

    let methods_result = mcp.tool(
        "get_methods",
        json!({"session_id": session_id, "prefix": "pkg.InlineBench", "limit": 10}),
    );
    assert_eq!(methods_result["isError"], false, "{methods_result}");
    let methods = tool_payload(&methods_result);
    assert_eq!(methods["count"], 1);
    assert_eq!(methods["methods"][0]["method_name"], "main");

    let pmu_result = mcp.tool("get_pmu", json!({"session_id": session_id}));
    assert_eq!(pmu_result["isError"], false, "{pmu_result}");
    let pmu = tool_payload(&pmu_result);
    assert_eq!(pmu["available"], false);
    assert!(pmu["ipc"].is_null());
    assert!(pmu["reason"]
        .as_str()
        .unwrap()
        .contains("no pmu_windows row"));

    let jfr_result = mcp.tool("get_jfr", json!({"session_id": session_id}));
    assert_eq!(jfr_result["isError"], false, "{jfr_result}");
    assert_eq!(tool_payload(&jfr_result)["enabled"], false);

    let handoffs_result = mcp.tool("get_handoffs", json!({"session_id": session_id}));
    assert_eq!(handoffs_result["isError"], false, "{handoffs_result}");
    assert_eq!(tool_payload(&handoffs_result)["count"], 0);

    let stacks_result = mcp.tool("get_outlier_stacks", json!({"session_id": session_id}));
    assert_eq!(stacks_result["isError"], false, "{stacks_result}");
    let stacks = tool_payload(&stacks_result);
    assert_eq!(stacks["total_outliers"], 0);
    assert_eq!(stacks["top_frames"], json!([]));

    // Unknown sessions fail cleanly through the MCP tool path.
    let missing = mcp.tool("get_session_details", json!({"session_id": "missing"}));
    assert_eq!(missing["isError"], true, "{missing}");
    assert!(tool_text(&missing).contains("not found"));

    // 6. folded stacks with [inlined] annotations and pruning metadata.
    let folded_result = mcp.tool(
        "get_folded_stacks",
        json!({"session_id": session_id, "kind": "cpu", "min_pct": 0.5}),
    );
    assert_eq!(folded_result["isError"], false, "{folded_result}");
    let folded = tool_payload(&folded_result);
    assert_eq!(folded["total_samples"], 100);
    assert_eq!(folded["returned_rows"], 2);
    let lines = folded["lines"].as_array().unwrap();
    assert!(lines
        .iter()
        .any(|line| line.as_str().unwrap().contains("[inlined]")));
    assert!(lines
        .iter()
        .any(|line| line.as_str().unwrap().contains("InlineBench")));
    assert!(folded["pruned_pct"].as_f64().unwrap() < 0.001);

    // 7. query_sql success + write rejection.
    let sql_result = mcp.tool(
        "query_sql",
        json!({
            "session_id": session_id,
            "sql": "SELECT kind, sample_count FROM folded_stacks ORDER BY sample_count DESC"
        }),
    );
    assert_eq!(sql_result["isError"], false, "{sql_result}");
    let query = tool_payload(&sql_result);
    assert_eq!(query["columns"], json!(["kind", "sample_count"]));
    assert_eq!(query["rows"][0]["sample_count"], 80);
    assert_eq!(query["read_only"], true);

    for bad_sql in ["DROP TABLE sessions", "INSERT INTO sessions VALUES (1)"] {
        let rejected = mcp.tool(
            "query_sql",
            json!({"session_id": session_id, "sql": bad_sql}),
        );
        assert_eq!(rejected["isError"], true, "{rejected}");
        let text = tool_text(&rejected);
        assert!(
            text.contains("not allowed") || text.contains("read-only"),
            "unexpected rejection for {bad_sql}: {text}"
        );
    }

    // 8. Multi-statement SQL is rejected too.
    let multi = mcp.tool(
        "query_sql",
        json!({"session_id": session_id, "sql": "SELECT 1; DROP TABLE sessions"}),
    );
    assert_eq!(multi["isError"], true, "{multi}");

    drop(mcp);
    drop(_daemon);
    let _ = std::fs::remove_dir_all(&dir);
}
