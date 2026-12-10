//! Root-guest verifier for the multi-PID / handoff-latency gate.
//!
//! Spawns the two `IpcBench` JVMs, runs `jprof record --pid A --pid B`, and
//! asserts against the resulting SQLite session:
//!   * both processes contributed CPU *and* off-CPU samples,
//!   * handoff_latency has a producer -> consumer pair with sane positive
//!     latencies (p50/p99/max),
//!   * both sides landed in one session on one timeline,
//!   * single-PID capture still targets only the requested process.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::Value;

use jprof_common::{
    load_folded_stacks, load_handoff_latency, load_session, open_db, SessionRecord,
};

struct Args {
    db: PathBuf,
    jprof: PathBuf,
    java: PathBuf,
    agent: PathBuf,
    classpath: PathBuf,
    fifo: PathBuf,
}

fn parse_args() -> Result<Args> {
    let mut db = None;
    let mut jprof = None;
    let mut java = None;
    let mut agent = None;
    let mut classpath = None;
    let mut fifo = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .with_context(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "--db" => db = Some(PathBuf::from(value()?)),
            "--jprof" => jprof = Some(PathBuf::from(value()?)),
            "--java" => java = Some(PathBuf::from(value()?)),
            "--agent" => agent = Some(PathBuf::from(value()?)),
            "--classpath" => classpath = Some(PathBuf::from(value()?)),
            "--fifo" => fifo = Some(PathBuf::from(value()?)),
            other => bail!("unknown argument {other}"),
        }
    }
    Ok(Args {
        db: db.context("--db is required")?,
        jprof: jprof.context("--jprof is required")?,
        java: java.context("--java is required")?,
        agent: agent.context("--agent is required")?,
        classpath: classpath.context("--classpath is required")?,
        fifo: fifo.context("--fifo is required")?,
    })
}

fn main() {
    if let Err(err) = run() {
        eprintln!("MULTIPID-CLIENT: FAIL: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = parse_args()?;
    remove_db(&args.db);
    let _ = std::fs::remove_file(&args.fifo);
    let status = Command::new("mkfifo")
        .arg(&args.fifo)
        .status()
        .context("creating FIFO with mkfifo")?;
    if !status.success() {
        bail!("mkfifo {} failed", args.fifo.display());
    }

    let mut producer = spawn_bench(&args, "producer")?;
    let mut consumer = spawn_bench(&args, "consumer")?;
    let producer_pid = producer.id();
    let consumer_pid = consumer.id();
    println!("MULTIPID-PIDS: producer={producer_pid} consumer={consumer_pid}");

    // Let both JVMs start and rendezvous on the FIFO; the agent log is written
    // asynchronously, so wait until it exists for both processes.
    wait_for_jitbin(producer_pid, Duration::from_secs(45))?;
    wait_for_jitbin(consumer_pid, Duration::from_secs(45))?;
    std::thread::sleep(Duration::from_secs(3));

    let multi_id = record(
        &args,
        &[
            "--pid",
            &producer_pid.to_string(),
            "--pid",
            &consumer_pid.to_string(),
        ],
        "multipid-vm-gate",
    )?;
    println!("MULTIPID-SESSION: {multi_id}");
    let session = load_session(&open_db(&args.db)?, &multi_id)?;
    verify_session(&args.db, &session, producer_pid, consumer_pid)?;

    // Single-PID behaviour must be unchanged: only the requested process is a
    // target, and only its samples are stored.
    let single_id = record(
        &args,
        &["--pid", &consumer_pid.to_string()],
        "single-pid-vm-gate",
    )?;
    verify_single(&args.db, &single_id, consumer_pid, producer_pid)?;

    let _ = producer.kill();
    let _ = consumer.kill();
    let _ = producer.wait();
    let _ = consumer.wait();
    let _ = std::fs::remove_file(&args.fifo);
    println!("MULTIPID-CLIENT: PASS");
    Ok(())
}

fn spawn_bench(args: &Args, mode: &str) -> Result<Child> {
    let log = std::fs::File::create(args.db.with_extension(format!("{mode}.log")))
        .context("creating benchmark log")?;
    let err = log.try_clone().context("cloning benchmark log")?;
    let child = Command::new(&args.java)
        .args([
            "-XX:+PreserveFramePointer",
            "-XX:+UnlockDiagnosticVMOptions",
            "-XX:+DebugNonSafepoints",
        ])
        .arg(format!("-agentpath:{}", args.agent.display()))
        .arg("-cp")
        .arg(&args.classpath)
        .arg("IpcBench")
        .arg(mode)
        .arg(&args.fifo)
        .arg("600")
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err)
        .spawn()
        .with_context(|| format!("spawning IpcBench {mode}"))?;
    Ok(child)
}

fn wait_for_jitbin(pid: u32, timeout: Duration) -> Result<()> {
    let path = PathBuf::from(format!("/tmp/jprof-{pid}.jitbin"));
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if path.exists() && std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > 0 {
            return Ok(());
        }
        if !Path::new(&format!("/proc/{pid}")).exists() {
            bail!("benchmark process {pid} exited before writing {path:?}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("timed out waiting for {:?}", path);
}

fn record(args: &Args, target_args: &[&str], label: &str) -> Result<String> {
    let mut command = Command::new(&args.jprof);
    command.arg("record");
    command.args(target_args);
    command
        .arg("--duration")
        .arg("6")
        .arg("--db")
        .arg(&args.db)
        .arg("--label")
        .arg(label)
        .arg("--sample-hz")
        .arg("999");
    let output = command.output().context("running jprof record")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("MULTIPID-RECORD[{label}] exit={}", output.status);
    print!("{stdout}");
    eprint!("{stderr}");
    if !output.status.success() {
        bail!("jprof record {label} failed: {stderr}");
    }
    let id = stdout
        .lines()
        .find_map(|line| line.strip_prefix("session: "))
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .with_context(|| format!("no session id in record output for {label}"))?;
    println!("MULTIPID-RECORD[{label}]: OK session={id}");
    Ok(id.to_string())
}

fn verify_session(db: &Path, session: &SessionRecord, producer: u32, consumer: u32) -> Result<()> {
    let targets = target_pids(session);
    if !targets.contains(&i64::from(producer)) || !targets.contains(&i64::from(consumer)) {
        bail!(
            "session {} target_pids {:?} do not contain both {producer} and {consumer}",
            session.id,
            targets
        );
    }
    if session.pid != i64::from(producer) {
        bail!(
            "session primary pid is {} (expected producer {producer})",
            session.pid
        );
    }

    let conn = open_db(db)?;
    let folded = load_folded_stacks(&conn, &session.id)?;
    print_tid_map(&folded);
    let (cpu_p, cpu_c, off_p, off_c) = target_totals(&folded, producer, consumer)?;
    if cpu_p <= 0 || cpu_c <= 0 {
        bail!("expected CPU samples for both processes, got producer={cpu_p} consumer={cpu_c}");
    }
    if off_p <= 0 || off_c <= 0 {
        bail!(
            "expected off-CPU time for both processes, got producer={off_p}ns consumer={off_c}ns"
        );
    }
    println!(
        "MULTIPID-CPU: producer={cpu_p} consumer={cpu_c} (same session {})",
        session.id
    );
    println!("MULTIPID-OFFCPU: producer={off_p}ns consumer={off_c}ns");

    let handoffs = load_handoff_latency(&conn, &session.id, 200)?;
    let pair = handoffs
        .iter()
        .find(|row| {
            row.producer_tgid == i64::from(producer) && row.consumer_tgid == i64::from(consumer)
        })
        .with_context(|| {
            format!(
                "no handoff pair {producer}->{consumer}; rows: {:?}",
                handoffs
                    .iter()
                    .map(|row| (row.producer_tgid, row.consumer_tgid, row.count))
                    .collect::<Vec<_>>()
            )
        })?;
    if pair.count <= 0 || pair.total_ns <= 0 || pair.max_ns <= 0 {
        bail!(
            "handoff pair {producer}->{consumer} has non-positive counters: count={} total={} max={}",
            pair.count,
            pair.total_ns,
            pair.max_ns
        );
    }
    if pair.max_ns > 10_000_000_000 {
        bail!("handoff max latency {}ns is not sane", pair.max_ns);
    }
    let p50 = jprof_common::handoff_percentile_ns(&pair.histogram, 50.0)
        .context("handoff p50 unavailable")?;
    let p99 = jprof_common::handoff_percentile_ns(&pair.histogram, 99.0)
        .context("handoff p99 unavailable")?;
    if !(p50 > 0.0 && p99 >= p50 && pair.avg_ns() > 0.0) {
        bail!(
            "handoff percentiles are not sane: p50={p50} p99={p99} avg={}",
            pair.avg_ns()
        );
    }
    println!(
        "MULTIPID-HANDOFF: pair={}->{} count={} total={}ns avg={:.1}ns max={}ns p50={:.1}ns p99={:.1}ns",
        pair.producer_tgid,
        pair.consumer_tgid,
        pair.count,
        pair.total_ns,
        pair.avg_ns(),
        pair.max_ns,
        p50,
        p99
    );
    Ok(())
}

fn verify_single(db: &Path, session_id: &str, consumer: u32, producer: u32) -> Result<()> {
    let conn = open_db(db)?;
    let session = load_session(&conn, session_id)?;
    if session.pid != i64::from(consumer) {
        bail!(
            "single-PID session pid is {} (expected {consumer})",
            session.pid
        );
    }
    let targets = target_pids(&session);
    if targets != vec![i64::from(consumer)] {
        bail!("single-PID session target_pids {targets:?} != [{consumer}]");
    }
    let folded = load_folded_stacks(&conn, session_id)?;
    let (cpu_p, cpu_c, off_p, off_c) = target_totals(&folded, producer, consumer)?;
    if cpu_p != 0 || off_p != 0 {
        bail!("single-PID capture recorded producer {producer}: cpu={cpu_p} off_cpu={off_p}");
    }
    if cpu_c <= 0 || off_c <= 0 {
        bail!("single-PID capture missing consumer samples: cpu={cpu_c} off_cpu={off_c}");
    }
    println!(
        "MULTIPID-SINGLE-PID: PASS session={session_id} target_pids={targets:?} cpu={cpu_c} off_cpu={off_c}ns"
    );
    Ok(())
}

/// (cpu producer, cpu consumer, off-CPU producer, off-CPU consumer) sample
/// counts/totals, resolving each folded row's tid to its process while both
/// JVMs are still alive.
fn target_totals(
    folded: &[jprof_common::FoldedStackRow],
    producer: u32,
    consumer: u32,
) -> Result<(i64, i64, i64, i64)> {
    let mut cpu_p = 0i64;
    let mut cpu_c = 0i64;
    let mut off_p = 0i64;
    let mut off_c = 0i64;
    for row in folded {
        let Some(tgid) = tid_to_tgid(row.tid as u32) else {
            continue;
        };
        if tgid == producer {
            if row.kind == "cpu" {
                cpu_p = cpu_p.saturating_add(row.sample_count);
            } else if row.kind == "off_cpu" {
                off_p = off_p.saturating_add(row.total_ns);
            }
        } else if tgid == consumer {
            if row.kind == "cpu" {
                cpu_c = cpu_c.saturating_add(row.sample_count);
            } else if row.kind == "off_cpu" {
                off_c = off_c.saturating_add(row.total_ns);
            }
        }
    }
    Ok((cpu_p, cpu_c, off_p, off_c))
}

fn print_tid_map(folded: &[jprof_common::FoldedStackRow]) {
    let mut tids: Vec<i64> = folded.iter().map(|row| row.tid).collect();
    tids.sort_unstable();
    tids.dedup();
    let mapping: Vec<String> = tids
        .iter()
        .map(|tid| match tid_to_tgid(*tid as u32) {
            Some(tgid) => format!("{tid}->{tgid}"),
            None => format!("{tid}->?"),
        })
        .collect();
    println!("MULTIPID-TID-MAP: {}", mapping.join(","));
}

fn tid_to_tgid(tid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

fn target_pids(session: &SessionRecord) -> Vec<i64> {
    let value: Value = serde_json::from_str(&session.config_json).unwrap_or(Value::Null);
    let mut pids: Vec<i64> = value
        .get("target_pids")
        .and_then(Value::as_array)
        .map(|pids| {
            pids.iter()
                .filter_map(Value::as_u64)
                .map(|pid| pid as i64)
                .collect()
        })
        .unwrap_or_default();
    if pids.is_empty() {
        pids.push(session.pid);
    }
    pids
}

fn remove_db(path: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}
