# jprof

Unified Linux Java + eBPF profiler: JVMTI inline-aware Java stacks, kernel and
off-CPU stacks, Linux PSI, `io_uring`/block-I/O latency stitching, and
hardware/JFR signals in one SQLite session store, exposed over an MCP server.

The authoritative requirements are in [SPEC.md](SPEC.md). Phases 0-4 are
complete and verified. The live eBPF capture gates run in a root QEMU guest
because this container itself has no `CAP_BPF`/`CAP_PERFMON` (see below).

**New users:** start with [docs/USAGE.md](docs/USAGE.md) for the short setup and
MCP tool cheat sheet, then run `jprof doctor` before the first capture.
**Remote benchmark hosts:** [docs/REMOTE.md](docs/REMOTE.md) covers the portable
bundle, installing on the machine that runs the JVM, and MCP over SSH stdio.

**Operators:** [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) covers the systemd unit,
capabilities, socket permissions, SELinux/AppArmor, upgrade and uninstall.
**AI agents:** load the project skill at
[.dsh/skills/jprof/SKILL.md](.dsh/skills/jprof/SKILL.md); [AGENTS.md](AGENTS.md)
is the cross-agent entry point.

## Status

| Phase | Scope | State |
| --- | --- | --- |
| 0 | Workspace, toolchain check, env snapshot, InlineBench, `jprof env` | **Complete, gate passed** |
| 1 | JVMTI inline capture, eBPF CPU/off-CPU sampler, symbolizer, `record`/`summarize` | **Complete; gate passed in a root QEMU VM** |
| 2 | Privileged daemon, MCP server, PSI | **Complete; gate passed in a root QEMU VM** |
| 3 | `io_uring` + block latency stitching, session diff | **Complete; gate passed in a root QEMU VM** |
| 3+ | Multi-PID / process-group targeting + producer→consumer handoff latency | **Complete; gate passed in a root QEMU VM** |
| 3++ | Cache-line contention / false-sharing detection (`perf c2c`) | **Complete; TCG gate verifies graceful unavailable; bare-metal HITM path validated on this host** |
| 4 | Hardware PMU counters, futex contention, JFR sidecar, PMU-driven auto-c2c | **Complete; QEMU/KVM gates passed; real bare-metal run records IPC/branch counters, futex and JFR (LLC NULL on AMD)** |
| Ops | `jprof doctor`, bare-metal smoke harness, systemd deployment | **Complete; real host run `BAREMETAL: PASS` (0 dropped) after `setcap`; systemd packaging included** |

## Development container constraints (observed)

This workspace runs in an unprivileged container, which affects what can be
verified:

- **No capabilities at all** (`CapEff=0`, `CapBnd=0`, `no-new-privs=1`) and
  `kernel.unprivileged_bpf_disabled=2`; `sudo` is unavailable. Compiling eBPF
  works, but `BPF_PROG_LOAD`/`perf_event_open` attachment **cannot** run here.
  Direct `jprof record` stops here (`-EPERM`); the JVMTI agent, symbolizer,
  SQLite path and BPF build all run. For the live gate, use
  `scripts/phase1-vm-gate.sh` (root QEMU guest) or a host with
  `CAP_BPF`/`CAP_PERFMON`.
- **`/run` is read-only**, so the daemon's default
  `/run/jprof/daemon.sock` cannot be created in this container. The daemon
  takes `--socket`, and all tests/gates use a writable path under the
  workspace (`.toolchain/...`) or `/work` in the VM.
- The system Java is a **JRE only** (no `jvmti.h`, `javac`, or `jcmd`), and the
  image ships no Rust, C++ toolchain, `clang`, `cmake` or `bpftool`.
- `/tmp` is private to each command invocation, so persistent toolchain state
  must live under the workspace.

## Toolchain

Everything is installed unprivileged into `.toolchain/` (git-ignored) and
activated by sourcing one script:

```sh
sh scripts/bootstrap-toolchain.sh   # first time only
. scripts/env.sh
```

`scripts/env.sh` exports `JAVA_HOME` (Temurin JDK 25), `cargo`/`rustc`,
`clang`/`clang++`, `cmake`, `bpftool`, `LIBRARY_PATH`, and `JPROF_BTF`.

## Build

```sh
. scripts/env.sh
cargo check --workspace
cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release
cmake --build agent-jvmti/build --parallel
cargo build -p jprof-cli
```

`jprof-bpf`'s build script dumps `vmlinux.h` from
`/sys/kernel/btf/vmlinux` with `bpftool` (cached in `OUT_DIR`) and compiles the
placeholder CO-RE probe with `libbpf-cargo`.

## Bare-metal readiness: `jprof doctor`

`jprof doctor` answers "can this host actually run a live validation?" without
guessing. It reads real kernel/procfs/sysfs state, parses effective
capabilities from `/proc/self/status:CapEff`, performs a real
`perf_event_open` PMU probe and the existing `perf c2c` probe, runs
`io_uring_setup(2)` + `close(2)`, and checks the JVM/agent/toolchain and
socket/database paths.

```sh
jprof doctor
jprof doctor --json
jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
             --agent /usr/local/lib/jprof/libjprof_agent.so
```

The human report ends with `DOCTOR: PASS|WARN|FAIL`; `--json` emits one JSON
object with `overall`, `exit_code`, `counts`, every check, and the raw section
evidence. Exit code is `0` for PASS/WARN and `1` for FAIL. Missing PMU or
`perf c2c` is a WARN because those mechanisms are host-dependent; missing
`CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_PTRACE`, BTF, tracefs or the agent is a FAIL.
The capability/path checks describe the **current euid**, not a future systemd
service, so run `doctor` as the daemon user (or use the service unit) when
validating a deployment.

Example from the unprivileged development container (real output, shortened):

```text
[PASS] kernel.release: 7.3.6-300.fc45.x86_64
[PASS] kernel.btf: /sys/kernel/btf/vmlinux is present
[PASS] kernel.tracefs: tracefs mounted at /sys/kernel/tracing
[PASS] tracepoints.io_uring: io_uring_submit_req, io_uring_queue_async_work, io_uring_complete present
[FAIL] capabilities.required: CapEff=0x0000000000000000; missing required: CAP_BPF, CAP_PERFMON, CAP_SYS_PTRACE (root=false)
[FAIL] sysctl.unprivileged_bpf_disabled: =2 and the caller has no CAP_BPF; BPF_PROG_LOAD will fail
[PASS] cpu.vendor: vendor=amd model=AMD Ryzen 3 4300U ... virtualization=none
[PASS] cpu.pmu: available=true ipc=Some(0.222)
[PASS] cpu.c2c: available=true events=Some("ibs_op//")
[PASS] jvm.java: ... -> openjdk version "25.0.5.1" ...
[PASS] jvm.agent: agent /.../agent-jvmti/build/libjprof_agent.so
[PASS] io_uring.setup: io_uring_setup(entries=2) returned a ring fd and close(2) succeeded
DOCTOR: FAIL
```

On that host the PMU and c2c probes are real, but BPF program loading is
blocked by the container's empty capability set; the doctor reports exactly
that instead of pretending the host is ready.

The end-to-end counterpart is [`scripts/baremetal-check.sh`](scripts/baremetal-check.sh):

```sh
bash scripts/baremetal-check.sh
cat baremetal-report/baremetal-summary.txt
# last line: BAREMETAL: PASS|WARN|FAIL
```

It builds the release CLI/agent, runs `doctor`, starts a real daemon on a
writable socket/DB under `baremetal-report/`, compiles and launches
`bench-java/InlineBench.java` with the required JVMTI flags, captures ~5 s
with CPU/off-CPU/futex/JFR/PMU enabled through the real CLI, runs a bounded
`perf c2c` capture, and writes `baremetal-summary.json` plus a human summary
(overview, top stacks, PMU/c2c status with reasons, dropped events). Expected
PMU/c2c unavailability is WARN, not FAIL; a failed capture is FAIL with the
exact stderr in `capture.err`.

A real privileged host run (Fedora 45, kernel `7.3.6-300.fc45.x86_64`,
AMD Ryzen 3 4300U) produced:

```text
status: PASS
doctor: WARN rc=0 (pass=21 warn=1 fail=0)
daemon: rc=0 mcp_rc=0 tools=17
capture: ok=True session=d74a57e7-... duration=5s
overview: cpu_samples=2209 off_cpu_waits=23082 futex_waits=243 dropped_events=0
pmu: available=True ipc=1.845 cycles=8474068927 instructions=15635049218
c2c: available=True events=ibs_op// hotspots=4
jfr: enabled=True available=True execution_sample_events=140
warnings: <none>
BAREMETAL: PASS
```

The run used `sudo setcap cap_bpf,cap_perfmon,cap_sys_ptrace+ep
target/release/jprof`, not root.  `llc_misses` stayed `NULL` for the AMD
reason above; that is recorded in `doctor.txt` and is a WARN, not fabricated
data.

For a different benchmark host, [`scripts/build-portable.sh`](scripts/build-portable.sh)
rebuilds the same source in Debian bookworm (GLIBC 2.34 floor) and
[`scripts/package-release.sh`](scripts/package-release.sh) produces the
portable bundle.  The portable binary was also smoke-tested here with a real
capture (`ipc=2.041`, `dropped_events=0`).

Deployment is packaged under [`packaging/`](packaging/) and
[`scripts/install-systemd.sh`](scripts/install-systemd.sh); see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Phase 2: daemon + MCP

The daemon owns BPF attachments and the SQLite store; the MCP server is a thin
unprivileged stdio translator.

```sh
. scripts/env.sh
# Privileged side (root/CAP_BPF+CAP_PERFMON for real captures):
jprof daemon --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
             --socket-group jprof --socket-mode 0660

# Unprivileged side (MCP client over stdin/stdout):
jprof mcp --socket /run/jprof/daemon.sock
```

The daemon creates the socket's parent directory, applies `--socket-mode`
(default `0660`), and optionally `--socket-group` (group name or numeric GID)
so unprivileged MCP clients in that group can connect. The group change needs
privilege to `chown`; the systemd unit runs as `jprof:jprof`, where it is a
no-op, and manual daemons can pass their own group. It removes a stale socket
on startup and refuses to start if another daemon is live on the same path.
The daemon's DB connection is serialized behind a mutex; `query_sql` opens its
own `SQLITE_OPEN_READ_ONLY` connection.

MCP tools implemented (SPEC.md §4.5 tools 1–7 plus the direct session-data extensions):

| Tool | Notes |
| --- | --- |
| `configure_probes` | Accepts `pid` (single, backward compatible), `pids` (set), and/or `pgid` (expanded from `/proc/*/stat` at configure time); deduplicated and limited to 16 live PIDs. Validates `sample_hz` 1..=1999, ≤1024 tids, `uring_min_latency_us >= 1`. `enable_uring`/`enable_block_io` are real Phase 3 switches and are honoured by the next `capture_window`. |
| `capture_window` | 1..=60 s. With `pid`, captures only that process (pre-multi-PID behaviour); without `pid`, uses the most recently configured target set. Runs the CPU/off-CPU/handoff collector, polls PSI at 1 Hz, symbolizes each process with its own JVMTI log, and persists `sessions`/`env_snapshot`/`methods`/`folded_stacks`/`handoff_latency`/`psi_samples`. Optional JFR sidecar (`enable_jfr`, `jfr_methods`, `jfr_events`, `jfr_pairs`) stores standard channels, generic custom-event aggregates and configurable start/end residence. Returns `session_id`, `duration_ms`, `target_pids`, `handoff_count`, `dropped_events`. |
| `get_overview` | Target PID set, CPU samples, off-CPU ms, top 5 threads by CPU/off-CPU, PSI stall deltas and max avg10, real `io_uring` p50/p95/p99/max from the log2 histogram plus io-wq fallbacks and page-cache/block counters, full-DB `io_uring.outlier_stacks` (resolved/unknown counts and top 10 Java frames) and `block_stitch`, top producer→consumer handoff pairs (count/total/avg/max/p50/p99), futex lock sites, PMU counters/IPC, JFR GC/safepoint plus `jfr.execution_samples`, `jfr.allocation_samples`, `jfr.monitor_enter` and `jfr.virtual_thread_pinned`, `dropped_events`. |
| `get_folded_stacks` | `kind` (`cpu`/`off_cpu`/`syscall`/`futex`), optional `thread_filter` (tid or name substring), `frame_prefix`, `min_pct` (default 0.5). Lines retain stored `[inlined]` and `file:line` annotations; response includes total samples and `pruned_pct`. |
| `query_sql` | One read-only `SELECT`/`WITH`/table-valued `PRAGMA`; writes/DDL and multi-statement SQL are rejected before execution; 200-row cap and 2 s progress-handler timeout. |
| `get_uring_outliers` | Paged slowest latency-gated `io_uring` completions (`limit` 1..=2000 default 200, optional `offset`, `next_offset`) with opcode, latency, io-wq flag, stitched block latency (`null` when unstitched, never zero), `user_data`, `res`, the symbolized submission stack, plus the full-DB `stack_aggregate` and `block_stitch`. |
| `diff_sessions` | Baseline vs candidate KPI deltas (CPU, off-CPU, uring p50/p99, io-wq fallbacks, IPC) and top positive/negative differential folded stacks (percentage-share based). Additive blocks compare futex waits/time, handoff latency (all/cross-process), syscall count/total/p50/p99/max per configured preset, per-thread PMU cycles/instructions/IPC, JFR custom-event counts, custom-pair residence, c2c HITM plus resolved mapping summaries, and repeated-c2c rates/consistency transitions; missing channels are `null`. |
| `list_sessions` | Bounded page of persisted sessions (newest first; `limit` 1..=200 default 50, `offset`, optional case-insensitive `label` substring). Each row has id/pid/label/start/end/wall/duration/`dropped_events`, `config_json` target pids, per-kind folded-stack row+sample totals, and PMU/JFR/c2c/CPU-accounting presence (`pmu_present`, `jfr_present`, `c2c_present`, `cpu_accounting_present`/`cpu_accounting_threads`) with availability when recorded. |
| `get_session_details` | One comprehensive bounded document: session row, `config_json`, `env_snapshot`, per-kind folded totals, recent PSI samples+summary, PMU row/availability, per-thread CPU-accounting summary (totals + top 10 threads), JFR summary incl. `execution_samples.top_methods`/`top_stacks`, top handoffs, io_uring histogram summary + full-DB outlier stack aggregate + block-stitch diagnostics, c2c availability/top hotspots, and the method count (not the method list). Embedded caps are echoed in `limits`. |
| `get_pmu` | Persisted PMU aggregate counters/IPC plus real per-thread `threads`/`top_threads`, `available` and a concrete `reason`; unavailable counters stay explicit `null`. |
| `get_jfr` | Persisted JFR summary: GC/safepoint totals, JEP 520 method timing, heap memory/GC summary and old-object leak suspects, execution samples top methods/stacks, allocation samples by class/stack/thread, monitor contention by monitor/stack/thread, virtual-thread pinning by reason/operation/carrier/stack, generic `custom_events` aggregates for `jfr_events`, configurable `custom_pairs` residence for `jfr_pairs`, bounded per-group `custom_series` for numeric event fields, or `available:false` per channel with the exact reason. |
| `get_handoffs` | Top producer→consumer handoff pairs (`limit` 1..=1000 default 50) with count/total/avg/max/p50/p99, plus session-wide pair/count/latency totals. |
| `get_syscalls` | Built-in syscall profile: per-syscall count, total/avg/p50/p99/max latency, orphan ends, overwrites, dropped events, up to three slow outliers, and per-thread slices (top 8 tids by total, with tgid/name/count/avg/max; `threads_truncated` and `thread_rows_dropped` report bounds); backed by thread-scoped `syscall_<name>` custom-probe pairs. |
| `get_cpu_accounting` | Per-thread OS CPU accounting: window deltas of `utime`/`stime` from `/proc/<tid>/stat` and voluntary/involuntary context switches from `/proc/<tid>/status` (paged, default 100, max 2000), plus session totals, per-process aggregates and the capture metadata (`threads_new`/`threads_exited`/`rows_truncated`). Only threads present in both snapshots are listed; null switches mean the status file was unreadable. |
| `get_psi` | Most recent PSI samples (`resource` all/cpu/memory/io, `limit` 1..=2000 default 500) plus per-resource summary; empty sessions return `count:0`, not an error. |
| `get_methods` | Paged method definitions (`prefix` matches class, method or `Class::method`; `limit` 1..=2000 default 500; `offset`), with `total_methods` and `next_offset`. |
| `get_outlier_stacks` | Aggregated top Java frames over every persisted io_uring outlier stack (`limit` 1..=1000 default 50), with resolved/unknown counts and per-source/block-latency counts; no raw rows. |

All persisted session data (sessions, `env_snapshot`, folded stacks, PSI, PMU,
JFR, handoffs, io_uring histograms/outliers, c2c hotspots and methods) is now
directly MCP-visible through these typed tools; `get_overview` stays the compact
KPI view. All read-side tools are session-scoped, read-only and bounded, and
report explicit `null`/reason values when a data set is absent. `query_sql`
remains the raw escape hatch (same read-only guard, 200-row/2 s cap).

```json
// list_sessions(limit=20, label="phase4")
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_sessions","arguments":{"limit":20,"label":"phase4"}}}

// get_session_details -> one document; page full tables with the granular tools
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_session_details","arguments":{"session_id":"<id>"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_psi","arguments":{"session_id":"<id>","resource":"cpu","limit":100}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_methods","arguments":{"session_id":"<id>","prefix":"pkg.","limit":100,"offset":0}}}
```

Example `get_methods` response shape:

```json
{"session_id":"<id>","prefix":"pkg.","limit":100,"offset":0,"count":2,
 "total_methods":2,"next_offset":null,"methods":[
   {"method_id":1,"class_name":"pkg.A","method_name":"run","signature":"()V","source_file":"A.java"}]}
```

### Multi-PID targeting and producer → consumer handoff latency

One capture window can target up to **16 processes** and records them on the
same `CLOCK_MONOTONIC` timeline, which is required to analyze both sides of an
IPC channel:

```sh
# CLI: repeated --pid, comma-separated --pids, and/or --pgid
jprof record --pid <producer> --pid <consumer> --duration 5 --db /tmp/jprof.db
jprof record --pids 1234,5678 --duration 5 --db /tmp/jprof.db
jprof record --pgid 4242 --duration 5 --db /tmp/jprof.db
jprof summarize --db /tmp/jprof.db --session <id>   # prints target_pids + [handoffs]
```

The MCP `configure_probes` tool accepts the same three forms (`pid`, `pids`,
`pgid`); `capture_window` with no `pid` uses the configured set. `sessions.pid`
stores the primary (first) pid and `sessions.config_json.target_pids` stores the
full set. Process groups are expanded to concrete PIDs once at configure time;
at most 16 targets are allowed and duplicates are removed.

Target filtering lives in `crates/jprof-bpf/src/bpf/config.h` and
`sampler.bpf.c`/`uring.bpf.c`:

* `target_tgids` is a `BPF_MAP_TYPE_HASH` keyed by tgid (`u8` value, 16
  entries). `struct jprof_config` no longer contains a single `target_tgid`;
  it carries `target_count` so the programs reject everything cheaply when no
  target is configured.
* `jprof_sample_key` is still 16 bytes: `(tid, tgid, user_stack_id,
  kern_stack_id)`. CPU and off-CPU samples therefore carry the owning process,
  and symbolization uses a per-tgid `Symbolizer` (a missing
  `/tmp/jprof-<tgid>.jitbin` is allowed for non-JVM targets and falls back to
  native blazesym; an existing corrupt log is still an error).
* `sched:wakeup` records `(waker tgid/tid, bpf_ktime_get_ns())` keyed by wakee
  tid, but only when the waker tgid is a target and the wakee belongs to a
  target. The owning tgid is resolved through a `tid_to_tgid` map that
  userspace pre-populates from `/proc/<tgid>/task` and the BPF programs refresh
  on observed samples. On the matching `sched:switch` the program computes
  `handoff_ns = now - wakeup_ts` and aggregates count/total/max plus a
  `log2(ns)` histogram keyed by `(producer_tgid, consumer_tid)`.
* Handoff measurements are bounded and explicitly accounted for: overwritten
  wakeups are counted in the handoff diagnostics, while map-full/update
  failures also increment `dropped_events` (printed as `handoff_probe:` by
  `jprof record`). Handoff uses the same `sched_wakeup`/`sched_switch`
  attachments as off-CPU tracking, so it is active while off-CPU tracking is
  enabled (the default; `--no-offcpu` disables both).

`handoff_latency` schema (created by `init_schema`, so existing databases pick
it up):

```sql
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
```

Percentiles come from the persisted `log2(ns)` histogram (bucket `i` covers
`[2^i, 2^(i+1))` ns; linear interpolation inside the bucket); `max_ns` is
exact. The consumer tid is resolved to its owning tgid from
`/proc/<tid>/status` at window drain. **Limitation:** if the consumer task exits
before the drain, the row falls back to `consumer_tgid = consumer_tid`, so a
cross-process pair can only be attributed by tid in that race. Keeping
targets alive through the capture end (as `scripts/multipid-vm-gate.sh` does)
avoids it. A wakee worker thread is only tracked if it was in the target's
`/proc/<tgid>/task` set when probes were configured (or if it was observed
running); the JVM's Java `main` is often such a non-leader thread.

Run it with:

```sh
bash scripts/multipid-vm-gate.sh
# MULTIPID-GATE: PASS (root VM)
```

The multi-PID gate (`scripts/multipid-vm-gate.sh`, guest script
`scripts/multipid-guest.sh`) launches `bench-java/IpcBench.java` producer and
consumer JVMs on a FIFO with the required `-XX` flags and `-agentpath`, runs
`jprof record --pid A --pid B`, and asserts both processes have CPU/off-CPU
samples in one session, a positive `handoff_latency` pair with sane
p50/p99/max, and that a single-PID control capture still records only the
requested process.

Phase 3 adds the io_uring/block latency pipeline:

* `crates/jprof-bpf/src/bpf/uring.bpf.c` attaches
  `io_uring:{io_uring_submit_req,io_uring_queue_async_work,io_uring_complete}`
  and `block:{block_rq_issue,block_rq_complete}` only when the runtime config
  enables them. In-flight requests are keyed by the kernel request pointer and
  deleted on completion; submission timestamp/opcode/`user_data`/tid/user stack
  and the io-wq flag are recorded there.
* Every tracked completion updates the in-kernel log2 histogram
  `(opcode, bucket_us, async_worker_count)`. A completion is written to the
  ring buffer only when `latency_ns >= uring_min_latency_us * 1000`. Fast
  page-cache workloads therefore contribute a handful of histogram rows
  instead of one SQLite row per operation.
* `bucket_us` is the smallest power of two `>= latency_us` (bucket 1 is
  `[0,1]` us). Percentiles interpolate linearly inside the bucket using
  `rank = pct/100*total`; `max_us` is the highest populated bucket's upper
  bound. This is documented in `crates/jprof-common/src/uring.rs` and repeated
  in `get_overview`.
* Map-full and ring-buffer-reserve failures increment `dropped_events`; missing
  submission stacks are tracked separately in `stack_failures` (the uring
  counter is returned as `uring_stack_failures` and in `config_json`).
* Page-cache vs block-I/O counters live in
  `sessions.config_json.io_uring_summary` (the SPEC schema has no counter
  columns or summary table; this is documented rather than silently adding
  columns). `block_rq_issue/complete` expose `(dev, sector, ...)` but no
  request pointer, so block latency is attributed to an io_uring request when
  the block I/O is issued inline by the submitting task. Block I/O issued from
  an io-wq worker is still aggregated globally but is not attributed to a
  specific `io_kiocb`; `block_latency_ns` stays null on those outliers.
* `bench-java/IoBench.java` uses Java 25 FFM to call
  `bench-java/io_uring_bench.c` (built as `libjprof_iobench.so`). The harness
  drives raw io_uring SQ/CQ rings: fast mode does buffered page-cache reads,
  slow mode does 1 MiB `O_DIRECT` reads plus periodic `fsync`. Keeping the
  workload in a Java process means the normal JVMTI agent, pid filtering and
  submission-stack symbolization all apply.

A client disconnecting mid-capture sets a cancellation flag; the collector
wakes within ~100 ms, drops BPF links/perf fds, and the daemon persists the
samples collected so far as a partial session, logs the detach, and stays
usable for the next client. A second capture while one is running is rejected.


## Cache-line contention / false sharing (`perf c2c`)

For shared-memory ring buffers, lock-free queues and multi-core DPDK/AF_XDP
pipelines, a cacheline that two cores keep invalidating is a silent throughput
killer.  The hardware signature is a load that hits a modified line in another
core's cache: **local HITM** (same socket) or **remote HITM** (cross-socket).
`jprof c2c` wraps the same mechanism as `perf c2c` in a bounded capture and
persists the hotspots next to the rest of the session data.

```sh
# One process (or repeat --pid for both halves of a ring/IPC pipeline):
jprof c2c --pid 1234 --duration 3 --db /tmp/jprof.db
jprof c2c --pid <producer> --pid <consumer> --duration 3 --db /tmp/jprof.db
jprof c2c --pgid 4242 --duration 5 --db /tmp/jprof.db

# Attach to an already-recorded session instead of creating a c2c-only one:
jprof c2c --session <session-id> --pid 1234 --duration 3 --db /tmp/jprof.db

# Machine-readable:
jprof c2c --pid 1234 --duration 3 --db /tmp/jprof.db --json

# Repeat five 2 s windows to measure run-to-run variation (HITM/s + consistency):
jprof c2c --pid <producer> --pid <consumer> --duration 2 --repeat 5 \
  --db /tmp/jprof.db --json
```

MCP exposes the same two operations:

* `capture_c2c(session_id?, pid?, pids?, pgid?, duration_sec?: 1..=10,
  default 3, repeat?: 1..=5, default 1)` — bounded `perf c2c record` +
  `perf c2c report`; attaches to `session_id` when given, otherwise creates a
  c2c-only session.
* `get_c2c_hotspots(session_id, limit?: 1..=200, default 20)`
  — returns `cacheline`, `pid`, `tid`, `symbol`, `module`, `code_addr`,
  `java_method`, `local_hitm`, `remote_hitm`, `loads`, `stores`, `source`,
  `mapping`, `mapping_offset`, plus the stored
  `available`/`reason`/`vendor`/`virtualization` and `java_methods_mapped`.

`get_overview` gains a `c2c` block with the availability/reason and the top five
hotspots.

### Repeated runs and statistical strength

A single 1–10 s c2c window sees only a few dozen HITMs even on a truly false-
sharing line, so a raw count is directional, not an attribution. `--repeat N`
(`repeat` over MCP) runs the bounded capture N times and reports, in `repeat`:

* `per_run[]` — each run's `sampling_sec` (requested window), `wall_sec`
  (measured, including `perf` startup), `local_hitm`, `remote_hitm`,
  `total_hitm` and `hitm_per_sec`, so a run that saw nothing cannot hide behind
  a total;
* `totals` — summed HITM/loads/stores and the aggregate `hitm_per_sec` over
  the sampling seconds (`captured_sec`, i.e. `completed x duration_sec`), not
  over wall time;
* `run_rate_stats` — `min_per_sec` / `median_per_sec` / `max_per_sec` across
  runs, the run-to-run spread;
* `groups[]` — per-mapping HITM and `hitm_per_sec` with `runs_present`,
  `presence` and `consistent`. A group is `consistent` only when it carried at
  least one HITM in **at least half** of the completed runs and in **at least
  two** runs, so a single-window capture never claims consistency.

Persisted hotspot rows are **summed** across runs (same cacheline/pid/tid/
`code_addr`/mapping identity), so ranking is preserved; per-site `loads`/
`stores` stay `null` if any contributing run lacked them. A block is written
only when `--repeat` is greater than 1; `repeat: null` means the capture was a
single window. It is stored in `config_json.c2c.repeat` and returned by
`get_c2c_hotspots`/`get_overview`.
`jprof diff` / `diff_sessions` then compares the two sessions' `repeat` blocks
(see the `c2c.repeat` diff block below), so an A/B claim is
`stopped` + `comparable`, not just a lower raw count.

```text
c2c: repeat 5/5 runs: hitm_per_sec total=4.820 median=4.610 range=3.900..5.700 (4 run(s) with HITM)
c2c: consistent groups (recurred in >= half of runs):
  mapping="/dev/shm/ipcring.ring" kind="shared_memory" hitm_per_sec=4.610 presence=4/5
```

At annotation time jprof resolves each hotspot's data address against
`/proc/<pid>/maps` and records the containing mapping and file offset.  A ring
cacheline becomes, for example, `/dev/shm/ipcring.ring` + `0x180`; that is
best-effort and is `null` when the process is gone or the address is outside
every user mapping.  It does not change the HITM counts.

### Bounds and cleanup

* `duration_sec` is capped at **10 s** (default 3 s). `perf c2c` has high
  sampling overhead; longer windows are intentionally rejected rather than
  silently clamped.
* `perf c2c record` is stopped by a bounded `sleep` workload, not by an
  unbounded kill; a hard timeout then sends `SIGKILL` to the whole process
  group, and the private temp directory is removed on success and failure.
* `perf c2c report` is capped at 30 s and at most 2000 hotspot rows are
  persisted (largest combined HITM first).
* `repeat` is capped at **5** runs, so the worst case is `5 x 10 s` of
  high-overhead sampling plus report parsing; `repeat` and `duration_sec` are
  validated independently and rejected, never silently clamped.
* The capture runs only against concrete `-p pid[,pid]` targets; `pgid` is
  expanded once at capture time (max 16 targets).

### Never fake HITM / PMU data

The availability probe checks, in order:

1. an executable `perf` binary (`JPROF_PERF`, then `$PATH`);
2. `perf c2c record -e list` (c2c + memory event support);
3. CPU vendor from `/proc/cpuinfo` (`GenuineIntel` → Intel PEBS,
   `AuthenticAMD` → AMD IBS, Arm → SPE);
4. virtualisation via `systemd-detect-virt` and the `hypervisor` CPU flag;
5. `kernel.perf_event_paranoid`;
6. a tiny bounded `perf c2c record -- true` + `perf c2c report --stats`
   probe that decodes the sample data source.

`C2cAvailability` is `{ available, reason, vendor, virtualization, perf_path,
perf_event_paranoid, events, probe_* }`.  If the mechanism is absent, the
result is `available:false` with the concrete `perf` diagnostic / decoded-zero
load reason; **no rows and no zero-filled HITM counters are written**.  The
reason and availability are stored in `sessions.config_json.c2c` and returned by
both `capture_c2c` and `get_c2c_hotspots`.

### Vendor / environment trade-offs

* **Intel:** requires PEBS `mem-loads`/`mem-stores` (and LBR/llc events on some
  generations).  HITM attribution is precise but only on bare metal with the
  events exposed; many locked-down/cloud kernels hide them.
* **AMD:** uses IBS op sampling.  The installed `perf-c2c(1)` documents that
  `perf c2c` is **not supported on Zen3**; other families may still report no
  data source.  This host is `AuthenticAMD` with `ibs_op//` and produced real
  HITM evidence (see below).
* **Arm:** uses SPE with `load_filter`/`store_filter`; requires a capable PMU
  and kernel.
* **VMs / cloud:** QEMU TCG and most virtualized guests expose no usable
  PEBS/IBS/SPE memory-sampling event.  The gate therefore treats
  `available:false` plus a concrete reason as the correct outcome, not a
  failure.  `perf_event_paranoid` and missing `CAP_PERFMON` cause the same
  graceful path.

### Auto-trigger in `capture_window`

`capture_window(auto_c2c=true, c2c_duration_sec=3, c2c_ipc_max=1.0,
c2c_llc_misses_per_instruction_min=0.02)` runs a short c2c capture **after** the
window only when all of these hold:

1. a Phase 4 `pmu_windows` row exists for the session (hardware PMU collection);
2. `IPC < c2c_ipc_max` (default `1.0`);
3. `LLC misses / instructions > c2c_llc_misses_per_instruction_min`
   (default `0.02`).

Phase 4 now populates `pmu_windows` with real `perf_event_open` counters.  The
decision is still data-driven: if the session has no usable PMU row (TCG/VM,
missing `CAP_PERFMON`, unsupported event), auto mode does **not** run
`perf c2c`; it returns
`c2c_auto: { enabled:true, triggered:false, reason:"PMU counters are unavailable
... pmu_windows ... <exact perf_event_open reason>" }` and stores the same
reason in `config_json.c2c` (with `available:null`).  If the counters are real
and both thresholds cross, the daemon runs the bounded `perf c2c` capture and
attaches hotspots with `trigger:"auto"`; if `perf c2c` itself is unavailable it
still reports that exact reason instead of fabricating HITM rows.  A session
without a `pmu_windows` row (for example an `env`-only or `c2c`-only session)
never triggers.

## Declarative custom probes (post-Phase 4 extension)

The built-in probe set is extended by `crates/jprof-common/src/custom_probe.rs`,
`crates/jprof-bpf/src/bpf/custom.bpf.c`, and
`crates/jprof-bpf/src/custom_collector.rs`.  An AI/client supplies a JSON
`CustomProbeSpec`; jprof owns the BPF.

- **Kinds:** `uprobe`, `uretprobe`, `kprobe`, `kretprobe`, typed `tracepoint`,
  `raw_tracepoint`, and `usdt`.
- **Runtime:** fixed generic BPF programs are attached with a per-probe BPF
  cookie (probe id + 1); the cookie selects a `jprof_custom_probe_cfg` entry.
  No BPF compiler is needed on the benchmark host.
- **Arguments:** x86_64 `PT_REGS_PARM1..6` / `PT_REGS_RC`; typed tracepoint
  field offsets parsed from tracefs `format`; raw tracepoint args read by index
  through `bpf_probe_read_kernel`; USDT args through libbpf `bpf_usdt_arg`.
- **Aggregation:** per-probe `(probe_id, tgid, tid, user_stack, kernel_stack)`
  counts, a log2 argument histogram with exact count/sum, and up to 16
  start/end latency pairs.  Pair starts live in an 8192-entry hash map; orphan
  ends, overwrites and map/ring failures have separate counters.
- **Outliers:** start/end pairs above `threshold_ns` are ring-buffered with both
  stack ids and symbolized at their own timestamps; userspace keeps at most
  5000.
- **Raw tracepoint caveat:** raw-tracepoint links do not reliably carry a BPF
  cookie, and the verifier checks the max context offset against the
  tracepoint's argument count.  jprof therefore supports one raw tracepoint
  per capture and reads its args via the helper; use typed tracepoints for
  additional events.
- **Storage/MCP:** `custom_probes`, `custom_probe_stacks`,
  `custom_probe_arg_histograms`, `custom_probe_latency`,
  `custom_probe_pair_threads` and `custom_probe_outliers` tables; five MCP
  query tools plus a `custom_probes` array on `configure_probes`.
- **Per-thread slices:** every matched pair also accumulates into a bounded
  `<pair_id, tid>` hash (8192 entries).  The pair is charged to the thread that
  completed it; a full map drops new combinations and reports
  `pair_thread_dropped` in `sessions.config_json.custom_probes` rather than
  overwriting another thread's counters.  Persisted rows resolve tgid/name
  while the target is alive; an exited thread keeps its tid and a `NULL` tgid.
- **Live gate:** `scripts/custom-probe-gate.sh` boots a root QEMU guest and
  verifies a real uprobe latency pair, argument histogram, kprobe, kretprobe,
  uretprobe, typed tracepoint, raw tracepoint, JDK `hotspot:gc__begin` USDT
  probe, and MCP configure/capture/query.  Last observed:
  `CUSTOM-PROBE-GATE: PASS`, with 8 probes and thousands of pair completions.

## External series / generic collectors (`jprof sample`)

Workload-specific signals (ring occupancy, a queue depth exported by a stats
file, a counter in `/dev/shm`) do not belong in the daemon as domain code.  The
collector path instead lets any process sample `u64` counters and push them
into a live session as named series.  The core stores and aggregates values and
never interprets the names, so a ring and a NIC counter share one shape.

The "plugin" is a **layout file**, not a binary: the sampler is generic, and a
new workload is a new `counters`/`derived` list.

```json
{
  "source": "spsc-ring",
  "path": "/dev/shm/ipcring.ring",
  "sample_ms": 5,
  "group": "ring-0",
  "counters": [
    {"name": "tail", "offset": 128},
    {"name": "head", "offset": 136}
  ],
  "derived": [
    {"name": "occupancy", "a": "tail", "b": "head", "modulus": 65536}
  ]
}
```

```sh
# while the target JVM (and a capture session) is live:
jprof sample --spec examples/spsc-ring.json --session <session-id> \
  --socket /run/jprof/daemon.sock --duration 10 --interval-ms 5
```

* Each counter is a **little-endian `u64`** read with `pread` at `offset`; the
  sampler needs only read access to the file and the daemon socket group.  No
  mmap, no `unsafe`, no BPF, no `CAP_*` beyond the socket permission.
* `derived` is `(a - b) mod modulus` (free-running SPSC indices; the modulus is
  the ring capacity).  At most 32 counters and 32 derived series.
* `sample_ms` (or `--interval-ms`) is the cadence.  The sampler resynchronises
  instead of spinning when a tick is missed; it never fabricates a sample for a
  skipped tick.
* Every offset is validated against the file length before sampling starts, and
  a later short read aborts with an error.  A missing value is never a zero.
* `group` (optional) is stored with every sample so several rings/ports can
  share a series name.

Read it back with `get_series`:

```json
{
  "session_id": "...",
  "available": true,
  "row_count": 600,
  "names_truncated": false,
  "series": [
    {
      "name": "occupancy",
      "samples": 200,
      "groups_total": 1,
      "groups_truncated": false,
      "groups": [
        {
          "group": "ring-0",
          "samples": 200,
          "min": 41.0, "p50": 486.0, "p95": 861.0, "p99": 889.0,
          "max": 889.0, "mean": 486.7, "last": 889.0,
          "first_ts_ns": 123, "last_ts_ns": 456,
          "buckets": {"bucket_ms": 100, "coalesced": false, "buckets": [ ... ]}
        }
      ]
    }
  ]
}
```

`last` is the newest raw sample (not an interpolation).  `p50`/`p95`/`p99` use
the nearest-rank definition over the stored raw samples (`ceil(p*n)-1`), so
they are exact order statistics, not interpolated estimates.  `bucket_ms` is
optional; buckets are sparse and coalesce by doubling when a group would exceed
256, and the final width is echoed.  Names (100), groups (16) and buckets (256)
are capped with `*_truncated` flags.  A session with no collector samples
returns `available=false` with a reason — never an empty success.

The CLI reads the same data without MCP:

```sh
jprof series --db /tmp/jprof.db --session <id> [--name occupancy] \
  [--bucket-ms 100] [--limit 20] [--json]
```

```text
series: session=... rows=600 series=1
  occupancy samples=200
    group=ring-0 samples=200 min=41.000 p50=486.000 p95=861.000 p99=889.000 max=889.000 mean=486.700 last=889.000
    buckets=21 bucket_ms=100 coalesced=false
```

Ingest is daemon-only (`ingest_series`) and bounded: at most 4096 samples per
call, 64 distinct names per session and 500,000 rows per session; the oldest
rows are evicted first and the evicted count is returned.

This is sampling, not per-message tracing: a fast ring (tens of millions of
messages per second) turns over between polls, so use it for occupancy,
head/tail distance, wrap counts and coarse backpressure, and use JFR pairs or
app-side histograms for per-message residence.

## Phase 4: hardware PMU, futex contention, JFR

Phase 4 adds three independent observability channels.  None of them is allowed
to invent a value: when a channel is unavailable, the session records a
structured reason and SQL `NULL`s instead of placeholder numbers.

### Hardware PMU counters (`pmu_windows`)

At the start of every `capture_window` / `jprof record`, `perf_event_open(2)`
opens four counting events for every thread of every target process:

| Column | Event |
| --- | --- |
| `cycles` | `PERF_TYPE_HARDWARE` / `PERF_COUNT_HW_CPU_CYCLES` |
| `instructions` | `PERF_TYPE_HARDWARE` / `PERF_COUNT_HW_INSTRUCTIONS` |
| `llc_misses` | `PERF_TYPE_HW_CACHE` `LLC-load-misses` (`LL|READ|MISS`) |
| `branch_misses` | `PERF_TYPE_HARDWARE` / `PERF_COUNT_HW_BRANCH_MISSES` |

**AMD note (verified on this host):** Zen does not expose per-thread
`LLC-load-misses` through `PERF_TYPE_HW_CACHE`; `perf_event_open` returns
`ENOENT` for that event.  The `l3_misses` event that does exist is an
`amd_l3`/CCX-wide uncore event that only counts system-wide, so it cannot be
attributed to one target PID.  jprof therefore stores `llc_misses = NULL`
(never zero) while `cycles`, `instructions`, `ipc` and `branch_misses` remain
real, and auto-c2c skips with a reason that distinguishes “PMU available but
LLC missing” from “PMU unavailable”.  Use `jprof c2c` for cache-line
contention on AMD; its IBS path worked on this host.

Linux has no tgid filter for hardware events, so the collector enumerates
`/proc/<tgid>/task` and sums per-thread counters (one `pmu_windows` row per
session; multi-PID sessions store the aggregate target set).  `read_format`
includes `TOTAL_TIME_ENABLED|TOTAL_TIME_RUNNING`, and multiplexed counts are
scaled by `enabled/running` exactly as `perf stat` does.  IPC is computed only
from two real non-zero reads (`instructions / cycles`).

The individual per-thread values are retained in
`sessions.config_json.pmu.threads` and surfaced as `get_pmu.threads` and a
`get_pmu.top_threads` array sorted by cycles.  The `pmu_windows` row remains the
aggregate; per-thread data is JSON because the schema has no tid column.  This
lets an IPC analysis compare the producer and consumer directly.  When the PMU
is unavailable, `threads` is empty and `top_threads` is empty/null; no per-thread
zero is fabricated.

Graceful fallback is explicit.  If an event cannot be opened, is never
scheduled, or every opened event reads zero (QEMU TCG exposes no working
hardware PMU), the counters are stored as `NULL`, `ipc` is `NULL`, and
`sessions.config_json.pmu` contains `{pmu_available:false, reason, vendor,
virtualization, perf_event_paranoid, counter_status, ...}`.  The gate asserts
this exact TCG outcome.  `get_overview` returns:

```json
"pmu": {
  "implemented": true,
  "available": false,
  "reason": "hardware PMU counters unavailable: ... perf_event_open(...): No such file or directory ...",
  "ipc": null,
  "cycles": null,
  "instructions": null,
  "llc_misses": null,
  "branch_misses": null,
  "counter_status": { "cycles": {"available": false, "reason": "..."}, ... }
}
```

On bare metal with `CAP_PERFMON` (or `perf_event_paranoid <= 1`), the same block
returns the four counters, `llc_misses_per_instruction`, and real IPC.

### Futex contention (`folded_stacks.kind = 'futex'`)

`crates/jprof-bpf/src/bpf/locks.bpf.c` attaches
`syscalls:sys_enter_futex` and `syscalls:sys_exit_futex` (the tracepoint
formats were inspected on disk: `uaddr, op, val, utime, uaddr2, val3` and
`ret`).  It records only `FUTEX_WAIT` (`op & 0x7f == 0`) and
`FUTEX_WAIT_BITSET` (`op & 0x7f == 9`) for target tgids/tids.  A sample is
counted only when the syscall actually waited: return `0` (woken) or
`-ETIMEDOUT` (timed wait expired); `EAGAIN`, `EINTR`, etc. are diagnostics.
The entry timestamp and both `bpf_get_stackid` stacks are stored per tid;
exit computes the duration and aggregates count/total/max/timeouts per
`(tid, tgid, user_stack, kernel_stack)`.  Map-full increments
`dropped_events`; stack-capture failures are reported separately.

Userspace symbolizes the user stack with the target's timestamped JVMTI log
(using the most recent wait timestamp, so code compiled during the window still
resolves) and writes `folded_stacks` rows with `kind='futex'`.  `summarize`
prints the `[futex]` section; `get_overview` returns `count`, `total_ns`,
`top_threads`, and the top **lock sites** (ranked by wait count first, then
wait time, so an application lock is not hidden by a few long JVM service
waits).  `get_folded_stacks(kind="futex")` works like every other kind.

Futex tracking is **on by default** for `record` and `capture_window`; disable
it with `--no-futex` or `enable_futex:false`.  The probe counters
(`entries`, `completions`, `skipped_returns`, `missing_starts`,
`inflight_leftover`, `dropped_events`, stack failures) are stored in
`sessions.config_json.futex`.  `missing_starts` counts futex *exit* events with
no tracked wait (FUTEX_WAKE/REQUEUE and waits that began before the probes
attached); it is a diagnostic, not a lost-sample count.  Only `dropped_events`
means a map/update failure.

### Syscall latency profile (`get_syscalls`)

`--syscall futex` / `configure_probes(syscalls:[...])` materializes the existing
custom-probe tracepoint machinery into a built-in profile:

- start: `syscalls:sys_enter_<name>`
- end: `syscalls:sys_exit_<name>`
- pair: thread-scoped (`syscall_<name>`), so no argument/key is required
- threshold: `syscall_threshold_us` (default 10; 0 disables outliers)
- stacks: off by default (`syscall_stacks` opts in)

The profile is capped at 16 syscalls and shares the 32-probe custom-probe
budget. `get_syscalls` filters those `syscall_` pairs and reports count,
total/avg/p50/p99/max latency, orphan ends, overwrites, dropped events and up
to three slow outliers. `jprof summarize` prints the same compact section.

This sees **actual syscalls only**. `clock_gettime` served by vDSO, for example,
does not appear; use PMU/per-thread CPU or a uprobe when that user-space path
matters. Stack capture at high syscall rates is intentionally opt-in.

### JFR sidecar (`sessions.config_json.jfr`)

`enable_jfr=true` (CLI `--jfr`) starts a bounded JFR recording for **every**
target JVM with `jcmd <pid> JFR.start name=... settings=profile
+jdk.SafepointEnd#enabled=true +jdk.ExecutionSample#enabled=true
+jdk.ExecutionSample#period=10ms +jdk.GCHeapConfiguration#enabled=true
+jdk.GCHeapMemoryUsage#enabled=true +jdk.GCHeapSummary#enabled=true
+jdk.OldObjectSample#enabled=true +jdk.OldObjectSample#stackTrace=true` (the inline event setting enables
`jdk.SafepointEnd`, which `profile.jfc` leaves disabled; the execution-sample
period is made explicit even though JDK 25's `profile.jfc` already uses 10 ms).
After the capture window the daemon stops every recording first, then parses
each file with
`jfr print --json --events
jdk.GCPhasePause,jdk.SafepointBegin,jdk.SafepointEnd,jdk.ExecutionSample,
jdk.ObjectAllocationSample,jdk.JavaMonitorEnter,jdk.VirtualThreadPinned,
jdk.GCHeapMemoryUsage,jdk.GCHeapSummary,jdk.GCHeapConfiguration,jdk.OldObjectSample`
and (when requested) `jdk.MethodTiming`.  Every `jcmd`/`jfr` invocation has a
hard timeout; the temp `.jfr` files and directory are deleted after parsing.

The overview reports real totals:

* `gc_phase_pause`: count, total/max ns, and per-phase-name breakdown;
* `safepoint.begin` and `safepoint.end`: count/total/max ns;
  `safepoint.pause_total_ns` is the sum of `jdk.SafepointBegin.duration`
  (the end event is reported separately and not double-counted);
* `method_timing`: JEP 520 on-demand timing for up to **5** filters per
  capture (`--jfr-method LockBench::criticalSection`,
  `jfr_methods:[...]`).  It is only attempted on a target JDK >= 25 and only
  after `JFR.start` accepts `method-timing=...`; otherwise the block is
  `available:false` with the concrete JDK/`jcmd` reason.  No timing numbers are
  invented when the feature is absent.
* `execution_samples`: the Java execution-sampling aggregate described below;
* `allocation_samples`: sampled allocation weight (`jdk.ObjectAllocationSample`)
  by class, stack and thread;
* `monitor_enter`: contended-monitor time (`jdk.JavaMonitorEnter`) by monitor
  class, stack and thread;
* `virtual_thread_pinned`: virtual-thread carrier pinning
  (`jdk.VirtualThreadPinned`) by pinned reason, blocking operation, carrier,
  stack and thread;
* `heap`: live heap/GC summary and bounded old-object leak suspects (below).

Multi-PID captures record all target JVMs and aggregate the totals, with a
per-JVM `per_jvm` breakdown.  Non-JVM targets are skipped with their exact
`jcmd VM.version` failure reason.  If no JVM can be recorded, `jfr.available`
is `false` and the reason is stored; the rest of the session is unaffected.

#### Heap and leak suspects (`get_jfr.heap`)

The JFR sidecar includes:

- `jdk.GCHeapMemoryUsage` — periodic used/committed/max; the aggregate keeps the
  last value, min/max used, and sample count;
- `jdk.GCHeapSummary` — per-GC before/after `heapUsed`; the aggregate keeps the
  last before/after and min/max after-GC used;
- `jdk.GCHeapConfiguration` — max/min/initial heap size;
- `jdk.OldObjectSample` — sampled old objects with `objectSize`, `objectAge`,
  `allocationTime`, `lastKnownHeapUsage`, class, array length and allocation
  stack, capped at 2,000 parsed events and the top 20 by shallow size.

`get_jfr.heap` returns `available`, `reason`, `max_heap_bytes`,
`memory_usage`, `gc_summary`, bounded `memory_series`/`gc_series` timelines
(up to 256 points each, `series_truncated` when older points were dropped), and
`old_object_samples` (with `top` rows).
`object_size` is **shallow** size, not retained size; this is not a full HPROF
heap-dump analysis. No heap dump or explicit GC is forced. `OldObjectSample` is
sampled by the JVM and may legitimately return zero events if no old object is
sampled during the window. For multi-JVM sessions, use `per_jvm` for
per-process last values; the aggregate `last` values follow parse order.

#### Custom JFR events (`jfr_events`)

`record --jfr-event <name>` / `capture_window(..., jfr_events:[...])` adds up
to **16 arbitrary** application event types.  jprof does not know the event or
field names: at `JFR.start` it adds `+<event>#enabled=true`; after the window
it runs a separate `jfr print --json --stack-depth 0 --events <list>` and
aggregates each event's `values` object.

The event class must be loaded before `JFR.start`.  An unregistered type is
accepted by the JDK but produces zero events, which is reported as
`custom_events.available=false` with a reason.  Custom parsing is isolated from
the standard JFR print, so a bad custom event never removes GC/safepoint/
execution data.

The aggregate is bounded and deliberately lossy:

| Bound | Value |
|---|---|
| requested event types | 16 |
| parsed events per type | 20,000 |
| fields per type | 64 |
| retained scalar top values per field | 10 |
| scalar value length | 160 chars |
| custom `jfr print` JSON | 64 MiB |

Per event type the JSON contains `event_count`, `events_truncated`,
`fields_truncated`, and `fields`.  Each field contains `observed`, `nulls`,
`types` (`string`/`number`/`boolean`/`object`/`array`), a bounded
`top_values` list, `other_values`, `values_truncated`, and integer
`numeric.count/min/max/sum`.  Object/array fields do not retain nested values;
conventional JFR labels (`javaName`/`osName`/`name`) are used for scalar top
values, and `startTime` is not expanded into top values.  `top_values` is a
first-seen sample, not a guaranteed global top N.

This is discovery data for arbitrary application events, not a per-message
event log.  A per-message JFR event at millions/s will distort the workload;
sample or threshold on the application side.  Queue-residence pairing by
sequence/queue id is not part of this layer.

The parser and merge tests use
`crates/jprof-common/tests/fixtures/jfr-custom-events.json`; an end-to-end check
can use any Java class with a `jdk.jfr.Event` subclass, loading the event class
before `JFR.start`.

#### Custom JFR pairing (`jfr_pairs`)

`jfr_pairs` / `--jfr-pair-spec` adds up to **8** generic start/end recipes to
the same custom-event capture.  A recipe is:

```json
{
  "name": "ring",
  "start_event": "com.example.QueueEnqueue",
  "end_event": "com.example.QueueDequeue",
  "key_fields": ["queue", "seq"],
  "timestamp_field": null
}
```

- `name` is the key used in `get_jfr.custom_pairs.pairs.<name>`;
- `start_event`/`end_event` are exact JFR event types and are automatically
  added to the custom-event capture;
- `key_fields` is 1..=4 scalar field names; the pair key is the tuple of their
  values;
- `timestamp_field` is optional.  `null` uses the event's standard JFR
  `startTime` (ISO-8601, parsed to epoch nanoseconds).  A custom field may be an
  integer or ISO-8601 string, but it must be comparable on both sides.

Pairing is streaming and bounded: at most 10,000 in-flight starts per recipe,
100,000 start/end events considered per recipe, and 10 slow outliers retained.
The summary reports `matched`, `unmatched_starts`, `unmatched_ends`,
`negative_latency`, `missing_key_fields`, `non_scalar_key_fields`,
`missing_timestamp`, `overwrites`, `inflight_overflow`, `events_truncated`, a
32-bucket log2 latency histogram, `p50`/`p99`/`avg`/`max`, and the slowest
outliers with their key values.  A start overwritten before its end increments
`overwrites`; an end without a prior start increments `unmatched_ends`.

The default `startTime` is wall-clock time and is suitable for two JVMs on the
same host.  A custom timestamp must not mix unrelated clock domains (for
example, `System.nanoTime()` from two processes).  This layer measures the
application's stated interval; it does not infer a canonical enqueue/dequeue
ABI.  The parser and merge tests use the same custom-event fixture plus
synthetic pair arrays; an end-to-end check uses two `jdk.jfr.Event` subclasses.

#### Custom JFR time series (`jfr_series`)

`jfr_series` / `--jfr-series` adds up to **8** bounded metric-series recipes to
the same custom-event capture.  A recipe is:

```json
{
  "name": "backlog",
  "event": "com.example.QueueStats",
  "field": "backlogBytes",
  "group_by": "queue",
  "bucket_ms": 100
}
```

- `name` is the key used in `get_jfr.custom_series.series.<name>`;
- `event` is an exact JFR event type and is automatically added to the
  custom-event capture;
- `field` is a numeric (integer) event field to aggregate;
- `group_by` is optional.  When present, the series is split by that scalar
  field (for example `queue`); without it, the group key is `all`;
- `bucket_ms` is optional (default 100, range 1..=3,600,000).  It is widened
  when the capture window would otherwise exceed 256 buckets, and the effective
  width is reported as `bucket_ms` with `coalesced=true`.

Each bucket is an absolute epoch-nanosecond range aligned to the effective
width.  A bucket exists only if at least one sample landed in it; a gap is
missing data and is never zero-filled.  Per group and per bucket the summary
reports `count`, `min`, `max`, `sum`, `avg` and `last`.  Group totals add
`points` (the number of non-empty buckets).

The contract is deliberately bounded and lossy:

| Bound | Value |
|---|---|
| series specs | 8 |
| matching events considered per spec | 20,000 |
| groups per spec | 16; overflow folds into `__other__` |
| buckets per group | 256; overflow coalesces adjacent buckets |
| scalar value length | 160 chars |

Only integer values are aggregated.  Null/missing values are counted in
`nulls`; floats, strings and booleans in `non_numeric`; they are never coerced
to a number.  `events_truncated` reports the 20,000-event cap and
`groups_truncated` reports the group cap.  This is the supported path for
periodic application telemetry such as queue occupancy and backpressure;
per-message residence remains `jfr_pairs` (or a custom probe pair).

#### Java-boundary `METHOD_ENTER` capture (FFM downcalls)

The BPF submission stack is captured by frame-pointer unwinding at
`io_uring_submit_req`.  The FFM downcall stub breaks that chain, so the
submission stack can contain many `[unknown]@0x...` frames.  Launching the
target JVM with an explicit Java boundary:

```text
-agentpath:$PWD/agent-jvmti/build/libjprof_agent.so=break=com.example.Native.submit;com.example.Native.enter
```

makes the agent request `can_generate_breakpoint_events`, set a breakpoint at
bci 0 on each matching loaded method (resolved on `VMInit` and `ClassPrepare`),
and append an additive `rec_type=4 METHOD_ENTER` record on every hit.  The
record carries `ts_mono_ns`, the submitting thread's native tid, and up to 64
`(method_id, bci)` Java frames in `GetStackTrace` (top-first) order.  The file
version remains `1`; every frame gets a preceding `METHOD_DEF`.

`jprof-symbolizer` sorts the records by `(tid, ts)` and exposes
`latest_enter(tid, before_ts, max_age_ns)` (20 ms in the daemon).  For an
io_uring outlier the daemon uses the latest matching capture at or before the
submission timestamp as the full Java submission stack, tags
`uring_outliers.submit_stack_source='jvmti-entry'`, and records the provenance
counts in `stack_aggregate.submit_stack_sources` and
`sessions.config_json.uring_submit_stack_sources`.  If no capture is in the
window, the normal BPF-unwound stack is retained; no Java stack is invented.

#### Java execution samples (`jdk.ExecutionSample`)

JFR samples the Java threads independently of the frame-pointer unwinder, so
the overview keeps a code-level view even when the BPF submission stack is
incomplete.

The installed JDK 25.0.5.1 `profile.jfc` enables `jdk.ExecutionSample` at
`10 ms`; this was verified on disk and by letting `jfr configure` echo the
setting:

```text
$ jfr configure --input "$JAVA_HOME/lib/jfr/profile.jfc" \
    +jdk.ExecutionSample#period=10ms --output /tmp/verify.jfc --verbose
"jdk.ExecutionSample#enabled=true"
"jdk.ExecutionSample#period=10 ms"
```

The parser was written against real `jfr print --json --events
jdk.ExecutionSample` output (committed fixture:
`crates/jprof-common/tests/fixtures/jfr-execution-samples.json`).  Each frame
is `{"method":{"type":{"name":"java/io/FileInputStream"},"name":"readBytes"},
"lineNumber":-1,"bytecodeIndex":0,"type":"Native"}`; class names use `/` and
are normalized to `.`, `lineNumber < 0` means "no line", and `type` is one of
`JIT compiled`, `Interpreted`, `Inlined`, `Native`.  `stackTrace.frames` is
innermost-first; the stored top-stack text is reversed to root-first to match
folded stacks.  Missing/null methods become `[unknown]`; native and inlined
frames get `[native]`/`[inlined]`.

Aggregation is bounded: at most 20k parsed events and 20 method/stack/thread
rows per capture.  `sessions.config_json.jfr.execution_samples` and
`get_overview` expose:

```json
"execution_samples": {
  "available": true,
  "reason": "parsed 183 jdk.ExecutionSample event(s) from 1 JVM(s) at 10ms",
  "event_count": 183,
  "period": "10ms",
  "top_methods": [
    {"method": "bench.juring.JUringFileBench$Job.fill", "line": 1723,
     "samples": 32, "inclusive_samples": 47, "pct": 17.5, "inclusive_pct": 25.7},
    {"method": "com.davidvlijmincx.lio.api.IoUringDispatcher.submitAndWaitForBatchResult",
     "line": 1769, "samples": 7, "inclusive_samples": 32, "pct": 3.8, "inclusive_pct": 17.5}
  ],
  "top_inclusive_methods": [
    {"method": "bench.juring.JUringFileBench$Job.runPhase", "inclusive_samples": 96, ...},
    {"method": "com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult",
     "inclusive_samples": 30, ...}
  ],
  "top_stacks": [
    {"stack": "bench.juring.JUringFileBench$Job.run:1525;...;Job.fill:1723",
     "samples": 23, "pct": 12.6},
    {"stack": "bench.juring.JUringFileBench$Job.run:1525;...;JUring.submitAndWaitForBatchResult:2499;...",
     "samples": 5, "pct": 2.7}
  ],
  "state_counts": {"STATE_RUNNABLE": 183},
  "native_frames": 2, "unknown_frames": 0,
  "events_truncated": false
}
```

The same arrays are aliased at `jfr.top_methods` / `jfr.top_stacks`.
`top_methods[].samples` is self time (innermost sampled frame);
`inclusive_samples` counts samples containing the method anywhere in the stack
(at most one count per sample, so recursive frames cannot exceed 100%).  The
inclusive view and `top_stacks` are where FFM dispatcher/downcall frames show
up: in the randread run the top inclusive list contains
`JUring.submitAndWaitForBatchResult` (30 samples) and
`IoUringDispatcher.submitAndWaitForBatchResult` (32), and a top stack contains
`jdk.internal.foreign.abi.DowncallStub...invoke[inlined]`.  If no execution
samples arrive, `available` is `false` with a concrete reason and all counts
stay zero; no samples are synthesized.

#### Java-depth JFR channels (allocation, monitor, pinning)

The same bounded `jfr print` call also parses three JDK 21+ `profile.jfc`
events.  They are additive to the GC/safepoint/execution channels and appear
under `sessions.config_json.jfr` and `get_jfr`:

* `allocation_samples` — `jdk.ObjectAllocationSample`.  Aggregates the event's
  `weight` (sampled bytes) by `objectClass`, root-first stack and
  `eventThread`.  `top_classes`/`top_stacks`/`top_threads` are sorted by
  sampled weight.  `weight_bytes` is explicitly a sampled estimate under the
  `profile.jfc` throttle (300/s), not an exact allocation total.
* `monitor_enter` — `jdk.JavaMonitorEnter`.  Aggregates blocked-entry
  `duration` by `monitorClass`, stack and thread, with `total_ms`/`max_ms` and
  `top_monitor_classes`/`top_stacks`/`top_threads`.  `profile.jfc` only emits
  waits at or above 10 ms.
* `virtual_thread_pinned` — `jdk.VirtualThreadPinned`.  Aggregates pinned
  `duration` by `pinnedReason`, `blockingOperation`, `carrierThread`, stack and
  thread.  `profile.jfc` only emits pinning at or above 20 ms.  On JDK 24+
  `synchronized` no longer pins, so the remaining events generally come from
  native/VM frames (for example a JNI call into `LockSupport.park`) or class
  initialization.

Each channel has its own parsed-event cap (20k allocation, 10k monitor, 5k
pinned) and top-row cap (20), and each zero-event channel reports
`available:false` with a concrete reason.  Fixtures were captured from real
JDK 25.0.5.1 `jfr print --json` output:
`crates/jprof-common/tests/fixtures/jfr-java-depth.json` (12 allocation +
1 monitor event) and `jfr-virtual-thread-pinned.json` (1 event from a virtual
thread parked in `LockSupport.park` through a JNI frame while holding a
monitor).

A real 7 s capture of `bench-java/JavaDepthBench.java` (300k × 16 KiB
allocations plus two contending threads) produced:

```text
allocation_samples: event_count=180 sampled_weight_mib=859.366
                    top_class=[B
                    top_stack=JavaDepthBench.main:61;JavaDepthBench.allocate:22
monitor_enter:      event_count=1 total_ms=25.281
                    top_monitor_class=java.lang.Object
                    top_stack=Thread.run:1474;Thread.runWith:1487;...
                              JavaDepthBench.lambda$contend$1:43
virtual_thread_pinned: event_count=0 available=false
                    reason=... JDK 24+ also no longer pins on synchronized
```

A second capture used a virtual thread that entered a JNI `LockSupport.park`
while holding a monitor; it produced exactly one
`jdk.VirtualThreadPinned` event, `total_ms=150.177`,
`pinnedReason="Native or VM frame on stack"`,
`blockingOperation="LockSupport.park"`, carrier
`ForkJoinPool-1-worker-1`, and a root-first stack ending in
`VirtualThread.postPinnedEvent[native]`.

#### Outlier stack aggregation and block-stitch diagnostics

`get_overview` and every `get_uring_outliers` response aggregate **all**
persisted `uring_outliers.submit_stack_text` rows (one streaming scan, bounded
to the top 10 resolved frames) so a JUring session with 120k outliers is still
readable:

```json
"io_uring": {
  "outlier_stacks": {
    "total_outliers": 126855,
    "resolved_outliers": 126855,
    "unknown_outliers": 0,
    "resolved_pct": 100.0,
    "resolved_frames": 1141695,
    "unknown_frames": 1522260,
    "top_frames": [
      {"method": "com.davidvlijmincx.lio.api.IoUringDispatcher.enter",
       "example_frame": "...IoUringDispatcher.enter(IoUringDispatcher.java:81)[inlined]",
       "count": 126855, "pct_of_resolved_frames": 11.11},
      {"method": "com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult",
       "example_frame": "...JUring.submitAndWaitForBatchResult(JUring.java:2499)",
       "count": 126855, "pct_of_resolved_frames": 11.11}
    ]
  },
  "block_stitch": {
    "block_issues": 129692, "block_completions": 8524,
    "unmatched_block_completions": 271,
    "outliers_with_block_latency": 293,
    "outliers_without_block_latency": 126562,
    "block_latency_note": "block_latency_ns is null when the block layer was not observed ...; null is not a zero latency"
  }
}
```

`resolved_outliers` has at least one `Class.method(...)` Java frame in its
submission stack; `unknown_outliers` has none (missing text, `[unknown]` only,
or native-only).  `unknown_frames` counts `[unknown]` frames even inside a
resolved stack, which is exactly the FFM-stub visibility gap.  The computed
frame-level ratio `resolved_frames / (resolved_frames + unknown_frames)` is
42.9% in this run: every outlier had a JUring frame, but more than half of all
frames were still `[unknown]@0x...`.  (`get_uring_outliers` also returns this
as `frame_resolved_pct`.)
`get_uring_outliers` now accepts `limit` up to **2000** (default **200**) and
an optional `offset`;
it returns `next_offset` and the same full-DB `stack_aggregate`, while the SQL
page is served by `idx_uring_outliers_lat(session_id, latency_ns DESC,
submit_ts_ns ASC)`.

### Commands

```sh
# One capture with futex tracking (default), PMU collection (automatic) and JFR:
jprof record --pid <jvm-pid> --duration 6 --db /tmp/jprof.db \
    --jfr --jfr-method LockBench::criticalSection

# Inspect:
jprof summarize --db /tmp/jprof.db --session <id>
# prints [pmu], [jfr], [futex] and the normal CPU/off-CPU/handoff sections

# Disable futex tracing if a syscall-level probe is not wanted:
jprof record --pid <pid> --duration 5 --no-futex --db /tmp/jprof.db
```

MCP:

```json
{"name":"configure_probes","arguments":{"pid":1234,"enable_futex":true}}
{"name":"capture_window","arguments":{
  "duration_sec":6,
  "enable_jfr":true,
  "jfr_methods":["LockBench::criticalSection"],
  "auto_c2c":true
}}
{"name":"get_overview","arguments":{"session_id":"..."}}
{"name":"get_folded_stacks","arguments":{"session_id":"...","kind":"futex"}}
```

### Phase 4 VM verification and limitations

`bench-java/LockBench.java` starts multiple fair-`ReentrantLock` workers (plus
monitor contention and allocation), and a GC thread calls `System.gc()` every
~700 ms.  `scripts/phase4-vm-gate.sh` boots the root QEMU guest, runs LockBench
with the required JVMTI flags, and drives the real daemon/MCP/CLI path.  It
asserts:

* futex folded stacks contain the `ReentrantLock -> LockSupport.park ->
  Unsafe.park` lock site and the overview lock site carries the
  `LockBench-worker` thread name;
* JFR GC and safepoint pause totals are present, `execution_samples` contains
  real `jdk.ExecutionSample` events (280 in the Phase 4 run); JDK 25 JEP 520
  method timing is real (or has an exact unavailability reason);
* PMU is either real counters with IPC exactly `instructions/cycles`, or all
  NULL counters/IPC plus a concrete `reason`;
* the auto-c2c decision is consistent: no PMU => skip with the PMU reason and
  zero hotspots; a real trigger is reported explicitly.

QEMU TCG exposes no usable hardware PMU: `perf_event_open` fails with `ENOENT`
for the hardware/cache events even as root with `perf_event_paranoid=-1` and
`hypervisor` in `/proc/cpuinfo`.  The gate therefore asserts the **graceful
NULL + reason** path in the VM; real counter/IPC math is covered by unit tests
and the same code path runs on bare metal with `CAP_PERFMON`.  Futex
tracepoints and JFR/JEP 520 work in the guest; the guest uses the same
`/sys/kernel/tracing` syscalls tracepoints as the host.

Observed final run (TCG, `scripts/phase4-vm-gate.sh`):

```text
PHASE4-PMU: PASS available=false ipc=null reason=hardware PMU counters unavailable: ...
PHASE4-JFR: PASS gc_pause_events=23 gc_pause_total_ms=2233.623 safepoint_begin_events=29 safepoint_pause_total_ms=18.309 method_timing=real (execution_sample_events=280)
PHASE4-C2C-AUTO: PASS pmu_available=false skipped reason=... pmu_windows ... c2c was not auto-triggered
PHASE4-OVERVIEW: PASS futex_count=29650 ... pmu_available=false jfr_available=true
PHASE4-FUTEX-STACKS: PASS total_samples=29650 rows=90
PHASE4-SQL: PASS pmu_row=1 futex_rows>0
PHASE4-CLI: PASS record_session=b4436a2f-f9de-4457-93ec-9d49c5a4e0e8 summarize has [pmu]/[jfr]/[futex]/LockBench
PHASE4-GATE: PASS (root VM)
```

The Phase 1/2/3, multi-PID, and `perf c2c` gates were re-run after Phase 4 and
still pass (`PHASE1-GATE: PASS`, `PHASE2-GATE: PASS`, `PHASE3-GATE: PASS`,
`MULTIPID-GATE: PASS`, `C2C-GATE: PASS (root VM, graceful unavailable)`).

### Hotspot attribution caveat

`perf c2c report --stdio` prints exact per-cacheline totals in the *Shared Data
Cache Line Table* but per-offset/pid/tid shares as **percentages** in the
*Pareto* table.  `jprof` stores one row per attributed access site; when a
cacheline has multiple sites, the local/remote HITM counts are apportioned back
onto the exact cacheline totals with the largest-remainder method (the rows for
a cacheline sum exactly to the report).  The Pareto table has no per-site load
or store counts, so `loads`/`stores` are `NULL` for multi-site cachelines rather
than guessed.  `source` is `perf_c2c_report` (exact single-site row) or
`perf_c2c_report:offset_pct` (apportioned).

### Bare-metal validation

The committed AMD fixture is real output from a false-sharing run
(`bench-java/false_sharing_bench.c`, two pinned threads read-modify-writing
adjacent `volatile long`s).  On this host the capture produced 3 hotspot rows,
`local_hitm=723` / `remote_hitm=723` for `worker` on cacheline `0x4030c0`.

```sh
# TCG VM: expect graceful available=false + concrete reason + zero rows.
bash scripts/c2c-vm-gate.sh

# Bare metal Intel/AMD with perf c2c + permission to open mem-loads/IBS:
JPROF_C2C_REQUIRE_HITM=1 bash scripts/c2c-vm-gate.sh

# Full bare-metal readiness + smoke report (doctor, daemon, JVM, capture, c2c):
bash scripts/baremetal-check.sh
cat baremetal-report/baremetal-summary.txt
```

`jprof doctor` is the fast pre-flight (kernel/BTF/tracefs, capabilities, PMU,
c2c, JVM/agent, io_uring setup, paths). `scripts/baremetal-check.sh` is the
end-to-end smoke that produces `baremetal-report/` with JSON + human summaries;
both report expected PMU/c2c unavailability as WARN with the exact reason and
never fabricate a counter. Deployment packaging and the operator checklist are
in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

The bare-metal mode runs directly on the host (no QEMU), starts the native
benchmark, and requires a non-zero `local_hitm`/`remote_hitm` with a symbolized
module.  The TCG mode stages the host `perf` binary and its dependencies into
the guest rootfs; it asserts the structured unavailable path and that
`capture_c2c`, `get_c2c_hotspots`, `get_overview`, the CLI and the auto-skip
reason all keep working.

## JUring / FFM visibility demo

`bench-java/juring/results/` contains the evidence from the sibling
[JUring](https://github.com/davidvlijmincx/JUring) project driven through
`bench.juring.JUringFileBench` (Java 25 FFM -> io_uring, O_DIRECT, fixed
buffers) and the real `jprof daemon` + MCP client.  The run is reproduced with:

```sh
bash scripts/juring-vm.sh
```

The client:

* starts the benchmark with `-XX:+PreserveFramePointer`,
  `-XX:+UnlockDiagnosticVMOptions`, `-XX:+DebugNonSafepoints` and the JVMTI
  agent with `break=...JUring.submitAndWaitForBatchResult;...IoUringDispatcher.enter`,
  so every io_uring submission also gets a `METHOD_ENTER` Java stack, then
  generates the JVM `perf-<pid>.map` while the target is alive;
* captures an 8 s window with `enable_uring:true`, `enable_block_io:true`,
  `uring_min_latency_us:100`, `enable_jfr:true` (10 ms
  `jdk.ExecutionSample`) while the 32 MiB io_uring ring and 262144-entry
  block-issue map absorb the outlier burst;
* fetches `get_folded_stacks(kind="cpu")`, `kind="off_cpu"` and
  `kind="futex"`; off-CPU waits are printed as `JURING-TOPOFFCPU[...]` and the
  daemon's real `top_threads` are printed as `JURING-OFFCPU-THREAD[...]`;
* calls `get_overview` (JFR execution samples, outlier aggregate, block
  stitch) and `get_uring_outliers` with `limit:2000, offset:0` plus a second
  page at `offset:2000`, saving every raw response next to the benchmark JSON.

Result files added in this run:

| File | Contents |
| --- | --- |
| `<workload>-folded-offcpu.json` | off-CPU folded stacks and wait sites |
| `<workload>-folded-futex.json` | futex waits (zero is reported, not invented) |
| `<workload>-outliers.json` | first 2000 slowest outliers plus `stack_aggregate` and `block_stitch` |
| `<workload>-outliers-page2.json` | offset=2000 page and the same full-DB aggregate |
| `<workload>-overview.json` | CPU/off-CPU, `io_uring.outlier_stacks`, `io_uring.block_stitch`, `jfr.execution_samples` |

Useful commands:

```sh
# After a capture, inspect the code-level and full-DB views:
jq '.jfr.execution_samples | {available, event_count, period, top_methods, top_stacks}' \
    bench-java/juring/results/randread-overview.json
jq '.io_uring.outlier_stacks, .io_uring.block_stitch' \
    bench-java/juring/results/randread-overview.json
jq '.stack_aggregate, .block_stitch' \
    bench-java/juring/results/randread-outliers.json
jq '{total_samples, returned_rows, lines}' \
    bench-java/juring/results/randread-folded-offcpu.json
```

Observed results are recorded in the following subsection.

### Observed JUring run without METHOD_ENTER (pre-change baseline)

The following `bash scripts/juring-vm.sh` run (QEMU TCG, `-smp 2`, 45 s measured
phase per workload).  The benchmark was lengthened from 30 s to 45 s because
the JFR sidecar adds `jcmd`/`jfr` JVM launches; the earlier 30 s run let the
randwrite capture window start after the benchmark had already exited (it
reported `completions=0` instead of inventing data).  Both workloads now
overlap the capture.

```text
GUEST-CAPS: CapEff: 000001ffffffffff
JURING-CONFIGURE[randread]: PASS pid=183 sample_hz=499 uring=true block_io=true min_latency_us=100
JURING-CAPTURE[randread]: PASS session=aec8b33b-... duration_ms=15936.6 completions=126855 hist_rows=5 outlier_rows=126855 io_wq=0 dropped_events=0
JURING-OUTLIER-AGG[randread]: PASS total=126855 returned=2000 resolved=126855 unknown=0 resolved_pct=100.000 resolved_frames=1141695 unknown_frames=1522260 null_block_latency=126562
JURING-TOPFRAME[randread]: count=126855 method=com.davidvlijmincx.lio.api.IoUringDispatcher.enter example=...enter(IoUringDispatcher.java:81)[inlined]
JURING-TOPFRAME[randread]: count=126855 method=com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult example=...JUring.submitAndWaitForBatchResult(JUring.java:2499)
JURING-BLOCK-STITCH[randread]: block_issues=129692 block_completions=8524 unmatched_block_completions=271 with_block_latency=293 without_block_latency=126562
JURING-OFFCPU[randread]: total_samples=1219 returned_rows=10 pruned_pct=3.692
JURING-FUTEX-STACKS[randread]: total_samples=166 returned_rows=18
JURING-JFR[randread]: available=true execution_available=true execution_events=183 period=10ms top_method=bench.juring.JUringFileBench$Job.fill
JURING-JFR-METHOD[randread]: samples=32 inclusive=47 method=bench.juring.JUringFileBench$Job.fill line=1723
JURING-JFR-METHOD[randread]: samples=27 inclusive=96 method=bench.juring.JUringFileBench$Job.runPhase line=1703
JURING-JFR-METHOD[randread]: samples=7 inclusive=32 method=com.davidvlijmincx.lio.api.IoUringDispatcher.submitAndWaitForBatchResult line=1769
JURING-SESSION[randread]: PASS ... dropped_events=0
JURING-CAPTURE[randwrite]: PASS session=e1b06b72-... duration_ms=14241.8 completions=55833 hist_rows=16 outlier_rows=55833 io_wq=31512 dropped_events=0
JURING-OUTLIER-AGG[randwrite]: PASS total=55833 returned=2000 resolved=55833 unknown=0 resolved_pct=100.000 resolved_frames=502497 unknown_frames=669996 null_block_latency=55160
JURING-BLOCK-STITCH[randwrite]: block_issues=55829 block_completions=35792 unmatched_block_completions=9 with_block_latency=673 without_block_latency=55160
JURING-OFFCPU[randwrite]: total_samples=3183 returned_rows=11 pruned_pct=5.592
JURING-FUTEX-STACKS[randwrite]: total_samples=561 returned_rows=17
JURING-JFR[randwrite]: available=true execution_available=true execution_events=221 period=10ms top_method=java.util.DualPivotQuicksort.mixedInsertionSort
JURING-JFR-METHOD[randwrite]: samples=14 inclusive=28 method=com.davidvlijmincx.lio.api.IoUringDispatcher.submitAndWaitForBatchResult line=1769
JURING-DEMO: PASS
JURING-DEMO: PASS (root VM)
```

Interpretation:

* **Outlier aggregation** resolves every persisted randread/randwrite outlier
  (`resolved_pct=100`), with `IoUringDispatcher.enter`,
  `IoUringDispatcher.submitAndWaitForBatchResult`, `JUring.submitAndWaitForBatchResult`
  and the FFM `LambdaForm`/`DowncallStub` frames in the top 10.  At the same
  time 1,522,260 / 669,996 frames are still `[unknown]@0x...`, which is the
  FFM-stub visibility gap that the count now makes explicit.
* **JFR execution samples** are real and bounded at 10 ms: 183 events for
  randread, 221 for randwrite.  The top self methods are the benchmark's
  latency bookkeeping (`JUringFileBench$Job.fill`/`runPhase`) and, for
  randwrite, `DualPivotQuicksort` during `mergeLatency`; the inclusive view
  contains `JUring.submitAndWaitForBatchResult` (30 samples) and
  `IoUringDispatcher.submitAndWaitForBatchResult` (32), and top stacks contain
  `jdk.internal.foreign.abi.DowncallStub...invoke[inlined]` and
  `JUring.submitAndWaitForBatchResult:2499`.  This is the code-level view that
  survives the FFM frames being absent from the BPF submission stack.
* **Off-CPU** stacks show real wait sites: the JVM service threads wait in
  `clock_nanosleep`/`futex_wait`, and randwrite's io-wq workers show
  `io_wq_worker;schedule_timeout` while async work is outstanding (31,512
  io-wq fallback completions).  The futex channel reports 166 waits for
  randread and 561 for randwrite, separately from off-CPU.
* **Dropped events remain 0** for both workloads (32 MiB ring buffer,
  262,144-entry block-issue map).
* `block_latency_ns` is null for the page-cache completions (126,562 randread,
  55,160 randwrite) and is explicitly non-zero only for the stitched block
  outliers; `unmatched_block_completions` (271 / 9) is reported rather than
  silently folded into the latency.

Full raw responses are in `bench-java/juring/results/` (`*-overview.json`,
`*-outliers.json`, `*-outliers-page2.json`, `*-folded-offcpu.json`,
`*-folded-futex.json`, `summary.json`).

### Observed JUring run with Java-boundary METHOD_ENTER (final)

The final `bash scripts/juring-vm.sh` run (QEMU TCG, `-smp 2`, 45 s measured
phase per workload) uses the agent options:

```text
break=com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult;com.davidvlijmincx.lio.api.IoUringDispatcher.enter
```

`JUring.submitAndWaitForBatchResult` has two overloads, so both receive a
breakpoint; `IoUringDispatcher.enter` has one.  Key output:

```text
JURING-CAPTURE[randread]: PASS session=3016a492-... duration_ms=15199.4 completions=104674 outlier_rows=104674 io_wq=0 dropped_events=0
JURING-OUTLIER-AGG[randread]: PASS total=104674 returned=2000 resolved=104674 unknown=0 resolved_pct=100.000 resolved_frames=628044 unknown_frames=0 frame_resolved_pct=100.000 null_block_latency=104520
JURING-TOPFRAME[randread]: count=104674 method=bench.juring.JUringFileBench$Job.run example=bench.juring.JUringFileBench$Job.run(JUringFileBench.java:1525)
JURING-TOPFRAME[randread]: count=104674 method=bench.juring.JUringFileBench$Job.runPhase example=...runPhase(JUringFileBench.java:1698)
JURING-TOPFRAME[randread]: count=104674 method=com.davidvlijmincx.lio.api.IoUringDispatcher.enter example=...enter(IoUringDispatcher.java:81)
JURING-TOPFRAME[randread]: count=104674 method=com.davidvlijmincx.lio.api.IoUringDispatcher.enterObserved example=...enterObserved(IoUringDispatcher.java:750)
JURING-TOPFRAME[randread]: count=104674 method=com.davidvlijmincx.lio.api.IoUringDispatcher.submitAndWaitForBatchResult example=...submitAndWaitForBatchResult(IoUringDispatcher.java:1816)
JURING-BENCH[randread]: PASS status=ok workload=randread buffer_mode=registered-fixed direct_io=true ops=616337 errors=0 iops=13694.0 throughput_mib_s=53.5 p50_us=3199.846 p99_us=15536.143
JURING-CAPTURE[randwrite]: PASS session=a66a7f1b-... duration_ms=14610.7 completions=47980 outlier_rows=47980 io_wq=24955 dropped_events=0
JURING-OUTLIER-AGG[randwrite]: PASS total=47980 returned=2000 resolved=47980 unknown=0 resolved_pct=100.000 resolved_frames=287880 unknown_frames=0 frame_resolved_pct=100.000 null_block_latency=47631
JURING-BENCH[randwrite]: PASS status=ok workload=randwrite buffer_mode=registered-fixed direct_io=true ops=305118 errors=0 iops=6778.3 throughput_mib_s=26.5 p50_us=8210.057 p99_us=27053.300
jprof daemon: uring submit stacks: jvmti-entry=104674 bpf-ffm-unwind=0 unattributed=0 missing=0 method_enter_records=37064
jprof daemon: uring submit stacks: jvmti-entry=47980 bpf-ffm-unwind=0 unattributed=0 missing=0 method_enter_records=26972
JURING-DEMO: PASS
JURING-DEMO: PASS (root VM)
```

Every persisted outlier now carries the full Java submission stack, for
example:

```text
bench.juring.JUringFileBench$Job.run(JUringFileBench.java:1525);
bench.juring.JUringFileBench$Job.runPhase(JUringFileBench.java:1698);
com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult(JUring.java:2499);
com.davidvlijmincx.lio.api.IoUringDispatcher.submitAndWaitForBatchResult(IoUringDispatcher.java:1816);
com.davidvlijmincx.lio.api.IoUringDispatcher.enterObserved(IoUringDispatcher.java:750);
com.davidvlijmincx.lio.api.IoUringDispatcher.enter(IoUringDispatcher.java:81)
```

Before/after (same TCG guest, separate boots; a no-breakpoint control run used
the same jprof/daemon code with `-agentpath` but no `break=` option):

| workload | run | IOPS | p50_us | resolved frame % | unknown frames | `jvmti-entry` outliers |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| randread | baseline (old agent) | 20,725.9 | 2,421.5 | 42.857 | 1,522,260 | n/a |
| randread | control, no breakpoints | 19,600.2 | 2,413.0 | 42.857 | 1,547,460 | 0 |
| randread | final, two breakpoints | 13,694.0 | 3,199.8 | 100.000 | 0 | 104,674 |
| randwrite | baseline (old agent) | 8,016.1 | 6,494.1 | 42.857 | 669,996 | n/a |
| randwrite | control, no breakpoints | 5,798.5 | 9,892.3 | 42.273 | 607,067 | 0 |
| randwrite | final, two breakpoints | 6,778.3 | 8,210.1 | 100.000 | 0 | 47,980 |

The randwrite numbers overlap across all three runs, so the TCG async/io-wq
path is too noisy to attribute a slowdown there.  For randread the breakpoint
runs are consistently below the no-breakpoint control, so the measured cost is
about 30% IOPS for that workload (mostly `IoUringDispatcher.enter` being
deoptimized and interpreted, plus the breakpoint event).

A one-method ablation (`IoUringDispatcher.enter` only) still produced the full
stack above (it contains `JUring.submitAndWaitForBatchResult`) and 100%
resolution / zero unknown frames, with 20,823 / 24,680 METHOD_ENTER records
(versus 37,064 / 26,972 for both methods), but IOPS did not recover
(15,320.0 randread, 5,078.3 randwrite).  The second breakpoint is therefore not
the dominant cost, and both methods are retained in the harness as specified.
No breakpoint or capture failures were reported (`capture failures=0`,
`breakpoint set failures=0`), and `dropped_events=0` for both workloads.

### Differential report blocks

`diff_sessions` / `jprof diff` keeps the existing `kpis` and `stacks` shape and
adds seven blocks:

- `futex`: `waits` and `total_ms` Kpi deltas from
  `sessions.config_json.futex`; `null` when futex tracking was disabled or
  unavailable.
- `handoffs`: `all` and `cross_process` scheduler handoff aggregates
  (`task_pairs`, `hops`, `p50_us`, `p99_us`, `max_us`), plus raw baseline and
  candidate aggregates. Cross-process excludes JVM-internal task pairs.
- `syscalls`: one row per configured `syscall_<name>` preset with `count`,
  `total_ms`, `p50_us`, `p99_us`, `max_us`, `orphan_ends`, `overwrites` and
  `dropped_events`. The collector records a zeroed latency row for every
  configured preset, so a `null` side means "not configured in that session"
  and `0` means "configured, no completed call". `baseline_configured` /
  `candidate_configured` list the preset names. Latency is enter→exit
  residence, not queue time. `thread_rows` compares per-(syscall, tid) slices
  (top 12 per preset per session, top 32 across both); a `null` side means the
  slice was not in that session's top list, not necessarily zero calls.
- `pmu`: per-thread `cycles`, `instructions`, `ipc` and `llc_misses` deltas for
  the top threads by cycles (at most 32), from
  `sessions.config_json.pmu.threads`. A thread missing from one session is
  `null`, never zero; `threads_truncated` says whether the list was cut.
- `cpu_accounting`: per-thread `user_ms`, `system_ms`, `total_ms`,
  `voluntary_ctxt_switches` and `involuntary_ctxt_switches` deltas for the top
  32 threads by CPU time, plus session totals. Rows come from the `thread_cpu`
  table (OS `/proc` accounting), not from the hardware PMU. A session captured
  before the sidecar or a thread absent from one side is `null`, never zero;
  `baseline_reason`/`candidate_reason` explain an unavailable side.
- `jfr.custom_events`: total event counts and per-event-type counts. A type
  absent from one session is compared as zero.
- `jfr.custom_pairs`: per configured pair name: `matched`, `p50_us`, `p99_us`,
  `max_us`, `unmatched_starts`, `unmatched_ends`, `inflight_overflow`. Latency
  is `null` when the pair is absent from a session; counts compare against zero.
- `jfr.custom_series`: per configured series name, `events` and per-group
  `count`/`max`/`last` deltas. A series or group absent from one session is
  `null`, not zero; the bucket curve itself is only in `get_jfr.custom_series`.
- `c2c`: `rows`, `local_hitm`, `remote_hitm`, `mappings_resolved` and
  availability flags. `null` means perf c2c was unavailable, not zero HITM.
  `baseline_mappings` / `candidate_mappings` list up to 16 resolved
  `/proc/<pid>/maps` paths with row and HITM sums per session; they are listed
  per side rather than compared because an unresolved row (process exited or
  non-user address) is not an idle mapping.
  `c2c.repeat` compares repeated-capture evidence: per-side `completed`,
  `runs_with_hitm`, `evidence_sufficient`, `hitm_per_sec` and
  `run_rate_stats`, a `hitm_per_sec` Kpi delta, and `transitions` — the union of
  mapping groups with `stopped` (consistent in baseline, not in candidate;
  listed first), `started`, `still_consistent` or `not_consistent`, plus
  `delta_per_sec`. `comparable` requires at least two completed runs on both
  sides; otherwise `warnings` carries `c2c_repeat_insufficient` (too few runs)
  or `c2c_repeat_one_sided` (only one session was repeated).

Every new block carries a short `note` describing its measurement. The
differential stack selection and `kind`/`min_delta_pct` behavior are unchanged.

## JMH end-to-end demo (real daemon + MCP)

`bench-java/jmh/JmhBench.java` is a small JMH 1.37 benchmark with four
deliberately different workloads, profiled through the real `jprof daemon` and
`jprof mcp` inside the root QEMU guest.  The MCP client is
`crates/jprof-mcp/examples/jmh_probe.rs`: it speaks newline-delimited JSON-RPC
over stdin/stdout and calls `initialize`, `notifications/initialized`,
`tools/list`, `configure_probes`, `capture_window` (with the JFR sidecar),
`get_overview`, `get_folded_stacks` for `cpu`/`futex`, `query_sql`, and
`diff_sessions`.  It writes the complete structured result to
`/work/jmh-<label>.json` and fails with a non-zero exit on every JSON-RPC error
or `tools/call` result with `isError=true`.

| workload | deliberate imperfection |
|---|---|
| `bench.JmhBench.baseline` | arithmetic on thread-local state; no shared data, no allocation |
| `bench.JmhBench.falseSharing` | JMH group, 2 threads, adjacent `volatile long a`/`b` in one group state (same 64-byte line), 512 volatile stores per op |
| `bench.JmhBench.lockContention` | 4 threads serialize on one fair `ReentrantLock` with a short critical section |
| `bench.JmhBench.allocation` | an 8 KiB `byte[]` plus an object graph per op, published through a volatile sink |

Build and run:

```sh
bash scripts/build-jmh-bench.sh   # downloads JMH 1.37 + deps from Maven Central, compiles --release 21
bash scripts/jmh-demo-vm.sh       # builds the rootfs, boots QEMU, runs all four captures
```

`scripts/build-jmh-bench.sh` emits `.toolchain/jmh/jmh-bench.jar`,
`jmh-core-1.37.jar`, `jopt-simple-5.0.4.jar`, `commons-math3-3.6.1.jar` and a
guest `classpath.txt`; `scripts/build-vm-rootfs.sh` stages them under `/opt/jmh`
and stages the probe as `/opt/jprof/jmh-probe`.  `bench.JmhKeepAlive` wraps
`org.openjdk.jmh.Main`: `-f 0` keeps the benchmark JVM as the target PID, and
the wrapper holds that PID after JMH has written its CSV so the slow TCG JFR
teardown cannot race the target's exit.  JMH is pinned with `taskset -c 0-2`
on a 4-vCPU guest so `jcmd`/`jfr` helpers get CPU 3; otherwise four lock
threads can starve `jcmd JFR.start` until its timeout.

### Observed run (QEMU TCG, `-smp 4`, 2026-12-09)

Full evidence is in `bench-java/jmh/observed-run.txt`; the key output is:

```text
workload                  JMH ops/s   cpu_total_ms    futex_waits     futex_ms        gc_ms
baseline              811485.308338      10855.711           1123    33737.928        0.000
falseSharing          568541.965440      10925.852           1133    31810.390        0.000
lockContention         77784.920778       6052.104          54541    50456.231       68.555
allocation             93540.417822      10799.599           1866    50471.430      520.738
JMH-COMPARE: baseline_cpu_ms=10855.711 falseSharing_cpu_ms=10925.852 lock_cpu_ms=6052.104 alloc_cpu_ms=10799.599 baseline_gc_ms=0.000 alloc_gc_ms=520.738 alloc_safepoint_ms=40.326
JMH-EVIDENCE: fs_threads=2 fs_samples=339 futex_waits=54541 baseline_futex_waits=1123 futex_markers=ReentrantLock,AbstractQueuedSynchronizer,LockSupport.park,Unsafe.park,Parker::park
```

Session ids: baseline `9e264ef3-15ea-4fac-9c3a-f4881d8cdacf`, false-sharing
`c01e6245-b2de-41de-b2ff-22057df48234`, lock `d8b58ce5-0388-4c32-9fb9-3acda2fdceec`,
allocation `1ef534d8-c4f4-4ec3-9387-2ca54948c552`.

What the tool detected:

* **False sharing** — 88 CPU folded-stack rows / 339 samples contain
  `bench.JmhBench.falseSharingA` and `falseSharingB` on **2 distinct worker
  threads**; the baseline session has none.  `diff_sessions(baseline, fs, cpu)`
  returns 4 positive differential stacks.  JMH throughput drops from ~811k to
  ~569k ops/s.  CPU time is essentially saturated in both runs (10.93 s vs
  10.86 s over the window), so the detection signal is the two-thread hot
  stack + lower useful throughput, not a large CPU-time increase.
* **Lock contention** — 54,541 futex waits (vs 1,123 baseline, which are mostly
  JFR sampler waits), spread across four worker tids.  The lock site is
  unambiguous:
  `bench.JmhBench.lockContention -> ReentrantLock.lock -> AQS.acquire ->
  LockSupport.park -> Unsafe.park -> Parker::park`; the overview reports
  50.46 s of summed futex wait time and the futex diff has 3 positive stacks.
  JMH throughput falls to ~77.8k ops/s.
* **Allocation / GC** — JFR records 43 `jdk.GCPhasePause` events totaling
  520.7 ms and 48 safepoints totaling 40.3 ms in the allocation window, versus
  0 GC and 5 safepoints (2.96 ms) for baseline.  282 CPU rows / 4,486 samples
  contain `bench.JmhBench.allocation` (including the array-allocation runtime
  frames), and the CPU diff has a positive allocation stack.
* **MCP protocol** — all four probes pass `initialize`, `tools/list` (23 tools),
  `configure_probes`, `capture_window`, overview, folded stacks and
  `query_sql` checks; `TARGET-ALIVE-DURING-CAPTURE` passes for every workload.

Limitations observed in this environment:

* TCG exposes no hardware PMU: every `perf_event_open` for cycles,
  instructions, LLC and branch misses returns `ENOENT`, so `pmu.available=false`
  with all counters/IPC `NULL` and that exact reason (never fabricated).  No
  `capture_c2c` was run in this demo; the overview reports `captured=false`,
  "no c2c capture recorded".  On this TCG guest the separate
  `scripts/c2c-vm-gate.sh` confirms `capture_c2c` returns `available=false`
  with reason "`perf c2c record -e list` failed (exit 255): failed: no PMU
  supports the memory events; vendor=amd, virtualization=hypervisor,
  perf_event_paranoid=Some(-1)" and zero hotspots.
* The guest overrides the JMH annotation's 6 measurement iterations with
  `-i 60` because `jcmd`/`jfr` are full JVM launches under TCG; combined with
  `JmhKeepAlive` this keeps the target alive for the complete capture.  JMH's
  own annotation defaults remain 2 warmup / 6 measurement iterations.
* JFR's auto-stop safety margin was raised from 5 s to 30 s: on TCG,
  `jcmd JFR.start` can take several seconds after the recording begins, and a
  10 s recording could auto-stop before the ~7 s BPF window ended, producing a
  zero-byte file.  A bounded flush wait after `JFR.stop` is also in place; a
  daemon log line now records the stopped file size.

## Phase 2 verification

```sh
bash scripts/phase2-vm-gate.sh
```

This builds `jprof`, the Phase 2 VM client example and the rootfs, boots the
host kernel with full guest capabilities, and runs InlineBench + `jprof daemon`
+ a Rust MCP client that spawns `jprof mcp` and drives real stdio JSON-RPC:
`initialize`, `notifications/initialized`, `tools/list`, `configure_probes`,
`capture_window`, `get_overview`, `get_folded_stacks`, `query_sql` (SELECT and
table-valued PRAGMA), `DROP TABLE`/`INSERT`/multi-statement rejection, then a
6 s capture killed part-way through by SIGKILLing the MCP client. A fresh MCP
client must still reach the daemon.

Observed root-VM run:

```text
GUEST-CAPS: CapEff: 000001ffffffffff
GUEST-PSI: cpu io irq memory
SESSION-ID: f863ade9-75d2-4643-b05d-46d6a6063306
CAPTURE: PASS duration_ms=3953.816503 dropped_events=0 cpu_samples=1508 psi_samples=12
OVERVIEW: PASS cpu_samples=1508 off_cpu_ms=6751.244933 dropped_events=0
FOLDED-STACKS: PASS lines=6 total_samples=1508 pruned_pct=5.2387267904509285
QUERY-SQL: PASS rows=1
DROP-REJECTED: PASS
INSERT-REJECTED: PASS
MID-CAPTURE-DETACH: PASS
PARTIAL-SESSION-PERSISTED: PASS
DAEMON-RESPONSIVE: PASS
PHASE2-CLIENT: PASS
PHASE2-GATE: PASS (root VM)
```

The daemon log shows the actual detach sequence:

```text
jprof daemon: client disconnected while capture active; cancelling
jprof daemon: probes detached: pid=163 cancelled=true cpu_keys=53 offcpu_keys=3
jprof daemon: client disconnected mid-capture: pid=163 cancelling and detaching probes
jprof daemon: persisted partial session 77a0852f-... after client disconnect (pid=163)
```

In the unprivileged container, `cargo test --workspace` covers the daemon/MCP
protocol with a real socket and real stdio; `capture_window` is asserted to
return a clean tool error (`CAP_BPF`/`EPERM`) rather than a fake session. The
Phase 2 success path is verified only in the root VM.

## Phase 3 verification

```sh
bash scripts/phase3-vm-gate.sh
```

The gate builds the Phase 3 MCP client and rootfs, boots the root QEMU guest,
creates a 32 MiB ext4 file, starts `jprof daemon`, and runs `IoBench` in fast
(page cache) and slow (`O_DIRECT` + `fsync`) modes. It then captures both
through real MCP calls and asserts:

- fast mode produces a large histogram with essentially no outlier rows
  (histogram counts >> SQLite rows),
- slow mode produces latency-gated outliers with stitched
  `block_latency_ns`, io-wq flags and symbolized submission stacks,
- `get_overview` p50/p95/p99 match independent SQL + interpolation, and
  `io_wq_fallback_count` is non-zero for the slow capture,
- `diff_sessions` (and `jprof diff`) report exact KPI deltas and
  positive/negative differential stacks, with `ipc = null`, plus the additive
  futex/handoff/custom-JFR/c2c blocks.

Observed root-VM run:

```text
GUEST-CAPS: CapEff: 000001ffffffffff
GUEST-IOURING-DISABLED: 0
TOOLS-LIST: PASS tools=7
FAST-CAPTURE: PASS session=... uring_completions=90979 outliers=0 hist_rows=6 io_wq=0
FAST-NOT-FLOODED: PASS histogram_completions=90979 outlier_rows=0
FAST-OVERVIEW: PASS p50_us=Some(1056.83) ... p99_us=Some(2040.09) max_us=Some(4096.0) io_wq=0
SLOW-CAPTURE: PASS session=... uring_completions=602 outliers=602 hist_rows=6 io_wq=60
SLOW-OUTLIERS: PASS returned=20 block_stitched=18 async_rows=1 stacks=20 db_block_stitched=541 db_async=60 db_stacks=602
OUTLIER-FIELDS: PASS opcode=22 latency_us=4657.4 block_latency_us=Some(3297.04) went_async_wq=false user_data=303
SLOW-OVERVIEW: PASS p50_us=Some(2283.61) ... p99_us=Some(4065.67) max_us=Some(8192.0) io_wq=60 outlier_count=602 page_cache=1 block_io=541
DIFF-SESSIONS: PASS cpu_delta=-281.0 offcpu_total_ms_delta=5131.42 p50_delta_us=1226.78 p99_delta_us=2025.59 io_wq_delta=60.0 ipc=Null positive_stacks=10 negative_stacks=10
CLI-DIFF: PASS
PHASE3-CLIENT: PASS
PHASE3-GATE: PASS (root VM)
```

Manual Phase 3 use:

```sh
. scripts/env.sh
# Record a native/JVM workload with io_uring + block probes:
jprof record --pid <pid> --duration 5 --db /tmp/jprof.db     --uring --block-io --uring-min-latency-us 500

# Compare two sessions:
jprof diff --db /tmp/jprof.db --baseline <fast-id> --candidate <slow-id>     --kind cpu --min-delta-pct 5
```

## Phase 1 verification

```sh
bash scripts/phase1-check.sh
```

What passes in this container:

- `cargo test --workspace` (148 tests: the 141 pre-existing plus 7 for the
  `METHOD_ENTER` parser/correlation and `submit_stack_source` schema upgrade): wire parser, timestamped address-reuse
  lookup, inline expansion with `[inlined]`, `bci -> file:line`, blazesym
  native resolution, schema/session round-trips, folded-stack aggregation,
  target-set/`pgid` validation, per-PID symbolization isolation, handoff
  percentile math/persistence, overview handoff KPIs, guardrails, and the
  `summarize` CLI.
- Live JVMTI capture from `InlineBench`: ~300 `METHOD_DEF` / ~295
  `METHOD_LOAD` records, up to 11 frames at one PC, with the verified
  innermost→outermost order
  (`chainJ ... chainA [inlined]; main`).
- Rust symbolizer reading that same live `/tmp/jprof-<pid>.jitbin` and
  producing `InlineBench.chainJ(InlineBench.java:91)[inlined] ...`
  `InlineBench.main(InlineBench.java:48)`.
- CO-RE `sampler.bpf.o` compiling with `perf_event`, `tp/sched/*`, and `.maps`
  sections.

The final live eBPF gate cannot run directly in this container:
`BPF_PROG_LOAD` returns `EPERM` (`CapEff=0`, `no-new-privs`,
`kernel.unprivileged_bpf_disabled=2`), so `scripts/phase1-check.sh` exits 2.

To run it anyway, `scripts/phase1-vm-gate.sh` builds a minimal ext4 rootfs and
boots the host kernel under QEMU/TCG with full guest capabilities. It runs
InlineBench + `jprof record --duration 5` + `jprof summarize` and asserts:

- `dropped_events: 0`,
- `InlineBench.main(InlineBench.java:48)` and
  `InlineBench.chainA..J(InlineBench.java:...) [inlined]`,
- native `libjvm.so`/`libc.so.6` frames and kernel `__x64_sys_*` frames.

Observed:

```text
GUEST-CAPS: CapEff: 000001ffffffffff
cpu:     5675 samples in 708 folded rows
off_cpu: 45 waits, 14457.807 ms blocked, 8 folded rows
dropped_events: 0
stack_failures: user=10 kernel=5530
InlineBench.main(InlineBench.java:48)
InlineBench.chainA(InlineBench.java:82)[inlined]
...
InlineBench.chainJ(InlineBench.java:96)[inlined]
PHASE1-GATE: PASS (root VM)
```

`stack_failures` is a separate diagnostic (a missing stack dimension is not a
lost sample). Kernel-stack availability is low under TCG; samples are still
counted and kernel frames do appear in the captured stacks.

## Phase 0 verification

```sh
bash scripts/phase0-gate.sh
```

The script builds the agent from scratch, builds the CLI, compiles
`InlineBench`, launches it with the required flags:

```text
-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions
-XX:+DebugNonSafepoints -agentpath:agent-jvmti/build/libjprof_agent.so
```

then runs `jprof env <pid> --db .toolchain/scratch/phase0.db`, reads the rows
back with SQLite, and prints them. Expected tail: `PHASE0-GATE: PASS`.

## Quick manual use

```sh
. scripts/env.sh
javac -d /tmp bench-java/InlineBench.java
java -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
     -XX:+DebugNonSafepoints \
     -agentpath:$PWD/agent-jvmti/build/libjprof_agent.so \
     -cp /tmp InlineBench 300 /tmp &

# For an FFM/io_uring workload, additionally capture the Java boundary that
# frame-pointer unwinding loses (optional, additive METHOD_ENTER records):
#   -agentpath:$PWD/agent-jvmti/build/libjprof_agent.so=\
#     break=com.example.NativeCall.submit;com.example.NativeCall.enter
jprof env $! --db /tmp/jprof.db --label demo

# Pre-flight the host (capabilities, BTF, PMU, c2c, JVM/agent, paths):
# jprof doctor --json

# Needs CAP_BPF + CAP_PERFMON (or root) for the capture:
jprof record --pid $! --duration 5 --db /tmp/jprof.db --label demo
jprof summarize --db /tmp/jprof.db --session <id>

# Multi-PID IPC (both sides of a pipe/socket on one timeline):
# jprof record --pid <producer> --pid <consumer> --duration 5 --db /tmp/jprof.db

# Cache-line contention / false sharing (perf c2c; graceful unavailability in VMs):
# jprof c2c --pid <pid> --duration 3 --db /tmp/jprof.db

# Phase 2: daemon + MCP (capture still needs CAP_BPF/CAP_PERFMON):
jprof daemon --socket /tmp/jprof-daemon.sock --db /tmp/jprof.db &
jprof mcp --socket /tmp/jprof-daemon.sock
# then speak MCP JSON-RPC on stdin, e.g.
# {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
# {"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

---

## Local-development upgrades

### Hardware/clock guardrails

`capture_window` snapshots the host clocksource, every online CPU's
`scaling_governor`, and the target PID/TID `sched_getaffinity` masks plus NUMA
node placement **before** the BPF window. The snapshot lives in
`session_metadata` under key `hardware` (the same JSON is mirrored in
`config_json.hardware` for older readers). `diff_sessions.warnings` is explicit:

- `clocksource_not_tsc` — e.g. `hpet`, whose resolution can skew
  sub-microsecond latency/handoff measurements;
- `non_performance_governor` / `governor_unavailable` — active CPUs not on
  `performance`, or the cpufreq file missing;
- `governor_mismatch` / `affinity_mismatch` — baseline and candidate were not
  measured under the same conditions;
- `hardware_metadata_unavailable` — the guardrail could not be evaluated, which
  must not be read as "clean".

### JIT machine-code disassembly

The JVMTI agent writes an additive `METHOD_CODE` record (type 5) after the
matching `METHOD_LOAD`, bounded to non-JDK application methods by default, with
`include=pkg` to narrow and a 256 KiB/region + 16 MiB/process budget.
`jprof-symbolizer` decodes the bytes with `iced-x86` 1.22.0, annotating every
instruction with the innermost JVMTI inline frame and BCI/line, and classifies
bounds checks, memory barriers, safepoint polls and null checks. Hot methods
are disassembled at capture persistence into `method_asm`; `get_method_asm`
returns the persisted result (or falls back to a still-existing
`/tmp/jprof-<pid>.jitbin`). `diff_sessions.method_asm` compares instruction and
feature counts plus key-instruction text for methods present in both sessions.
A method whose code bytes were not captured is `available:false` with a reason
and SQL `NULL` counts, never a zero-instruction measurement.

### JEP 509 CPU-time samples

Linux targets on JDK 25+ get `+jdk.CPUTimeSample#enabled=true` (throttle 10 ms)
and `+jdk.CPUTimeSamplesLost#enabled=true` in the `JFR.start` settings; the
print list only includes those types for a JDK that can emit them. Parsed
stacks (Java frames plus native FFM frames executed on the sampled thread) and
the summed `lostSamples` counter appear as `jfr.cputime` in `get_jfr` and as
`get_folded_stacks(kind="jfr_cpu")`. The sample count is the weight; no
per-sample nanoseconds are synthesized. `break=` remains the opt-in fallback
for Java-boundary capture.

### `jprof run` and JMH

`jprof run --duration --delay --filter --label -- <command...>` injects
`JAVA_TOOL_OPTIONS`, waits, calls the daemon's `capture_window`, and prints the
summary plus session id. The agent's `filter=pkg` is a positive main-class
selector: only a JVM whose main class matches keeps profiling, so wrapper JVMs
(Gradle/Maven daemons) disable the agent before any `.jitbin` is created. `jmh-jprof/` is an
`ExternalProfiler`: it injects the agent, starts capture after the estimated
warmup, stops it through the daemon `stop_capture` RPC at the end of the
measurement iterations, and attaches `@Param` values and primary/secondary JMH
scores with `annotate_session`. `list_sessions` exposes that block as
`benchmark`; `diff_sessions.benchmark` compares scores, units and params.

### IpcRing feedback follow-up

The 2026-12-10 IpcRing report asked for TLB visibility, mapping-based c2c
attribution, an instrumented-run warning and a single global reason for
unsupported counters. Those are now part of the capture/read path:

- **dTLB PMU counters.** `PmuCounter` adds `dTLB-loads` (cache DTLB, READ,
  ACCESS), `dTLB-load-misses` (READ, MISS) and `dTLB-store-misses` (WRITE,
  MISS). They are collected per thread alongside cycles/instructions/LLC/
  branch misses, persisted in `pmu_windows.dtlb_*`, exposed per-thread, aggregated per
  target process (`get_pmu.processes`/`top_processes`), and diffed as `dtlb_loads`/`dtlb_load_misses`/
  `dtlb_store_misses` plus `dtlb_load_miss_rate`. An unsupported event (for
  example `dTLB-store-misses` on this AMD host) is SQL `NULL` with a reason,
  never zero.
- **One global unavailability map.** `get_pmu.unavailable_counters` (and
  `sessions.config_json.pmu.unavailable_counters`) maps each unsupported
  counter to its reason once. `reason` names the unavailable counter keys
  instead of repeating every errno per thread.
- **Instrumented-run marking.** `get_pmu.instrumentation`,
  `list_sessions[].instrumentation` and `capture_window.instrumentation`
  report `jfr_enabled`, `method_timing_enabled`, `pmu_instrumented` and a
  concrete reason. `diff_sessions.instrumentation.pmu_comparable` is `false`
  and `warnings` contains `instrumented_pmu` when either side used JFR or
  JEP 520 method timing. `jprof record` prints a warning when
  `--jfr-method` is set; `jprof summarize` prints `[instrumentation] WARNING`.
- **c2c mapping groups.** `get_c2c_hotspots.mapping_groups` groups rows by
  backing `/proc/<pid>/maps` path and PID, with `mapping_kind`
  (`shared_memory`, `anonymous`, `native_library`, `file`, ...), offsets,
  HITM totals, loads/stores and resolved Java methods. This remains useful when
  `java_method` is unavailable. `java_mapping` reports `available:false` with
  the reason (usually a missing `/tmp/jprof-<pid>.jitbin`) and the daemon logs
  one warning; a raw JIT-address row still maps to "ring data + offset" via
  the group.
