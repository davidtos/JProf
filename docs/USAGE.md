# jprof usage guide

jprof profiles JVM and mixed Java/native Linux workloads and stores each run in
one SQLite session. A privileged daemon collects; an unprivileged MCP server
exposes the data. This guide is the short entry point. `README.md` is the setup guide; `REFERENCE.md` is the full
development reference and `SPEC.md` holds the data contracts. For DPDK,
AF_XDP and process-to-process IPC coverage, see
[WORKLOADS.md](WORKLOADS.md). For declarative uprobe/kprobe/tracepoint/USDT
probes, see [CUSTOM_PROBES.md](CUSTOM_PROBES.md).

## 1. Build

```sh
. scripts/env.sh          # project-local toolchain on this machine
cargo build --release -p jprof-cli
cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release
cmake --build agent-jvmti/build --parallel
```

`jprof` is `target/release/jprof`; the JVMTI agent is
`agent-jvmti/build/libjprof_agent.so`.  For a different benchmark machine, build
a portable bundle with `bash scripts/package-release.sh` and follow
[REMOTE.md](REMOTE.md).

## 2. Check the host

```sh
jprof doctor                 # human PASS/WARN/FAIL summary
jprof doctor --json          # one JSON object
jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
             --agent /usr/local/lib/jprof/libjprof_agent.so
```

It checks the kernel release, `/sys/kernel/btf/vmlinux`, tracefs, required
tracepoints, `kernel.io_uring_disabled`, `kernel.unprivileged_bpf_disabled`,
`kernel.perf_event_paranoid`, effective capabilities from
`/proc/self/status`, root, CPU vendor/virtualization, a real PMU probe, the
`perf c2c` probe (with reason), `JAVA_HOME`/`java`/`jcmd`/JVMTI headers/agent,
a real `io_uring_setup`+`close` call, and socket/DB writability.

`DOCTOR: PASS|WARN|FAIL` is the last human line; exit code is `0` for
PASS/WARN and `1` for FAIL. PMU/c2c unavailability is WARN with a concrete
reason. Capability/path checks describe the current euid; run doctor as the
daemon user (or use the systemd service) when validating a deployment.

The end-to-end smoke test is:

```sh
bash scripts/baremetal-check.sh
cat baremetal-report/baremetal-summary.txt     # BAREMETAL: PASS|WARN|FAIL
```

It builds, runs doctor, starts a daemon on a writable socket/DB under
`baremetal-report/`, launches `InlineBench` with the agent flags, captures
~5 s with CPU/off-CPU/futex/JFR/PMU, runs a bounded c2c capture, and writes
JSON + human summaries. Expected PMU/c2c unavailability is WARN, never a fake
counter.

## 3. Start the target JVM

```sh
java -XX:+PreserveFramePointer \
     -XX:+UnlockDiagnosticVMOptions \
     -XX:+DebugNonSafepoints \
     -agentpath:$PWD/agent-jvmti/build/libjprof_agent.so \
     -cp ... YourMain
```

`jprof env` also needs `jcmd` available (`JAVA_HOME/bin/jcmd`).

If the daemon is already running, `jprof run` does the launch and capture in
one step:

```sh
jprof run --duration 15 --delay 3 --label baseline -- java -jar bench.jar
```

It injects the four JVM flags through `JAVA_TOOL_OPTIONS`, waits `--delay`
seconds, calls `capture_window` over the daemon socket, and prints the session
id plus a CPU summary. Add `--filter com.example.Bench` to profile only the JVM
whose main class matches: wrapper JVMs started under `JAVA_TOOL_OPTIONS`
(Gradle/Maven daemons) disable the agent before writing a `.jitbin`. Prefix the
value with `!` to exclude a wrapper instead (for example `--filter '!org.gradle'`).

### JMH

`jmh-jprof/` provides an `ExternalProfiler`:

```java
Options options = new OptionsBuilder()
    .include(MyBench.class.getSimpleName())
    .addProfiler(JprofProfiler.class, "socket=/run/jprof/daemon.sock")
    .build();
```

It injects the agent, starts the capture after the warmup estimate, stops it at
the end of the measurement iterations, and attaches the benchmark `@Param`
values plus primary/secondary scores to the session. `list_sessions` shows the
scores as `benchmark`, and `diff_sessions.benchmark` compares them with the
profiler deltas.

## 4. Start the daemon and MCP server

```sh
jprof daemon --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
             --socket-group jprof --socket-mode 0660
jprof mcp --socket /run/jprof/daemon.sock
```

`jprof daemon` needs `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` (or root).
`jprof mcp` needs no privileges: it only needs read/write access to the
socket. Add the client user to the daemon's group (`usermod -aG jprof alice`,
then re-login) so the default `0660` socket works. `--socket-group` needs
privilege to `chown`; systemd runs the daemon as `jprof:jprof` so it is a
no-op change. If `/run` is read-only, pass a writable `--socket` to both
commands.

For a production install with a dedicated user, ambient capabilities,
systemd hardening, SELinux/AppArmor notes, and an operator checklist, see
[DEPLOYMENT.md](DEPLOYMENT.md) and `scripts/install-systemd.sh`.

MCP client configuration is a stdio command:

```json
{ "command": "jprof", "args": ["mcp", "--socket", "/run/jprof/daemon.sock"] }
```

## 5. Capture

From an MCP client, a minimal CPU/JFR capture is:

```json
{"name":"configure_probes","arguments":{"pid":1234,"sample_hz":999,"enable_offcpu":true,"enable_futex":true}}
{"name":"capture_window","arguments":{"duration_sec":5,"label":"checkout","enable_jfr":true}}
```

For an application that emits its own JFR events, add exact event names; the
target must have loaded/registered the event class before the capture:

```json
{"name":"capture_window","arguments":{
  "duration_sec":5,"enable_jfr":true,
  "jfr_events":["com.example.QueueEnqueue","com.example.QueueDequeue"]
}}
```

The aggregate is returned under `get_jfr` → `custom_events`.

To measure start→end residence, add pairing specs. The two event types are
added to the custom-event capture automatically:

```json
{"name":"capture_window","arguments":{
  "duration_sec":5,"enable_jfr":true,
  "jfr_pairs":[{
    "name":"ring",
    "start_event":"com.example.QueueEnqueue",
    "end_event":"com.example.QueueDequeue",
    "key_fields":["queue","seq"]
  }]
}}
```

The same specs can be supplied to the CLI with
`jprof record --jfr-pair-spec pairs.json ...`; the file is a JSON array or an
object with a `pairs` array. Results are under `get_jfr` → `custom_pairs`.

For a periodic metric such as queue depth or backlog, add a time-series recipe.
The event type is added automatically; `group_by` splits by queue:

```json
{"name":"capture_window","arguments":{
  "duration_sec":5,"enable_jfr":true,
  "jfr_series":[{
    "name":"backlog",
    "event":"com.example.QueueStats",
    "field":"backlogBytes",
    "group_by":"queue",
    "bucket_ms":100
  }]
}}
```

CLI: `jprof record --jfr-series series.json ...` (a JSON array or an object
with a `series` array). Results are under `get_jfr` → `custom_series`.

For io_uring and block I/O add `enable_uring:true, enable_block_io:true,
uring_min_latency_us:1000`. For multi-process IPC use `pids:[a,b]` or `pgid`.
For syscall latency add `syscalls:["futex","clock_gettime","sched_yield"]`
(thread-scoped enter/exit pairs; results via `get_syscalls`). Stack capture is
off by default; set `syscall_stacks:true` only when you need outlier stacks.
For a symbol, tracepoint or USDT probe, add a `custom_probes` array (see
[CUSTOM_PROBES.md](CUSTOM_PROBES.md)); `jprof record --probe-spec file.json` is
the CLI equivalent.
For full Java submit stacks through FFM stubs, launch the target with
`-agentpath:...=break=com.example.Submit.method`.

## 6. Read the session

Start with `get_session_details(session_id)`. It returns the bounded complete
picture: session/config, environment, folded totals, PSI, PMU, JFR (including
execution/allocation samples, monitor contention, virtual-thread pinning and
generic custom-event aggregates), handoffs, io_uring histograms/outlier
aggregates, c2c, and method count.

| Question | Tool |
|---|---|
| What sessions exist? | `list_sessions` |
| Complete session picture | `get_session_details` |
| CPU/off-CPU/futex hot stacks | `get_folded_stacks` (`kind`, `min_pct`) |
| Slow io_uring operations | `get_uring_outliers`, `get_outlier_stacks` |
| Java hot methods/stacks | `get_jfr` |
| CPU-time stacks incl. native FFM | `get_jfr` (`cputime`), `get_folded_stacks` (`kind: "jfr_cpu"`) |
| Heap live usage / leak suspects | `get_jfr` (`heap`) |
| Application JFR event aggregates | `get_jfr` (`custom_events`) |
| Application start/end residence | `get_jfr` (`custom_pairs`) |
| Application metric over time | `get_jfr` (`custom_series`) |
| IPC/hardware counters | `get_pmu` (aggregate + per-thread + per-process; cycles/instructions/LLC/branch misses/dTLB) |
| OS CPU time / context switches | `get_cpu_accounting` (per-thread utime/stime + ctxt switches) |
| Producer→consumer wakeup latency | `get_handoffs` |
| Syscall count/latency | `get_syscalls` (per-syscall + per-thread slices) |
| Custom probe definitions/counts | `get_custom_probes` |
| Custom probe stacks | `get_custom_probe_stacks` |
| Custom probe argument histogram | `get_custom_probe_histograms` |
| Custom probe entry→exit latency | `get_custom_probe_latency` |
| Custom probe slow pairs | `get_custom_probe_outliers` |
| PSI pressure | `get_psi` |
| Method metadata | `get_methods` |
| JIT machine code / inline BCI | `get_method_asm` (persisted hot methods; live `.jitbin` fallback) |
| Cache-line contention | `get_c2c_hotspots` (`mapping_groups`, `java_mapping`), `capture_c2c` |
| External counters (ring occupancy, queue depth) | `jprof sample` → `get_series` (or `jprof series --db … --session …`) |
| Compare two runs | `diff_sessions` (CPU, off-CPU, futex, handoffs, syscalls, per-thread PMU + dTLB, OS CPU accounting, custom JFR pairs, c2c + mapping groups, hot-method assembly, JMH scores, hardware/clock and instrumentation warnings) |
| Raw table access | `query_sql` (read-only, 200 rows, 2 s) |

## 7. Interpret

- Folded stacks are bottom→top; `[inlined]` and `(File.java:line)` are
  intentional. `kind` is `cpu`, `off_cpu`, `syscall`, `futex`, or `jfr_cpu`
  (the JEP 509 CPU-time view).
- `dropped_events > 0` means individual outlier/ring records were lost. It does
  not automatically mean histograms are incomplete.
- `pmu.available:false` and c2c `available:false` are real answers, not zeros.
  They are common in VMs; run on a host with PMU access for IPC/HITM.
- `get_pmu` now includes `dTLB-loads`/`dTLB-load-misses`/`dTLB-store-misses`
  where the host exposes them. Unsupported counters are `null`; their reasons
  are in one top-level `unavailable_counters` map, not repeated per thread.
- `get_pmu.instrumentation.pmu_instrumented` is `true` when JFR or JEP 520
  method timing was enabled. Treat those PMU/throughput rows as instrumented;
  `diff_sessions.warnings` emits `instrumented_pmu` and
  `diff_sessions.instrumentation.pmu_comparable` is `false`.
- `get_c2c_hotspots.mapping_groups` aggregates HITM by backing mapping
  (ring `/dev/shm`, JVM heap, native library, anonymous) with offsets, so a row
  still says "ring data + 0x180" when `java_method` cannot be resolved.
  `java_mapping.available:false` carries the reason (usually a missing
  `/tmp/jprof-<pid>.jitbin`); HITM counts remain valid.
- `get_series` returns what an external collector pushed with `jprof sample`
  (`jprof series` prints the same data from the CLI):
  ring head/tail distance, occupancy, wraps or any other sampled `u64`,
  with min/p50/p95/p99/max/mean/last. The
  sampler is workload-agnostic — `examples/spsc-ring.json` is just a layout
  (offsets + `(tail - head) mod capacity`). It samples, so a fast ring turns
  over between polls: use it for occupancy/backpressure, not per-message
  residence (use JFR pairs or app-side histograms for that). `available:false`
  means no collector ran; a short read aborts the sampler instead of writing a
  zero.
- A single c2c window is directional. Use `capture_c2c` with `repeat: 5` (CLI
  `--repeat 5`) for a `repeat` block with `hitm_per_sec`, the run-to-run
  `run_rate_stats` range, and `groups[].consistent`. Only quote a hotspot as an
  attribution when `consistent` is `true`; persisted rows are summed across
  runs, so `hitm_per_sec` (not the row count) is the comparable number.
- In `diff_sessions`, read `c2c.repeat.comparable` first (needs >= 2 completed
  runs on both sides). A `stopped` transition — the mapping was consistent
  before and is not now — is the strongest "the fix worked" signal; a
  `started` transition is a regression. `c2c_repeat_one_sided` /
  `c2c_repeat_insufficient` in `warnings` mean the comparison is a point
  sample, not evidence.
- `submit_stack_source` says whether an outlier stack came from BPF unwinding or
  a JVMTI method-entry capture (`jvmti-entry`).
- c2c hotspots carry `code_addr` and, when `/tmp/jprof-<pid>.jitbin` exists,
  `java_method` resolved from the JIT log. If the address is not live JIT code
  (or the agent was not used), `java_method` is `null` and the native
  `[JIT] tid` symbol remains; counts are never reduced by the mapping.
  `mapping`/`mapping_offset` are a best-effort `/proc/<pid>/maps` resolution of
  the cacheline (for example `/dev/shm/ring` + offset); `null` means unresolved,
  not absent contention.
- `get_pmu.threads` and `top_threads` split the same real counters by tid;
  `get_pmu` aggregate values remain available for cross-checking. Null
  per-thread counters mean unavailable, not zero.
- `get_cpu_accounting` is kernel accounting, not hardware cycles: `utime`/
  `stime` are `/proc/<tid>/stat` snapshot deltas over the window and context
  switches come from `/proc/<tid>/status`. Threads that started or exited
  inside the window are counted in `meta`, not listed; `null` switches mean the
  status file was unreadable. Compare it with `get_pmu` (cycles) and
  off-CPU/futex (blocked time).
- `get_syscalls` reports the built-in syscall profile. It only sees real
  syscalls: a vDSO `clock_gettime` does not appear. `orphan_ends` are exits
  whose enter was missed; they are diagnostic, not fabricated latency.
  `threads` holds the top 8 tids per syscall by total time (count/avg/max with
  tgid and name); a pair is charged to the thread that completed it, and
  `threads_truncated`/`thread_rows_dropped` report the bounds.
- `get_jfr` exposes the standard Java views: `execution_samples`
  (self/inclusive methods), `allocation_samples` (sampled weight by
  class/stack/thread), `monitor_enter` (contended-monitor duration),
  `virtual_thread_pinned` (pinned duration/reason/carrier), `heap`
  (live memory/GC and old-object leak suspects), plus `custom_events` for
  arbitrary event types requested with `jfr_events`/`--jfr-event`, and
  `custom_pairs` for configured start/end residence, and `custom_series` for
  bounded per-group numeric time series (`jfr_series`/`--jfr-series`).
  `available:false` with a reason means the event was absent or below its
  `profile.jfc` threshold, not zero cost. Allocation `weight_bytes` is a
  sampled estimate, not exact bytes. On Linux with JDK 25+,
  `cputime` carries JEP 509 `jdk.CPUTimeSample` stacks that include native FFM
  frames plus `lost_samples` from `jdk.CPUTimeSamplesLost`; the same folded
  stacks are available from `get_folded_stacks` with `kind: "jfr_cpu"`.
  Sample count is the weight — JFR attaches no per-sample duration, so no
  nanoseconds are invented.
- `diff_sessions.warnings` is explicit: a non-TSC clocksource, a non-
  `performance` active CPU governor, or mismatched baseline/candidate governor
  or affinity masks each produce a warning. `hardware.baseline_available:false`
  means that guardrail could not be checked, not that it passed.
- `get_method_asm` returns persisted disassembly for hot methods. Instructions
  carry the JVMTI inline Java frame and BCI; `bounds_checks`,
  `memory_barriers`, `safepoint_polls` and `null_checks` are decoded-prefix
  counts. A method without code bytes is `available:false` with a reason.
- `heap.memory_series` and `heap.gc_series` are bounded timelines (up to 256
  points each), so a capture shows whether usage is climbing, sawtoothing, or
  dropping after GC. `series_truncated` is explicit when older points were
  dropped. The CLI `summarize` prints the last five points.
- `heap.old_object_samples` is a sampled leak-suspect view. `object_size` is
  shallow size, not retained size; the tool does not force a heap dump. Heap
  memory `last` values in a multi-JVM aggregate are parse-order dependent; use
  `per_jvm` for per-process detail.
- `custom_events.event_types` is schema-free: per event it reports
  `event_count`, field types, bounded scalar top values, and integer
  min/max/sum. It is a bounded discovery aggregate, not a full event log; the
  target must load the event class before `JFR.start`.
- `custom_pairs.pairs.<name>` reports matched pairs, unmatched starts/ends,
  missing keys/timestamps, overwrites, in-flight overflows, a log2 latency
  histogram, p50/p99/avg/max, and the slowest 10 pairs with their key values.
  The default timestamp is JFR `startTime`; use `timestamp_field` only when the
  field is a comparable epoch/numeric value on both sides.
- `custom_series.series.<name>` is a per-group, per-bucket aggregate of one
  integer field: `count/min/max/sum/avg/last` per bucket, with group totals.
  Buckets are sparse: a missing bucket means no sample, not zero. Integer-only;
  nulls/floats/strings are counted separately and never coerced. For queue
  occupancy, group by the queue field and read the group's `max`/`last` plus
  the bucket curve; for backpressure, use a delta field such as `parksDelta`.
- Multi-JVM `methods` rows can collide on `jmethodID`; folded stack text is
  always resolved per process.

## 8. Troubleshooting

| Symptom | Cause |
|---|---|
| `BPF_PROG_LOAD: EPERM` | daemon lacks `CAP_BPF`/`CAP_PERFMON` |
| `perf_event_open: ...` in PMU | hardware PMU unavailable (VM/cloud); run `jprof doctor` |
| `dTLB-*` counters `NULL` | host/kernel does not expose the cache event; read `get_pmu.unavailable_counters` once |
| `instrumented_pmu` warning | JFR/method timing was enabled; keep a clean PMU-only run for headline numbers |
| `no PMU supports the memory events` | `perf c2c`/HITM unsupported |
| capture fails with missing jitbin | target not started with the agent |
| `query_sql` rejects SQL | only one read-only SELECT/WITH/table PRAGMA is allowed |
| no outliers | `uring_min_latency_us` above all latencies, or probe not enabled |
| `jprof doctor` FAIL capabilities | daemon lacks CAP_BPF/CAP_PERFMON/CAP_SYS_PTRACE |
| MCP `Permission denied` | client not in the jprof group, or socket mode too tight |

## 9. AI agents

The project-local DSH skill at `.dsh/skills/jprof/SKILL.md` gives agents the
capture recipes, tool map, interpretation rules, and pitfalls. Load it when a
task involves profiling a JVM or mixed Java/native Linux workload with jprof.
