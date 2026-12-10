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

For io_uring and block I/O add `enable_uring:true, enable_block_io:true,
uring_min_latency_us:1000`. For multi-process IPC use `pids:[a,b]` or `pgid`.
For a symbol, tracepoint or USDT probe, add a `custom_probes` array (see
[CUSTOM_PROBES.md](CUSTOM_PROBES.md)); `jprof record --probe-spec file.json` is
the CLI equivalent.
For full Java submit stacks through FFM stubs, launch the target with
`-agentpath:...=break=com.example.Submit.method`.

## 6. Read the session

Start with `get_session_details(session_id)`. It returns the bounded complete
picture: session/config, environment, folded totals, PSI, PMU, JFR (including
execution/allocation samples, monitor contention and virtual-thread pinning),
handoffs, io_uring histograms/outlier aggregates, c2c, and method count.

| Question | Tool |
|---|---|
| What sessions exist? | `list_sessions` |
| Complete session picture | `get_session_details` |
| CPU/off-CPU/futex hot stacks | `get_folded_stacks` (`kind`, `min_pct`) |
| Slow io_uring operations | `get_uring_outliers`, `get_outlier_stacks` |
| Java hot methods/stacks | `get_jfr` |
| IPC/hardware counters | `get_pmu` |
| Producer→consumer wakeup latency | `get_handoffs` |
| Custom probe definitions/counts | `get_custom_probes` |
| Custom probe stacks | `get_custom_probe_stacks` |
| Custom probe argument histogram | `get_custom_probe_histograms` |
| Custom probe entry→exit latency | `get_custom_probe_latency` |
| Custom probe slow pairs | `get_custom_probe_outliers` |
| PSI pressure | `get_psi` |
| Method metadata | `get_methods` |
| Cache-line contention | `get_c2c_hotspots`, `capture_c2c` |
| Compare two runs | `diff_sessions` |
| Raw table access | `query_sql` (read-only, 200 rows, 2 s) |

## 7. Interpret

- Folded stacks are bottom→top; `[inlined]` and `(File.java:line)` are
  intentional. `kind` is `cpu`, `off_cpu`, `syscall`, or `futex`.
- `dropped_events > 0` means individual outlier/ring records were lost. It does
  not automatically mean histograms are incomplete.
- `pmu.available:false` and c2c `available:false` are real answers, not zeros.
  They are common in VMs; run on a host with PMU access for IPC/HITM.
- `submit_stack_source` says whether an outlier stack came from BPF unwinding or
  a JVMTI method-entry capture (`jvmti-entry`).
- c2c hotspots carry `code_addr` and, when `/tmp/jprof-<pid>.jitbin` exists,
  `java_method` resolved from the JIT log. If the address is not live JIT code
  (or the agent was not used), `java_method` is `null` and the native
  `[JIT] tid` symbol remains; counts are never reduced by the mapping.
- `get_jfr` exposes four Java views: `execution_samples` (self/inclusive
  methods), `allocation_samples` (sampled weight by class/stack/thread),
  `monitor_enter` (contended-monitor duration), and `virtual_thread_pinned`
  (pinned duration/reason/carrier). `available:false` with a reason means the
  event was absent or below its `profile.jfc` threshold, not zero cost.
  Allocation `weight_bytes` is a sampled estimate, not exact bytes.
- Multi-JVM `methods` rows can collide on `jmethodID`; folded stack text is
  always resolved per process.

## 8. Troubleshooting

| Symptom | Cause |
|---|---|
| `BPF_PROG_LOAD: EPERM` | daemon lacks `CAP_BPF`/`CAP_PERFMON` |
| `perf_event_open: ...` in PMU | hardware PMU unavailable (VM/cloud); run `jprof doctor` |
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
