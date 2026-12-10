---
name: jprof
description: Use when profiling JVM or mixed Java/native Linux workloads with jprof — CPU/off-CPU stacks with JVMTI [inlined] frames, futex contention, io_uring/block I/O latency, PSI, PMU, JFR execution/allocation/monitor/pinning samples, multi-process IPC handoffs, or cache-line contention — and when querying jprof sessions through its MCP server. Covers capture setup, tool selection, interpretation, and known limitations.
---

# jprof via MCP

jprof profiles a live Linux process (usually a JVM) and stores one SQLite
session. A privileged daemon attaches eBPF/JVMTI/JFR; an unprivileged MCP
stdio server exposes the data.

## Before you profile

- Run `jprof doctor` first. It checks kernel/BTF/tracefs, tracepoints, sysctls,
  effective capabilities, CPU/PMU/c2c (real probes with reasons), JVM/JVMTI/
  agent, a real `io_uring_setup`+`close`, and socket/DB writability. `--json`
  is machine-readable; the human report ends with `DOCTOR: PASS|WARN|FAIL`
  (exit 1 on FAIL; PMU/c2c unavailability is WARN, never fake data).
- jprof itself needs `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_PTRACE` (or root)
  for live capture. A VM without those can inspect an existing DB but cannot
  capture. `CAP_SYS_ADMIN` is optional on kernel >= 5.8.
- For an end-to-end host check run `bash scripts/baremetal-check.sh`; it writes
  `baremetal-report/` (`baremetal-summary.json`, human `.txt`, doctor, capture,
  c2c) and ends with `BAREMETAL: PASS|WARN|FAIL`.
- Production install: `scripts/install-systemd.sh` + `docs/DEPLOYMENT.md`.
  The daemon runs as the dedicated `jprof` user with ambient
  `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_PTRACE`, socket `/run/jprof/daemon.sock`
  (`jprof:jprof`, `0660`). Unprivileged MCP clients join the `jprof` group;
  `jprof mcp` needs no capabilities, only socket access.
- Remote benchmark host: build `scripts/package-release.sh`, install the
  bundle with `--service-user "$USER"` (same user as the benchmark JVM, needed
  for JFR and `/tmp/jprof-<pid>.jitbin`), then point the MCP client at
  `ssh -T bench-host /usr/local/bin/jprof mcp --socket /run/jprof/daemon.sock`.
  See `docs/REMOTE.md`.  Copy the DB back and run a local read-only daemon for
  offline analysis.
- Run the target JVM with:
  `-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints -agentpath:/path/libjprof_agent.so`
- JMX/attach (`jcmd`) must work for the target; `jprof env` needs it.
- One clock is used everywhere: `CLOCK_MONOTONIC`.

## Launch

```sh
jprof daemon --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
             --socket-group jprof --socket-mode 0660
jprof mcp --socket /run/jprof/daemon.sock        # MCP over stdio
```

If `/run` is not writable, use any writable socket path and pass the same
`--socket` to both commands. `--socket-group`/`--socket-mode` control who can
connect; `jprof mcp` itself needs no capabilities. The MCP client launches
`jprof mcp` as a stdio server and speaks newline-delimited JSON-RPC 2.0.

## Tools (25)

Capture:
- `configure_probes(pid?|pids?|pgid?, sample_hz?, tids?, enable_offcpu?, enable_uring?, enable_block_io?, enable_futex?, uring_min_latency_us?)`
- `capture_window(duration_sec, pid?, label?, auto_c2c?, enable_jfr?, jfr_methods?)`
- `capture_c2c(pid?|pids?|pgid?, duration_sec, ...)`
- `diff_sessions(baseline_id, candidate_id, kind?, min_delta_pct?)`

Inspect:
- `list_sessions(limit?, offset?, label?)`
- `get_session_details(session_id)` — best first call; includes env, PMU, JFR,
  folded totals, PSI, handoffs, io_uring summary/outliers, c2c, method count.
- `get_overview`, `get_folded_stacks(kind, thread_filter?, frame_prefix?, min_pct?)`
  (`kind` also accepts `jfr_cpu` for JEP 509 CPU-time stacks)
- `get_pmu`, `get_jfr`, `get_handoffs`, `get_syscalls`, `get_cpu_accounting`,
  `get_psi`, `get_methods`, `get_method_asm(session_id, method)`
  (`get_jfr` includes `execution_samples`, `allocation_samples`,
  `monitor_enter`, `virtual_thread_pinned`, `heap`, `custom_events`,
  `custom_pairs` and `custom_series`)
- `get_custom_probes`, `get_custom_probe_stacks`, `get_custom_probe_histograms`,
  `get_custom_probe_latency`, `get_custom_probe_outliers`
- `get_uring_outliers(limit?, offset?)`, `get_outlier_stacks`
- `get_c2c_hotspots`
- `query_sql(session_id, sql)` — read-only, single SELECT/WITH/table-valued
  PRAGMA, max 200 rows, 2 s timeout.

## Capture recipes

- CPU + Java inline: `configure_probes({pid, sample_hz:999, enable_offcpu:true, enable_futex:true})`
  then `capture_window({duration_sec:5, enable_jfr:true})`.
- io_uring/block I/O: add `enable_uring:true, enable_block_io:true,
  uring_min_latency_us:1000`. Only ops at/above the threshold are stored
  individually; histograms cover all.
- Multi-process IPC: `configure_probes({pids:[producer,consumer]})` or `pgid`.
  `get_handoffs` reports producer→consumer wakeup-to-switch latency.
- Custom probes: add `custom_probes:[...]` to `configure_probes` for
  uprobe/uretprobe, kprobe/kretprobe, tracepoint/raw tracepoint or USDT with
  typed args, filters, an argument histogram and a start/end latency pair.
  Only one raw tracepoint per capture; see `docs/CUSTOM_PROBES.md`.
- Cache-line contention: `capture_c2c` (or `auto_c2c:true` with PMU data).
  Intel PEBS/AMD IBS only; VMs usually return `available:false` with a reason.
  When the target ran with the JVMTI agent, hotspots also carry `code_addr` and
  `java_method` resolved from the JIT log; otherwise `java_method` is null and
  the native `[JIT] tid` symbol remains.
- Full Java stack through FFM stubs: start the target with
  `-agentpath:...=break=com.example.Class.method`. jprof records the Java stack
  at entry and joins it to the io_uring outlier by tid/time. This bypasses
  frame-pointer unwinding and is opt-in (it instruments the method).

## Analysis workflow

1. `get_session_details(session_id)` for the complete bounded picture.
2. `get_overview` for KPIs and top threads.
3. `get_folded_stacks(kind:"cpu"|"off_cpu"|"futex"|"jfr_cpu", min_pct:0.5)` for hot
   stacks; `[inlined]` and `file:line` are intentional.
4. `get_outlier_stacks` / `get_uring_outliers` for slow I/O; check
   `submit_stack_source` and `submit_stack_sources` (BPF vs JVMTI entry).
5. `get_jfr` for Java self/inclusive methods, execution stacks, allocation
   sites, monitor contention, virtual-thread pinning, heap/live-memory and
   old-object leak suspects, generic `custom_events` from
   `jfr_events`/`--jfr-event`, configurable `custom_pairs` from
   `jfr_pairs`/`--jfr-pair-spec`, and per-group `custom_series` from
   `jfr_series`/`--jfr-series` for occupancy/backpressure when the native
   stack is incomplete.
   `available:false` on a channel is a real answer with a reason.
6. `get_pmu`, `get_cpu_accounting`, `get_handoffs`, `get_psi` for hardware/IPC,
   OS CPU/context-switch, IPC-handoff and PSI data.
7. `query_sql` only when no typed tool exposes the field you need.

## Pitfalls

- `dropped_events > 0` means lost individual outlier/ring records, not
  necessarily lost histograms. Lower the capture rate or raise
  `uring_min_latency_us`.
- PMU and perf-c2c are vendor- and host-dependent; in VMs they are often
  `available:false`. Never report null IPC/HITM as zero.
- JVMTI breakpoint capture adds overhead (observed ~30% throughput on a
  submit-heavy io_uring benchmark); enable only for visibility runs.
- `jmethodID` is process-local; `methods` rows from multiple JVMs can collide.
  Folded stack text is resolved per process and remains correct.
- A missing `/tmp/jprof-<pid>.jitbin` means the agent was not launched; a
  corrupt log is an error, not a reason to fall back silently.

## Reference

- `README.md` — full feature/reference documentation.
- `docs/USAGE.md` — short human quickstart and tool cheat sheet.
- `docs/WORKLOADS.md` — DPDK/AF_XDP/IPC coverage, handoff semantics and
  first-class datapath probe options.
- `docs/CUSTOM_PROBES.md` — declarative probe schema and recipes.
- `docs/DEPLOYMENT.md` — systemd unit, capabilities vs root, socket group for
  unprivileged MCP clients, SELinux/AppArmor, upgrade/uninstall, bare-metal
  checklist.
- `SPEC.md` — data contracts.
- `scripts/` — VM/demo/gate harnesses; `scripts/baremetal-check.sh` is the
  host smoke test.
