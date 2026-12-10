# jprof agent guide

Use jprof when a task needs evidence about a JVM or mixed Java/native Linux
workload: CPU/off-CPU hot stacks with JVMTI `[inlined]` frames, lock/futex
contention, io_uring or block-I/O latency, PSI, PMU/IPC, JFR execution,
allocation, monitor and virtual-thread pinning events, multi-process handoff
latency, cache-line contention, or a declarative
uprobe/kprobe/tracepoint/USDT probe.

## Read first

1. `docs/USAGE.md` — short human/agent quickstart, MCP configuration, tool
   cheat sheet, interpretation, troubleshooting.
2. `.dsh/skills/jprof/SKILL.md` — DSH skill with capture recipes and pitfalls.
3. `README.md` — setup guide; `docs/WORKLOADS.md` — DPDK/AF_XDP/IPC
   coverage and limits; `docs/CUSTOM_PROBES.md` — declarative probes;
   `REFERENCE.md` — full reference; `SPEC.md` — data contracts.
4. `docs/DEPLOYMENT.md` — systemd, capabilities, socket group, SELinux/AppArmor,
   upgrade/uninstall, bare-metal checklist.
5. `docs/REMOTE.md` — portable benchmark-host bundle, MCP over SSH stdio,
   offline DB analysis, and JUring capture on another machine.

## Minimum workflow

```sh
jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db
jprof daemon --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
             --socket-group jprof --socket-mode 0660
jprof mcp --socket /run/jprof/daemon.sock
```

`jprof doctor` is the fast pre-flight (kernel/BTF/tracefs, tracepoints, sysctls,
effective capabilities, CPU/PMU/c2c, JVM/agent, io_uring setup, socket/DB
writability). It exits 1 on FAIL; PMU/c2c unavailability is WARN with a reason.
For an end-to-end host check run `bash scripts/baremetal-check.sh` and read
`baremetal-report/baremetal-summary.txt`.

Launch the target with:

```text
-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions
-XX:+DebugNonSafepoints -agentpath:/path/libjprof_agent.so
```

Then over MCP: `list_sessions` → `get_session_details` → `get_overview` →
`get_folded_stacks` → `get_uring_outliers`/`get_outlier_stacks`/`get_jfr`/`get_pmu`/`get_handoffs`/`get_syscalls`/`get_cpu_accounting`/`get_method_asm` as
needed. `get_jfr.custom_events` carries generic aggregates for arbitrary event
types passed as `jfr_events`/`--jfr-event`; `get_jfr.custom_pairs` carries
configurable start/end residence for `jfr_pairs`/`--jfr-pair-spec`;
`get_jfr.custom_series` carries bounded per-group time series for numeric
fields passed as `jfr_series`/`--jfr-series` (for example queue backlog), and
`get_jfr.heap` carries live heap/GC totals plus sampled old-object leak
suspects. For a symbol, tracepoint or USDT target, add `custom_probes` to
`configure_probes` and query `get_custom_probes`/`get_custom_probe_stacks`/
`get_custom_probe_histograms`/`get_custom_probe_latency`/
`get_custom_probe_outliers`. When the workload exposes a counter in a mapped
file (ring head/tail, queue depth), run `jprof sample --spec <layout.json>
--session <id>` and read the result with `get_series`; the layout is data, not
code. Use `query_sql` only for fields not exposed by a typed tool.

## Constraints

- Live capture requires `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_PTRACE` (or root).
  The systemd unit grants exactly these as ambient capabilities to a dedicated
  `jprof` user; unprivileged MCP clients join the `jprof` group.
- The daemon socket is `jprof:jprof` mode `0660` by default; use
  `--socket-group`/`--socket-mode` for non-systemd installs.
- PMU and `perf c2c` are host/vendor-dependent and often unavailable in VMs;
  null IPC/HITM means unavailable, never zero.
- JVMTI breakpoint capture of full FFM Java stacks is opt-in and adds overhead.
