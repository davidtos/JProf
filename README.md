# jprof

[![CI](https://github.com/davidtos/JProf/actions/workflows/ci.yml/badge.svg)](https://github.com/davidtos/JProf/actions/workflows/ci.yml)

`jprof` is a Linux profiler for JVM, mixed Java/native, and native poll-mode
workloads such as DPDK and AF_XDP. It combines JVMTI Java stacks (including
`[inlined]` frames), eBPF CPU/off-CPU sampling, futex waits, `io_uring` and
block-I/O latency, PSI, hardware PMU counters, JFR samples and `perf c2c`
cache-line contention in **one SQLite session**, then exposes that session
through an **MCP server** so an AI agent can query it.

It is built for the loop: **run a benchmark → capture → read evidence → change
code → rebuild → compare sessions**.

- Java stacks are resolved through a JVMTI agent, so JIT frames and inlined
  methods are visible.
- Kernel and user stacks are sampled together; off-CPU time is tracked with
  `sched_switch`.
- io_uring outliers are joined to the Java submission path; block latency is
  stitched when the kernel exposes a link. `io_uring` is the only datapath with
  built-in per-operation latency stitching.
- Native CPU paths (including DPDK and AF_XDP poll loops) are sampled like any
  other process; packet- and queue-level latency for those datapaths is not
  implemented yet. See [Workload coverage](#workload-coverage).
- Sessions are ordinary SQLite, so they can be copied, diffed and queried later.
- The MCP server has 25 typed tools; it is a profiling API, **not** a code
  editor. An AI agent edits code with its own shell/editor tools.
- The custom-probe layer lets an AI supply declarative uprobe/kprobe/
  tracepoint/USDT specs (with args, filters, histograms and latency pairs)
  without writing or compiling BPF.

The full development log, measurement evidence and design notes are in
[REFERENCE.md](REFERENCE.md). The normative data contracts are in
[SPEC.md](SPEC.md).

---

## What you get

| Signal | How |
|---|---|
| CPU stacks | per-CPU `PERF_COUNT_SW_CPU_CLOCK` + eBPF stack maps |
| Off-CPU / blocked time | `sched_switch` / `sched_wakeup` |
| Java methods and inlines | JVMTI agent logs `METHOD_LOAD`/`METHOD_ENTER`/inline PC maps |
| futex contention | `sys_enter_futex` / `sys_exit_futex` with stacks |
| io_uring latency | submit/queue-async/complete tracepoints, in-kernel log2 histograms |
| Block I/O latency | `block_rq_issue` / `block_rq_complete` stitching |
| PSI | `/proc/pressure/{cpu,memory,io}` deltas |
| PMU / IPC | real `perf_event_open` cycles, instructions, branch misses, LLC and dTLB loads/misses where supported; aggregate and per-thread views, with one global unavailability reason per counter |
| OS CPU accounting | per-thread `/proc` `utime`/`stime` and voluntary/involuntary context-switch deltas around the window (`get_cpu_accounting`) |
| JFR | bounded `jcmd` sidecar: GC, safepoints, heap memory/GC summary, old-object leak suspects, execution samples, allocation samples, monitor contention, virtual-thread pinning, JEP 520 timing, generic custom-event aggregates, configurable start/end pairing |
| Cache-line contention | bounded `perf c2c` capture (PEBS/IBS/SPE where available), optionally repeated (1..=5 runs) for HITM/s, run-to-run spread and per-mapping consistency; JIT code addresses mapped to Java methods; cacheline addresses resolved to `/proc/<pid>/maps` path/offset and grouped by backing mapping (ring shared memory / JVM heap / native library) even when Java mapping is unavailable |
| Custom probes | declarative uprobe/uretprobe, kprobe/kretprobe, tracepoint/raw tracepoint and USDT, with args, filters, stacks, arg histograms and latency pairs |
| Syscall profile | built-in presets for `futex`, `clock_gettime`, `sched_yield`, `madvise`, etc.; per-syscall count/latency histogram and slow outliers |
| Multi-process handoff | producer wakeup → consumer switch latency |
| External counters | `jprof sample` reads `u64` counters at offsets in a mapped file (ring head/tail, queue depth, any stats file) and pushes them as bounded series; `get_series` (or `jprof series`) returns min/p50/p95/p99/max/mean/last + a bucket curve. Workload-agnostic: the layout is a JSON spec, the collector needs no BPF or extra capabilities |
| Cache-line false sharing | per-cacheline HITM rows with pid/tid/symbol |

Unavailable data is stored as SQL `NULL` with a concrete reason. It is never
replaced by zero or guessed values.

---

## Workload coverage

jprof is **not io_uring-only**. `io_uring` is the only datapath with built-in
per-operation latency stitching; CPU/off-CPU, PMU, `perf c2c` and scheduler
handoff apply to native processes as well.

| Workload | Works today | Not implemented |
|---|---|---|
| JVM / Java | JVMTI stacks with inlines, futex, JFR heap/live-memory and leak suspects, execution/allocation samples, monitor contention, virtual-thread pinning, generic custom JFR event aggregates, configurable start/end pairing, PMU, c2c, io_uring attribution | — |
| io_uring | submit → complete latency, histograms, outliers, block-I/O stitching | block latency when issued by io-wq/filesystem kworkers |
| DPDK | CPU stacks, PMU/IPC, c2c ring-buffer false sharing | per-packet/burst/queue latency, descriptor/drop counters, PMD/NIC probes |
| AF_XDP | CPU/off-CPU stacks, PMU, c2c, scheduler handoff when the consumer sleeps | `xsk_*`/XDP/NAPI probes, per-packet queue latency, busy-poll handoff |
| IPC ring / channel between two apps | up to 16 PIDs on one timeline, producer wakeup → consumer switch, c2c shared-memory rings, generic custom JFR event aggregates, configurable enqueue/dequeue pairing, bounded per-queue occupancy/backpressure time series, external sampling of ring head/tail (`jprof sample` → `get_series`) | automatic marker ABI, per-message latency without application-emitted events |

For DPDK/AF_XDP, the current release gives you CPU, off-CPU (only when the
thread blocks), PMU and cache-line contention evidence. It does **not** invent
packet latency from CPU samples. [docs/WORKLOADS.md](docs/WORKLOADS.md) explains
the exact `get_handoffs` semantics and what a first-class AF_XDP or DPDK probe
would require.

---

## Requirements

### Runtime (benchmark machine)

- Linux with BTF (`/sys/kernel/btf/vmlinux`) and tracefs.
- Kernel 5.8+ for `CAP_BPF`/`CAP_PERFMON`; older kernels need root/CAP_SYS_ADMIN.
- `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` for live capture. The systemd unit
  grants them as ambient capabilities; root also works.
- A JDK **21+**; JDK 25 is needed for JFR method timing (JEP 520).
- `perf` for the optional `perf c2c` path.
- `io_uring` enabled (`kernel.io_uring_disabled=0`).
- Runtime libraries seen by `ldd`: `libelf`, `zlib`, `libzstd`, `libstdc++`.

### Build (development machine)

- Rust **1.89+** (the lockfile's dependencies require it) and Cargo.
- JDK 21+ with JVMTI headers (`$JAVA_HOME/include/jvmti.h`).
- `clang` with BPF support, `cmake` 3.20+, `bpftool`, `pkg-config`.
- `libelf`/`zlib`/`libzstd` development headers.
- `perf` for c2c; optional.

Distro examples:

```sh
# Fedora / RHEL
sudo dnf install gcc gcc-c++ clang llvm cmake bpftool \
  elfutils-libelf-devel zlib-devel libzstd-devel pkgconf-pkg-config perf

# Debian / Ubuntu (bpftool may be in linux-tools-* instead)
sudo apt-get install build-essential clang llvm cmake bpftool \
  libelf-dev zlib1g-dev libzstd-dev pkg-config linux-perf
```

Install Rust with rustup if the distro version is older than 1.89:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

---

## Quick start: benchmark host from a bundle

On the machine that has the JVM and the benchmark, no Rust toolchain is needed.
Download the prebuilt bundle from
[the latest release](https://github.com/davidtos/JProf/releases/latest):

```sh
# Public repository:
curl -fLO https://github.com/davidtos/JProf/releases/download/v0.7.0/jprof-0.7.0-x86_64-linux.tar.gz
curl -fLO https://github.com/davidtos/JProf/releases/download/v0.7.0/jprof-0.7.0-x86_64-linux.tar.gz.sha256

# Private repository (after `gh auth login`):
gh release download v0.7.0 -R davidtos/JProf --pattern 'jprof-0.7.0-*'
```

Or build one on the development machine:

```sh
bash scripts/build-portable.sh     # glibc 2.34 floor, Debian bookworm container
bash scripts/package-release.sh    # dist/jprof-<version>-<arch>-linux.tar.gz
```

Copy it to the benchmark host:

```sh
scp dist/jprof-0.7.0-x86_64-linux.tar.gz bench-host:
ssh bench-host

sha256sum -c jprof-0.7.0-x86_64-linux.tar.gz.sha256
tar xzf jprof-0.7.0-x86_64-linux.tar.gz
cd jprof-0.7.0-x86_64-linux
bash scripts/host-preflight.sh
sudo ./install.sh --service-user "$USER"
```

`--service-user "$USER"` is important: the daemon must run as the same user as
the benchmark JVM to read `/tmp/jprof-<pid>.jitbin` and to attach `jcmd`/JFR.
The installer adds that user to the `jprof` group for socket access and keeps
only `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` as ambient capabilities.

A new SSH session is needed after the group change.

If the host has no systemd, install manually:

```sh
sudo install -m 0755 bin/jprof /usr/local/bin/jprof
sudo install -D -m 0644 lib/jprof/libjprof_agent.so \
  /usr/local/lib/jprof/libjprof_agent.so
sudo setcap cap_bpf,cap_perfmon,cap_sys_ptrace+ep /usr/local/bin/jprof

jprof daemon --socket /run/user/$(id -u)/jprof.sock \
  --db "$HOME/.local/share/jprof/sessions.db" --socket-group "$(id -gn)"
```

See [docs/REMOTE.md](docs/REMOTE.md) for the complete remote workflow.

---

## Build from source

```sh
git clone https://github.com/davidtos/JProf.git
cd JProf

cargo build --release -p jprof-cli

cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release
cmake --build agent-jvmti/build --parallel
```

Artifacts:

- `target/release/jprof`
- `agent-jvmti/build/libjprof_agent.so`
- `jmh-jprof/target/jmh-jprof-0.6.0.jar` (optional JMH external profiler;
  `mvn -f jmh-jprof/pom.xml package`)

`jprof-bpf` generates `vmlinux.h` from the running kernel's BTF and compiles
CO-RE programs with `bpftool` and `clang`. Override them with `JPROF_BTF`,
`JPROF_BPFTOOL` and `JPROF_CLANG` if needed. For the widest glibc compatibility,
use `scripts/build-portable.sh` instead of the host `cargo build`; it builds in
a Debian bookworm container and needs `/sys/kernel/btf/vmlinux`.

---

## Install as a service

From a source checkout after building:

```sh
sudo scripts/install-systemd.sh --no-build --service-user "$USER"
```

Or install a bundle:

```sh
sudo ./install.sh --service-user "$USER"
```

What gets installed:

| Path | Purpose |
|---|---|
| `/usr/local/bin/jprof` | CLI, daemon and MCP server |
| `/usr/local/lib/jprof/libjprof_agent.so` | JVMTI agent |
| `/etc/systemd/system/jprof-daemon.service` | daemon unit |
| `/usr/lib/sysusers.d/jprof.conf` | `jprof` group/user |
| `/usr/lib/tmpfiles.d/jprof.conf` | `/run/jprof`, `/var/lib/jprof` |
| `/run/jprof/daemon.sock` | socket, `jprof:jprof` `0660` |
| `/var/lib/jprof/sessions.db` | SQLite store |

Check the service:

```sh
systemctl status jprof-daemon.service
systemctl show jprof-daemon.service -p AmbientCapabilities
stat -c '%A %U:%G %n' /run/jprof/daemon.sock
```

If the benchmark JDK is not in the system PATH, point the service at it:

```sh
sudo systemctl edit jprof-daemon.service
# [Service]
# Environment=JAVA_HOME=/opt/jdk-25
# Environment=PATH=/opt/jdk-25/bin:/usr/local/bin:/usr/bin:/bin
sudo systemctl restart jprof-daemon.service
```

---

## Verify the host

`jprof doctor` is a real preflight, not a checklist. It probes
`perf_event_open`, `perf c2c`, `io_uring_setup(2)`, tracefs, BTF, tracepoints,
sysctls, effective capabilities, the JVM/agent and path writability.

```sh
jprof doctor --socket /run/jprof/daemon.sock \
  --db /var/lib/jprof/sessions.db \
  --agent /usr/local/lib/jprof/libjprof_agent.so
```

The human report ends with `DOCTOR: PASS|WARN|FAIL`; `--json` emits one object.
Run it as root or with file capabilities for a meaningful capability result;
when run as an ordinary user against a systemd service, the `capabilities`
check describes that process, not the daemon.

For a full local smoke test:

```sh
bash scripts/baremetal-check.sh
cat baremetal-report/baremetal-summary.txt
# final line: BAREMETAL: PASS|WARN|FAIL
```

A verified Fedora/AMD host run produced `BAREMETAL: PASS` with real IPC, JFR,
futex, c2c HITM rows and `dropped_events=0`. The only warning was
`llc_misses=NULL` because AMD does not expose per-thread LLC events.

Run the test suite:

```sh
cargo test --workspace
```

---

## Run a JVM under jprof

Start the target with all four flags:

```sh
java -XX:+PreserveFramePointer \
     -XX:+UnlockDiagnosticVMOptions \
     -XX:+DebugNonSafepoints \
     -agentpath:/usr/local/lib/jprof/libjprof_agent.so \
     -jar your-app.jar
```

The agent writes `/tmp/jprof-<pid>.jitbin`; the daemon must share the host
`/tmp` (the unit deliberately has `PrivateTmp=no`).

For full Java stacks through FFM/io_uring submit paths, add Java-boundary
breakpoints:

```sh
-agentpath:/usr/local/lib/jprof/libjprof_agent.so=break=com.example.Native.submit\;com.example.Native.enter
```

This is opt-in and adds overhead; omit it when you need the lowest possible
benchmark distortion.

Compiled machine-code bytes are also written to the same `.jitbin` (an additive
`METHOD_CODE` record) for non-JDK/application methods by default. Use
`include=com.example` to narrow the dump to one package. `filter=com.example`
is a positive main-class selector: under `JAVA_TOOL_OPTIONS`, only a JVM whose
main class or `-jar` path matches the prefix keeps the agent; wrapper JVMs
(Gradle/Maven daemons) exit without writing a `.jitbin`. Prefix a filter with `!` to exclude a known wrapper instead:

```sh
-agentpath:/usr/local/lib/jprof/libjprof_agent.so=include=com.example
-agentpath:/usr/local/lib/jprof/libjprof_agent.so=filter=com.example.Bench
-agentpath:/usr/local/lib/jprof/libjprof_agent.so=filter=!org.gradle
```

One-shot local wrapper (spawn, wait for startup, capture through the daemon):

```sh
jprof run --duration 15 --delay 3 --label baseline -- java -jar target/benchmarks.jar
```

`jprof run` injects `JAVA_TOOL_OPTIONS` with
`-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions
-XX:+DebugNonSafepoints -agentpath:/usr/local/lib/jprof/libjprof_agent.so`,
connects to `/run/jprof/daemon.sock`, and prints the session id plus a summary.
Use `--agent`/`$JPROF_AGENT` for an in-tree agent and `--socket` for a
non-default daemon socket.

A direct CLI capture (requires caps/root):

```sh
jprof record --pid <pid> --duration 10 --db /tmp/jprof.db \
  --label baseline --jfr --uring --block-io

jprof summarize --db /tmp/jprof.db --session <session-id>
jprof c2c --pid <pid> --duration 5 --db /tmp/jprof.db
```

`record` produces one session; `summarize` prints folded stacks and per-channel
counters. Without caps, use the daemon/MCP path below.

---

## Use from an AI agent (MCP)

The MCP server is stdio and talks to the daemon over a Unix socket. On the
benchmark host, configure the agent with the **local** server:

```json
{
  "mcpServers": {
    "jprof": {
      "command": "/usr/local/bin/jprof",
      "args": ["mcp", "--socket", "/run/jprof/daemon.sock"]
    }
  }
}
```

The exact config file depends on the agent (Claude Code, Codex, Cursor, etc.);
the command and args are the same. The agent's user must be in the `jprof`
group and able to connect to the socket.

For an agent on a **different** workstation, use SSH stdio instead:

```json
{
  "mcpServers": {
    "jprof-bench": {
      "command": "ssh",
      "args": [
        "-T", "-o", "BatchMode=yes",
        "bench-host",
        "/usr/local/bin/jprof", "mcp",
        "--socket", "/run/jprof/daemon.sock"
      ]
    }
  }
}
```

See [docs/REMOTE.md](docs/REMOTE.md) for both workflows and offline DB analysis.

### The AI's actual loop

`jprof`'s MCP is read-only with respect to source. The AI uses its normal shell
and edit tools for code changes:

1. **Shell:** build and launch the benchmark with `-agentpath`.
2. **Shell:** read the benchmark PID.
3. **MCP:** `configure_probes(pid, enable_uring=true, enable_block_io=true,
   enable_futex=true, enable_jfr=true)`.
4. **MCP:** `capture_window(duration_sec=10..30, label="before")`.
5. **MCP:** `get_overview`, `get_uring_outliers`, `get_folded_stacks`,
   `get_c2c_hotspots`, `get_pmu`, `get_jfr`.
6. **Agent edit tools:** change the code.
7. Rebuild, rerun, `capture_window(label="after")`, then
   `diff_sessions(baseline_id, candidate_id)`. The report includes futex,
   scheduler handoff, custom JFR event/pair and c2c blocks in addition to the
   original CPU/off-CPU/io_uring/IPC deltas.

`capture_window` profiles an already-running PID; it does not launch the JVM.
Agents should use the MCP/daemon rather than direct `jprof record` unless the
binary has file capabilities or they are root.

Project-specific agent instructions live in [AGENTS.md](AGENTS.md) and the DSH
skill at [.dsh/skills/jprof/SKILL.md](.dsh/skills/jprof/SKILL.md).

---

## Custom probes

The built-in probe set is not a closed list. `configure_probes` accepts a
`custom_probes` array; each item names a target (`binary`/`symbol`,
`category`/`event`, or USDT `provider`/`probe`), typed arguments, optional
filters, an optional log2 argument histogram, and an optional start/end latency
pair. The daemon attaches fixed generic eBPF programs; the client never supplies
BPF code.

```json
[
  {
    "name": "ring_enqueue",
    "kind": "uprobe",
    "binary": "/opt/app/producer",
    "symbol": "ring_enqueue",
    "args": [{"name": "seq", "index": 1, "kind": "u64"}],
    "arg_histogram": "seq",
    "pair": {"name": "ring", "role": "start", "key": "seq", "threshold_ns": 50000}
  },
  {
    "name": "ring_dequeue",
    "kind": "uprobe",
    "binary": "/opt/app/consumer",
    "symbol": "ring_dequeue",
    "args": [{"name": "seq", "index": 1, "kind": "u64"}],
    "pair": {"name": "ring", "role": "end", "key": "seq", "threshold_ns": 50000}
  }
]
```

Then use `get_custom_probes`, `get_custom_probe_stacks`,
`get_custom_probe_histograms`, `get_custom_probe_latency` and
`get_custom_probe_outliers`. `jprof record --probe-spec file.json` is the CLI
equivalent. See [docs/CUSTOM_PROBES.md](docs/CUSTOM_PROBES.md) for the full
schema, semantics and limits.

---

## MCP tools (25)

Capture:

- `configure_probes(pid?|pids?|pgid?, sample_hz?, tids?, enable_offcpu?,
  enable_uring?, enable_block_io?, enable_futex?, uring_min_latency_us?,
  custom_probes?, syscalls?, syscall_stacks?, syscall_threshold_us?)`
- `capture_window(duration_sec, pid?, label?, auto_c2c?, enable_jfr?,
  jfr_methods?, jfr_events?, jfr_pairs?, jfr_series?)`
- `capture_c2c(pid?|pids?|pgid?, duration_sec?, session_id?)`
- `diff_sessions(baseline_id, candidate_id, kind?, min_delta_pct?)`

Inspect:

- `list_sessions(limit?, offset?, label?)`
- `get_session_details(session_id)` — start here for a new session
- `get_overview(session_id)`
- `get_folded_stacks(session_id, kind?, thread_filter?, frame_prefix?, min_pct?)`
  — `kind` is `cpu`, `off_cpu`, `syscall`, `futex`, or `jfr_cpu` (JEP 509)
- `get_pmu(session_id)`
- `get_jfr(session_id)` — standard channels, `heap`, `cputime` (JEP 509),
  `custom_events`, `custom_pairs` and `custom_series`
- `get_handoffs(session_id)`
- `get_syscalls(session_id)` — per-syscall latency and per-thread slices
- `get_cpu_accounting(session_id, limit?, offset?)` — per-thread utime/stime
  and context-switch deltas
- `get_custom_probes(session_id)`
- `get_custom_probe_stacks(session_id, probe_id?, limit?)`
- `get_custom_probe_histograms(session_id, probe_id?)`
- `get_custom_probe_latency(session_id, pair_id?)`
- `get_custom_probe_outliers(session_id, pair_id?, limit?, offset?)`
- `get_psi(session_id)`
- `get_methods(session_id, limit?)`
- `get_method_asm(session_id, method)` — persisted x86_64 JIT disassembly with
  inline Java/BCI annotations and bounds-check / barrier / safepoint counts
- `get_uring_outliers(session_id, limit?, offset?)`
- `get_outlier_stacks(session_id, limit?)`
- `get_c2c_hotspots(session_id, limit?)` — hotspots plus `mapping_groups`
  (ring shared memory / heap / library with offsets) and a `java_mapping`
  warning when the JVMTI `.jitbin` could not attribute code addresses
- `query_sql(session_id, sql)` — read-only single SELECT/WITH, max 200 rows

Session data is bounded and paged so a 100k-outlier run can be explored without
returning megabytes per call.

---

## Measurement semantics

- Every timestamp is `CLOCK_MONOTONIC` (`bpf_ktime_get_ns`, `clock_gettime`,
  `mono_now_ns`).
- Aggregation happens in BPF maps; only latency-gated outliers are emitted
  individually.
- `dropped_events` counts lost records only. Missing stacks are tracked
  separately.
- `NULL` means unavailable or unstitched, never zero:
  - `llc_misses` and/or dTLB counters `NULL` on hosts/kernels that do not
    expose them; read `unavailable_counters` once instead of per thread;
  - `block_latency_ns=NULL` when the block request was issued by an io-wq or
    filesystem kworker and cannot be linked to the io_uring request;
  - `available:false` with a `reason` when PMU/c2c/JFR cannot run.
- PMU counters are scaled by `time_enabled/time_running`, like `perf stat`.
- Partial PMU support keeps the working counters real and NULs only the
  missing one.

---

## Examples

### JUring

```sh
java --enable-native-access=ALL-UNNAMED \
  -Xms4g -Xmx4g \
  -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
  -XX:+DebugNonSafepoints \
  -agentpath:/usr/local/lib/jprof/libjprof_agent.so=break=com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult\;com.davidvlijmincx.lio.api.IoUringDispatcher.enter \
  -cp JUring/target/classes:bench/juring/out \
  bench.juring.JUringFileBench \
  --workload randread --file /mnt/nvme/juring.dat --size 1073741824 \
  --bs 4096 --qd 64 --threads 1 --seconds 120 --readonly
```

Then capture with `enable_uring=true, enable_block_io=true`; inspect
`get_uring_outliers` and `get_overview.io_uring`. On btrfs, block latency is
usually `NULL`; on ext4/XFS/NVMe it may be stitched. The Java stacks are still
fully attributed through the `break=` path.

### False sharing

```sh
javac -d /tmp/classes bench-java/FalseSharingBench.java
java -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
  -XX:+DebugNonSafepoints \
  -agentpath:/usr/local/lib/jprof/libjprof_agent.so \
  -cp /tmp/classes FalseSharingBench 30
```

Run `jprof c2c --pid <pid> --duration 5 --db /tmp/jprof.db`, then
`get_c2c_hotspots`. A real host run identified the same cache line on two
worker tids with 359/325 local+remote HITM.

---

## Known limitations

- **AMD LLC misses:** `LLC-load-misses` is not exposed per thread. `l3_misses`
  is CCX-wide uncore and cannot be attributed to one PID. c2c works through IBS.
- **Block latency:** block requests issued by filesystem/io-wq kworkers have no
  pointer back to the io_uring request, so their `block_latency_ns` is `NULL`.
  This is deliberately not estimated.
- **c2c symbols:** `perf c2c` reports JIT addresses as `[JIT] tid`. jprof
  resolves the Pareto `Code address` through `/tmp/jprof-<pid>.jitbin` when
  the target ran with the JVMTI agent; `java_method` is populated for live JIT
  regions. Code unloaded before the capture ends, or targets without the
  agent, keep the native `[JIT]` symbol.
- **VMs:** QEMU TCG and many guests expose no usable PMU/c2c events. `doctor`
  reports the concrete reason instead of fake data.
- **JFR:** the daemon user must match the JVM user for `jcmd` attach; use
  `--service-user "$USER"`.
- **Custom JFR events:** pass exact event names (`--jfr-event`,
  `jfr_events:[...]`); the target must load/register its event class before
  `JFR.start`. The aggregate is bounded and lossy: at most 16 types, 20k
  events/type, 64 fields/type and 10 scalar top values/field. It is discovery
  data, not a complete event log. Per-message JFR at millions/s will distort
  the workload; sample or threshold on the application side.
- **JFR heap profiling:** `get_jfr.heap` reports live heap used/committed/max,
  GC before/after used, a bounded memory/GC timeline, and up to 20
  `jdk.OldObjectSample` leak suspects with
  shallow object size, age, allocation time, class and allocation stack.
  Old-object samples are sampled and shallow: this is not a retained-size or
  complete heap-dump analysis. No heap dump is forced.
- **Syscall profile:** `--syscall` / `configure_probes(syscalls:[...])`
  materializes thread-scoped `syscalls:sys_enter/sys_exit` pairs. It only sees
  real syscalls; vDSO `clock_gettime` is invisible. Stack capture is opt-in
  (`syscall_stacks`) and the default 10 µs threshold keeps outliers bounded.
  Each syscall row also carries per-thread slices (top 8 tids by total time,
  charged to the completing thread) so a producer and consumer can be compared
  directly.
- **Per-thread PMU:** `get_pmu.threads` / `top_threads` are the same real
  counters split by tid; use them to compare producer vs consumer. They are
  absent/null when the PMU is unavailable, never zero-filled.
- **OS CPU accounting:** `get_cpu_accounting` adds the kernel's own view —
  per-thread `utime`/`stime` deltas and voluntary/involuntary context switches
  from `/proc` snapshots around the window. It works without PMU access, so it
  is the fallback when `get_pmu` is unavailable, and it separates on-CPU time
  from time spent runnable-but-descheduled.
- **c2c mapping:** `cacheline` is resolved against `/proc/<pid>/maps` at capture
  time. It is best-effort; a `null` mapping does not invalidate the HITM row.
- **JFR pairing:** `jfr_pairs` / `--jfr-pair-spec` names a start event, an end
  event, key fields and an optional timestamp field. Pair events are added to
  the custom-event capture automatically. The default latency timestamp is the
  JFR `startTime`; a custom numeric/ISO-8601 field can be selected when both
  sides share a suitable clock. Pairing is bounded to 10,000 in-flight starts
  and 100,000 considered events per spec, with 10 outliers; unmatched
  starts/ends and overflows are reported.
- **JFR allocation samples:** `weight_bytes` is the sampled estimate from
  `jdk.ObjectAllocationSample` under the `profile.jfc` throttle (default
  300/s), not an exact byte count of every allocation.
- **JFR monitor/pinning:** `jdk.JavaMonitorEnter` and
  `jdk.VirtualThreadPinned` only emit at the `profile.jfc` thresholds (10 ms
  and 20 ms). JDK 24+ no longer pins virtual threads on `synchronized`, so
  pinning events mainly come from native/VM frames and class initialization.
- **Portability:** the portable bundle requires glibc 2.34+. For older hosts,
  rebuild on that host or in an older-glibc container.
- **Custom probes:** only one `raw_tracepoint` is supported per capture because
  raw links do not carry a reliable BPF cookie and the verifier bounds context
  offsets by the tracepoint's argument count. Typed tracepoint fields must be
  scalar (1/2/4/8 bytes). Uprobes require a real symbol; inlined functions
  cannot be attached. See [docs/CUSTOM_PROBES.md](docs/CUSTOM_PROBES.md).

---

## Troubleshooting

| Symptom | Check |
|---|---|
| `BPF_PROG_LOAD: Operation not permitted` | Run via the systemd daemon, or root, or `setcap` on `jprof`; check `doctor` capabilities |
| `perf_event_open: Permission denied` | `CAP_PERFMON`/`kernel.perf_event_paranoid` |
| `socket permission denied` | user in `jprof` group; re-login/new SSH session |
| `jcmd not found` / JFR unavailable | set `JAVA_HOME`/`JPROF_JCMD` for the daemon; daemon user must match JVM user |
| no Java frames / `[unknown]` | start with `-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints -agentpath:...`; add `break=` for FFM |
| `llc_misses=NULL` | host/kernel limitation; read `get_pmu.unavailable_counters` once; use c2c |
| `block_latency_ns=NULL` | block issue occurred in a kworker/btrfs; documented limit |
| `perf c2c unavailable` | CPU/VM lacks PEBS/IBS/SPE; read the reason |
| `GLIBC_2.34 not found` | bundle too new for host; rebuild on host or use an older-glibc build |
| zero samples | wrong PID, target exited, or the daemon cannot read `/proc/<pid>` |
| custom probe count 0 | wrong symbol (inlined?), target filter, or field name; inspect `get_custom_probes` |
| custom pair orphan ends | key mismatch, producer/consumer order, or in-flight map pressure |

---

## Repository layout

```text
crates/jprof-common/      data model, SQLite, PMU/JFR/PSI/uring/handoff/c2c/custom probes
crates/jprof-bpf/         eBPF C + libbpf-rs collector
crates/jprof-symbolizer/  JVMTI log parser, inlines, blazesym native/kernel
crates/jprof-daemon/      privileged JSON-RPC daemon and queries
crates/jprof-mcp/         MCP stdio server (26 tools)
crates/jprof-cli/         `jprof` CLI, doctor, record, c2c, sample, diff
agent-jvmti/              C++ JVMTI agent
scripts/                  build, gate, bundle, install, preflight
packaging/                systemd unit, sysusers, tmpfiles
bench-java/               InlineBench, JUring, JMH, false-sharing, blind test
bench-c/                  native ring + USDT custom-probe gate workloads
docs/                     USAGE, DEPLOYMENT, REMOTE, WORKLOADS, reference material
SPEC.md                   normative data contracts
REFERENCE.md              full development log and measurement evidence
```

---

## Documentation

- [docs/USAGE.md](docs/USAGE.md) — short setup and MCP usage.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — systemd, caps, SELinux/AppArmor,
  upgrade/uninstall, bare-metal checklist.
- [docs/REMOTE.md](docs/REMOTE.md) — portable bundle, remote MCP over SSH,
  offline DB analysis, JUring on another machine.
- [docs/CUSTOM_PROBES.md](docs/CUSTOM_PROBES.md) — declarative probe schema,
  uprobe/kprobe/tracepoint/USDT recipes, latency pairs, histograms and limits.
- [docs/WORKLOADS.md](docs/WORKLOADS.md) — DPDK/AF_XDP/IPC coverage, exact
  handoff semantics, and what first-class datapath probes would require.
- [REFERENCE.md](REFERENCE.md) — full design, gates and observed evidence.
- [SPEC.md](SPEC.md) — schemas, rules and data contracts.
- [AGENTS.md](AGENTS.md) — cross-agent entry point.
- [.dsh/skills/jprof/SKILL.md](.dsh/skills/jprof/SKILL.md) — DSH skill.
