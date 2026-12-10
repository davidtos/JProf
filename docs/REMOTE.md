# Remote benchmark host workflow

The code-generation workstation builds and analyses; the benchmark host runs
the JVM and the privileged jprof daemon.  This document describes the portable
bundle and the two supported remote workflows.

## 1. Get a bundle

Prebuilt bundles are published on the
[releases page](https://github.com/davidtos/JProf/releases):

```sh
# Public repository:
curl -fLO https://github.com/davidtos/JProf/releases/latest/download/jprof-0.8.0-x86_64-linux.tar.gz
curl -fLO https://github.com/davidtos/JProf/releases/latest/download/jprof-0.8.0-x86_64-linux.tar.gz.sha256

# Private repository (after `gh auth login`):
gh release download v0.8.0 -R davidtos/JProf --pattern 'jprof-0.8.0-*'
```

Every bundle records its toolchain in `BUILD-INFO`.  The published `v0.8.0`
asset is the portable bookworm build (`glibc_floor=GLIBC_2.34`,
`portable_build=yes`), which covers Debian 12, Ubuntu 22.04+, Fedora 36+ and
RHEL 9.

To rebuild it from source (Debian bookworm; needs podman + kernel BTF and
network access inside the container):

```sh
bash scripts/build-portable-bundle.sh
# dist/jprof-0.8.0-x86_64-linux.tar.gz
# dist/jprof-0.8.0-x86_64-linux.tar.gz.sha256
```

The script stages `git archive HEAD` (so the host toolchain and target dir are
not exposed to the container), builds the CLI and the JVMTI agent inside the
container, and packages both.  `scripts/build-portable.sh` remains the
CLI-only helper; `package-release.sh` prefers `target-bookworm/release/jprof`
and falls back to `target/release/jprof` (glibc 2.38+).  Treat
`portable_build=no` as "not for an unknown host".

The bundle contains:

| Path | Contents |
|---|---|
| `bin/jprof` | stripped release CLI/daemon/MCP server |
| `BUILD-INFO` | build host, `glibc_floor` and `portable_build=yes/no` |
| `lib/jprof/libjprof_agent.so` | JVMTI agent |
| `scripts/install-systemd.sh` | installer |
| `packaging/` | systemd unit, sysusers, tmpfiles |
| `share/doc/jprof/` | README, REFERENCE, SPEC, AGENTS and `docs/` (USAGE, DEPLOYMENT, REMOTE, WORKLOADS, CUSTOM_PROBES) |
| `install.sh` | `sudo` entry point |

It intentionally does **not** include a Rust/CMake toolchain or a database.
The benchmark host needs the runtime libraries printed by `ldd`.  On a minimal
host install them first:

```sh
# Fedora / RHEL
sudo dnf install elfutils-libelf zlib zstd perf
# Debian / Ubuntu
sudo apt-get install libelf1 zlib1g libzstd1 linux-perf
```

`bash scripts/host-preflight.sh` prints exactly which of these are missing.

## 2. Install on the benchmark host

```sh
scp dist/jprof-0.8.0-x86_64-linux.tar.gz bench-host:
ssh bench-host
sha256sum -c jprof-0.8.0-x86_64-linux.tar.gz.sha256
tar xzf jprof-0.8.0-x86_64-linux.tar.gz
cd jprof-0.8.0-x86_64-linux
bash scripts/host-preflight.sh
sudo ./install.sh --service-user "$USER"
```

`--service-user "$USER"` matters.  It runs the daemon as the same account that
launches the benchmark JVM, so the daemon can:

- read the target's `/proc/<pid>/maps` and `/tmp/jprof-<pid>.jitbin`;
- attach `jcmd` for JFR (a dedicated `jprof` user cannot attach to another
  user's JVM through the JVM's `/tmp/.java_pid*` socket);
- write the session DB without cross-user permission surprises.

The installer adds `$USER` to the `jprof` group for socket access and leaves
the daemon with only `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` as ambient
capabilities (not root).  A new SSH session is needed before the group change
is visible to the MCP client.

If the benchmark JDK is not in the system PATH (for example `/opt/jdk-25`),
point the daemon at it so `jcmd`/JFR work:

```sh
sudo systemctl edit jprof-daemon.service
# [Service]
# Environment=JAVA_HOME=/opt/jdk-25
# Environment=PATH=/opt/jdk-25/bin:/usr/local/bin:/usr/bin:/bin
sudo systemctl restart jprof-daemon.service
```

If the host has no systemd, install manually:

```sh
sudo install -m 0755 bin/jprof /usr/local/bin/jprof
sudo install -D -m 0644 lib/jprof/libjprof_agent.so \
    /usr/local/lib/jprof/libjprof_agent.so
sudo setcap cap_bpf,cap_perfmon,cap_sys_ptrace+ep /usr/local/bin/jprof
jprof daemon --socket /run/user/$(id -u)/jprof.sock \
    --db "$HOME/.local/share/jprof/sessions.db" --socket-group "$(id -gn)"
```

## 3. Pre-flight the target

```sh
jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db
```

Required: BTF (`/sys/kernel/btf/vmlinux`), tracefs, the sched/io_uring/block/
futex tracepoints, `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_PTRACE` (the unit grants
them), `io_uring_disabled=0`, a writable DB/socket.

Expected WARNs, not failures:

- `llc_misses` NULL on AMD (no per-thread `LLC-load-misses`; `l3_misses` is a
  CCX-wide uncore event);
- `perf c2c` unavailable on some VMs/CPUs, with the exact `perf` reason.

## 4. Launch the benchmark with the agent

```sh
JAVA=/path/to/jdk-25/bin/java
AGENT=/usr/local/lib/jprof/libjprof_agent.so

$JAVA --enable-native-access=ALL-UNNAMED \
  -Xms4g -Xmx4g \
  -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
  -XX:+DebugNonSafepoints \
  -agentpath:$AGENT=break=com.davidvlijmincx.lio.api.JUring.submitAndWaitForBatchResult\;com.davidvlijmincx.lio.api.IoUringDispatcher.enter \
  -cp /path/to/JUring/target/classes:/path/to/bench/classes \
  bench.juring.JUringFileBench \
  --workload randread --file /mnt/nvme/juring.dat --size 1073741824 \
  --bs 4096 --qd 64 --threads 1 --seconds 120 --readonly \
  --json /tmp/juring-result.json
```

Notes:

- The agent writes `/tmp/jprof-<pid>.jitbin`; the daemon must share the host
  `/tmp` (do not enable systemd `PrivateTmp`).
- `break=...` gives full Java stacks for FFM submit paths (`jvmti-entry`).
  Omit it for lower overhead; some FFM frames will be `[unknown]`.
- If the benchmark runs in a container, the daemon must be in the same PID
  namespace to see that PID and its `/tmp` file.

## 5. Drive jprof from the code-generation box

### Recommended: MCP over SSH stdio

The MCP server is a stdio process that talks to the daemon's Unix socket.
OpenSSH can carry that stdio unchanged, so the local agent sees the benchmark
host's tools and sessions with no extra service:

```json
{
  "mcpServers": {
    "jprof-bench": {
      "command": "ssh",
      "args": [
        "-T",
        "-o", "BatchMode=yes",
        "bench-host",
        "/usr/local/bin/jprof", "mcp",
        "--socket", "/run/jprof/daemon.sock"
      ]
    }
  }
}
```

Add `-o StrictHostKeyChecking=accept-new` only for the first connection.
The SSH account must be in the `jprof` group.

### Alternative: SSH tunnel + local MCP

```sh
ssh -N -L /tmp/jprof-bench.sock:/run/jprof/daemon.sock bench-host &
jprof mcp --socket /tmp/jprof-bench.sock
```

Use this when the MCP client cannot launch `ssh` itself.

## 6. A JUring profiling pass

From the MCP client:

1. `list_sessions` — confirm the daemon is reachable and the DB is empty/fresh.
2. `configure_probes` — `pid` = benchmark PID (or `pids`), `sample_hz` 999,
   `enable_uring=true`, `enable_block_io=true`, `enable_futex=true`,
   `enable_jfr=true`.
3. `capture_window` — `duration_sec` 10–30, `label="juring-randread"`.
4. `get_overview` — p50/p95/p99, io-wq fallbacks, PMU IPC, JFR samples,
   `block_stitch` counters.
5. `get_uring_outliers` — slowest completions with resolved Java stacks and
   `block_latency_ns` (`null` means unstitched, never zero).
6. `capture_c2c` + `get_c2c_hotspots` — cache-line contention, especially for
   producer/consumer ring buffers.

Read `outliers_with_block_latency` / `outliers_without_block_latency` before
concluding anything about storage.  On btrfs and other stacked filesystems the
block request is issued by a filesystem kworker, so per-op block latency
remains `null`; on ext4/XFS/NVMe it may be stitched.  This is a documented
linkage limit, not a zero-latency measurement.

## 7. Bring the data home

The daemon owns the DB.  Copy a consistent snapshot rather than a live WAL:

```sh
ssh bench-host 'sqlite3 /var/lib/jprof/sessions.db ".backup /tmp/jprof-snapshot.db"'
scp bench-host:/tmp/jprof-snapshot.db ./jprof-bench.db
jprof summarize --db ./jprof-bench.db --session <id>
```

If `sqlite3` is unavailable on the host, stop the daemon briefly or copy
`sessions.db`, `sessions.db-wal` and `sessions.db-shm` together.

For offline MCP analysis on this workstation, point a local daemon at the
copied DB.  It does not load BPF until a capture is requested, so history
tools work without capabilities:

```sh
jprof daemon --socket /tmp/jprof-bench.sock --db ./jprof-bench.db &
jprof mcp --socket /tmp/jprof-bench.sock
```

`list_sessions`, `get_session_details`, `get_overview`, `get_uring_outliers`,
`get_c2c_hotspots`, `query_sql`, etc. work normally; `capture_window` and
`capture_c2c` against this DB will fail with the missing-target error, which is
expected for an offline copy.

## 8. Portability checks

| Symptom | Meaning / action |
|---|---|
| loader error `GLIBC_2.34 not found` | bundle was built on a newer distro; rebuild with `scripts/build-portable.sh` (Debian bookworm floor) or on the target |
| `libelf.so.1` / `libzstd.so.1` missing | install the distro runtime packages (`elfutils-libelf`, `zstd`, `zlib`) |
| `libjprof_agent.so: undefined symbol` / GLIBCXX error | agent/JDK mismatch; rebuild the agent against the target JDK |
| `BPF_PROG_LOAD` fails on a tracepoint field | target kernel's tracepoint ABI differs from the build kernel; rebuild from source on that host (CO-RE covers field offsets, not missing fields) |
| `doctor` fails BTF/tracefs | unsupported kernel; no userspace workaround |
| PMU/LLC WARN | CPU/vendor limitation; IPC and c2c may still work |

Keep the bundle version and the source revision together; a DB written by a
newer schema should be queried with the same or newer `jprof`.
