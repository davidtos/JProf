# Project Specification: `jprof` — Unified Linux Java + eBPF Profiler with Adaptive MCP

You are building `jprof`, a Linux profiling tool for JVM applications (specifically low-latency Java + FFM/JNI + `io_uring` workloads). It unifies Java stack sampling (with explicit `[inlined]` frame attribution and `file:line`), kernel/off-CPU stacks, Linux PSI, `io_uring` + block I/O latency stitching, and hardware/JFR signals into a single SQLite session store exposed over an adaptive MCP server.

---

## 1. Non-Negotiable Engineering Rules

Follow these rules strictly. Do not bypass them to make code compile faster:

1. **Work strictly one phase at a time.** Do NOT implement Phase N+1 until Phase N compiles cleanly, passes its verification gate, and the user approves moving on.
2. **Never guess kernel, JVM, or crate APIs.**
   - Inspect `$JAVA_HOME/include/jvmti.h` and `$JAVA_HOME/include/jvmticmlr.h` on disk before writing JVMTI code.
   - Inspect `/sys/kernel/tracing/events/<subsys>/<event>/format` (or generated `vmlinux.h`) before writing any eBPF tracepoint struct access.
   - Check actual installed crate docs/signatures (`cargo doc --no-deps` or reading `~/.cargo/registry/src/`) before calling `libbpf-rs`, `blazesym`, `rusqlite`, or `rmcp` APIs.
3. **One clock everywhere: `CLOCK_MONOTONIC`.**
   - eBPF: `bpf_ktime_get_ns()`.
   - C++ JVMTI agent: `clock_gettime(CLOCK_MONOTONIC, ...)`.
   - Rust daemon: `libc::clock_gettime(libc::CLOCK_MONOTONIC, ...)`.
   - Never mix `CLOCK_REALTIME` with kernel event timestamps.
4. **Never stream high-frequency kernel events row-by-row to SQLite.**
   - Aggregate CPU samples, off-CPU waits, and normal `io_uring` latencies in eBPF maps (histograms/counts) and flush on a timer or window end.
   - Only emit individual records over `BPF_MAP_TYPE_RINGBUF` when they exceed a runtime latency threshold (e.g., `latency_ns > config.uring_min_latency_us * 1000`).
5. **Track dropped events explicitly.** Every ring buffer overflow or map-full failure must increment a `dropped_events` BPF counter and be stored in the session overview.
6. **No C/Rust struct transmutation across the wire.** Serialize and deserialize the JVMTI binary log using explicit little-endian byte encoding/decoding.
7. **No placeholder/stub implementations** in the active phase. If a system dependency (`clang`, `bpftool`, `$JAVA_HOME`, BTF) is missing, report the exact missing requirement instead of faking behavior.

---

## 2. Target Environment & Toolchain

- **OS:** Linux x86_64 (or aarch64) with kernel BTF enabled (`/sys/kernel/btf/vmlinux`) and `io_uring` tracepoints.
- **Languages & Tools:**
  - Rust stable workspace (`clap`, `tokio`, `serde`, `serde_json`, `rusqlite` with bundled SQLite, `libbpf-rs`, `libbpf-cargo`, `blazesym`, `rmcp` or equivalent Rust MCP stdio crate).
  - C/C++17 (`g++` or `clang++`, `cmake`) for the JVMTI shared library (`libjprof_agent.so`).
  - `clang` + `bpftool` for CO-RE eBPF compilation (`*.bpf.c` -> skeleton via `libbpf-cargo`).
  - JDK 21+ (`$JAVA_HOME` with `jvmti.h` and `jvmticmlr.h`).
- **Required JVM startup flags for v1 target apps:**
  `-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints -agentpath:/path/to/libjprof_agent.so`

---

## 3. Repository Layout

```text
jprof/
├── SPEC.md
├── Cargo.toml                  # Workspace root
├── agent-jvmti/                # C/C++ shared library -> libjprof_agent.so
│   ├── CMakeLists.txt
│   └── src/
│       └── agent.cpp           # CompiledMethodLoad/Unload + PCStackInfo writer
├── crates/
│   ├── jprof-common/           # Wire reader, SQLite schema/queries, IPC types, folded stacks
│   ├── jprof-bpf/              # C eBPF programs + build.rs (libbpf-cargo)
│   │   └── src/bpf/
│   │       ├── config.h        # Shared BPF config map structs
│   │       ├── sampler.bpf.c   # CPU perf_event + off-CPU sched_switch
│   │       ├── uring.bpf.c     # io_uring:* + block:* latency-gated stitcher
│   │       └── locks.bpf.c     # futex contention tracking (Phase 4)
│   ├── jprof-symbolizer/       # blazesym (ELF/kernel) + timestamped Java inline lookup
│   ├── jprof-daemon/           # Privileged collector (CAP_BPF, CAP_PERFMON, CAP_SYS_PTRACE)
│   ├── jprof-mcp/              # Unprivileged MCP stdio server talking to jprof-daemon
│   └── jprof-cli/              # Human CLI: env, record, daemon, mcp, summarize, diff, c2c, doctor
└── bench-java/                 # Reproducible Java test workloads for phase verification
    ├── InlineBench.java        # Deep chain of small methods C2 will inline + native/syscall work
    ├── IoBench.java            # File/I/O workload with controllable latency
    └── IpcBench.java           # Two-process FIFO producer/consumer IPC workload (multi-PID gate)
```

---

## 4. Exact Data Contracts

### 4.1 JVMTI Binary Log (`/tmp/jprof-<pid>.jitbin`)

All integers are **little-endian**. All writes must be serialized into a buffer and written atomically under a mutex (HotSpot invokes `CompiledMethodLoad` from multiple compiler threads concurrently). Never retain `compile_info` pointers after the callback returns.

- **File Header (8 bytes):**
  - `magic: [u8; 4]` = `b"JPRF"`
  - `version: u32` = `1`
- **Record Envelope (8 bytes + payload):**
  - `rec_type: u8`
  - `reserved: [u8; 3]` = `[0, 0, 0]`
  - `payload_len: u32`
  - `payload: [u8; payload_len]`

**Record Types:**

1. `rec_type = 1` (`METHOD_DEF`) — Emitted once per unique `jmethodID` (deduplicated via an in-agent hash set guarded by mutex):
   - `method_id: u64` (cast `uintptr_t` of `jmethodID`)
   - `class_len: u16`, `name_len: u16`, `sig_len: u16`, `file_len: u16`
   - `line_count: u32`
   - `class_name: [u8; class_len]` (UTF-8 from `GetClassSignature`, formatted as `pkg.Class`)
   - `method_name: [u8; name_len]` (UTF-8 from `GetMethodName`)
   - `signature: [u8; sig_len]` (UTF-8 from `GetMethodName`)
   - `source_file: [u8; file_len]` (UTF-8 from `GetSourceFileName`, empty if unavailable)
   - `lines: [(start_bci: i32, line_number: i32); line_count]` (from `GetLineNumberTable`)
   - *Memory rule:* Free every JVMTI-allocated pointer with `jvmti->Deallocate(...)`.

2. `rec_type = 2` (`METHOD_LOAD`) — Emitted from `CompiledMethodLoad`:
   - Walk `compile_info` as a linked list of `jvmtiCompiledMethodLoadRecordHeader`. When `hdr->kind == JVMTI_CMLR_INLINE_INFO` (verify exact enum value in `jvmticmlr.h`), cast to `jvmtiCompiledMethodLoadInlineRecord` and iterate `pcinfo[0..numpcs]`. Ensure every `jmethodID` seen (both root `method` and every `pcinfo[i].methods[j]`) has had a `METHOD_DEF` emitted before writing `METHOD_LOAD`.
   - Payload:
     - `ts_mono_ns: u64`
     - `code_addr: u64`
     - `code_size: u32`
     - `root_method_id: u64`
     - `pc_count: u32`
     - Repeated `pc_count` times:
       - `pc: u64`
       - `frame_count: u16`
       - Repeated `frame_count` times: `(method_id: u64, bci: i32)` (preserve HotSpot's order: innermost inlined callee -> outermost root caller; document and verify the exact order on the target JDK in Phase 1).

3. `rec_type = 3` (`METHOD_UNLOAD`) — Emitted from `CompiledMethodUnload`:
   - `ts_mono_ns: u64`
   - `code_addr: u64`
   - `root_method_id: u64`

4. `rec_type = 4` (`METHOD_ENTER`) — Optional additive extension, emitted from a JVMTI `Breakpoint` at a configured Java method entry. It recovers the Java frames that frame-pointer unwinding loses through FFM downcall stubs (see §4.2). The file version stays `1`; readers that do not understand type 4 may ignore it, but this repository's parser decodes it.
   - Enabled only when the agent is launched with `-agentpath:/path/libjprof_agent.so=break=Class.method[;Class.method...]` (semicolon or comma separated). Matching is exact against the dotted `GetClassSignature` name and `GetMethodName`. Native and abstract methods are skipped; every `SetBreakpoint` failure is logged with the exact class/method and JVMTI error name.
   - Breakpoints are resolved from `GetLoadedClasses` on `VMInit` and from the prepared class on `ClassPrepare`, so classes loaded after startup are covered.
   - The callback runs on the submitting Java thread. `tid` is `syscall(SYS_gettid)`, `ts_mono_ns` is `CLOCK_MONOTONIC`, and every method in the captured stack has a preceding `METHOD_DEF` (emitted under the same jitbin mutex).
   - Payload:
     - `ts_mono_ns: u64`
     - `tid: u32`
     - `frame_count: u32`
     - Repeated `frame_count` times: `(method_id: u64, bci: i32)` in JVMTI `GetStackTrace` order, i.e. **top-first** (the breakpoint method is first, its caller last). The symbolizer reverses this for folded bottom-to-top stacks. Captures are capped at 64 frames.

5. `rec_type = 5` (`METHOD_CODE`) — Additive extension written immediately after the `METHOD_LOAD` that describes the same region. The file version stays `1`; readers that do not understand type 5 may ignore it, but this repository's parser attaches it to the matching region for `get_method_asm`.
   - Payload:
     - `code_addr: u64`
     - `code_size: u32`
     - `code: [u8; code_size]` (the compiled machine-code bytes)
   - The dump is bounded: by default only non-JDK/application root methods are dumped; `include=pkg[;pkg...]` narrows it to class/package prefixes. Per-region cap 256 KiB, total cap 16 MiB, and at most 4096 regions per process; a skipped region still has its `METHOD_LOAD`/PC map and is reported as unavailable (with a reason) rather than as an empty disassembly.

**Agent options:** `break=Class.method[;...]` is the opt-in Java-boundary capture described above. `include=pkg[;pkg...]` narrows `METHOD_CODE` dumps. `filter=pkg[;pkg...]` is a positive main-class selector: when set, only a JVM whose main class (or `-jar` path, inspected from `/proc/self/cmdline`) matches a prefix keeps the agent; every other JVM creates no `.jitbin` and enables no JVMTI events. A prefix written `!pkg` is an explicit exclusion: a matching JVM is skipped even when other positive prefixes are present. `filter=` exists so wrapper daemons (Gradle/Maven) launched through `JAVA_TOOL_OPTIONS` exit early without littering `/tmp` or paying JVMTI overhead, while the real target still matches.

**Startup hook rule:** In `Agent_OnLoad`, request capabilities `can_generate_compiled_method_load_events`, `can_get_line_numbers`, and `can_get_source_file_name`; when breakpoint targets are configured also request `can_generate_breakpoint_events`. Register `CompiledMethodLoad`, `CompiledMethodUnload`, `VMInit`, and (when configured) `ClassPrepare`/`Breakpoint`; enable the corresponding events, and on `VMInit` call `GenerateEvents(JVMTI_EVENT_COMPILED_METHOD_LOAD)` so early compilations are not missed.

### 4.2 Timestamped Java Symbolization & Inline Expansion

HotSpot reuses code-cache addresses after recompilation/deoptimization. Index loaded regions by `(code_addr, code_addr + code_size, load_ts_ns, unload_ts_ns)` (where `unload_ts_ns = u64::MAX` until unloaded).

For a sampled user PC at `sample_ts_ns`:
1. Find the `compiled_region` where `code_addr <= pc < code_addr + code_size` AND `load_ts_ns <= sample_ts_ns < unload_ts_ns`.
2. If found, binary-search that region's sorted `PCStackInfo` entries for the entry covering `pc` (verify whether HotSpot emits start-PC or end-PC boundaries during Phase 1 testing).
3. Expand the single physical frame into virtual frames:
   - Outermost frame (root compiled method): `pkg.Class.method(File.java:line)`
   - Every inner inlined frame: `pkg.Class.helper(File.java:line)[inlined]`
   - Resolve `bci -> line_number` via the largest `start_bci <= bci` in that method's line table.
4. If PC is NOT in any Java compiled region, resolve via `blazesym` (process ELF/DWARF for user PCs; kernel symbols for kernel PCs).

### 4.3 SQLite Session Schema (WAL Mode)

Store each profiling run (or multi-window session) in SQLite with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`.

```sql
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    label TEXT,
    start_mono_ns INTEGER NOT NULL,
    end_mono_ns INTEGER,
    start_wall_iso TEXT NOT NULL,
    config_json TEXT NOT NULL,
    dropped_events INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE env_snapshot (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id),
    kernel_release TEXT NOT NULL,
    cpu_topology_json TEXT NOT NULL,
    block_devices_json TEXT NOT NULL,
    cgroup_limits_json TEXT NOT NULL,
    jvm_flags_text TEXT NOT NULL
);

-- Additive, self-describing metadata. `hardware` is the clocksource /
-- cpufreq-governor / affinity / NUMA snapshot taken at capture start; `jmh`
-- is attached by the external profiler. Missing keys mean "not recorded".
CREATE TABLE session_metadata (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_mono_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, key)
);

-- Persisted disassembly for hot methods. Counts describe the decoded region;
-- available = 0 means the code bytes were absent (reason is set), not zero
-- instructions.
CREATE TABLE method_asm (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    method TEXT NOT NULL,
    code_addr INTEGER NOT NULL,
    code_size INTEGER NOT NULL,
    load_ts_ns INTEGER NOT NULL,
    -- NULL (never 0) when available = 0.
    instruction_count INTEGER,
    bounds_checks INTEGER,
    memory_barriers INTEGER,
    safepoint_polls INTEGER,
    null_checks INTEGER,
    available INTEGER NOT NULL,
    bytes_available INTEGER NOT NULL,
    samples INTEGER NOT NULL,
    instruction_limit INTEGER NOT NULL,
    instructions_json TEXT NOT NULL,
    key_json TEXT NOT NULL,
    reason TEXT,
    PRIMARY KEY (session_id, method)
);

CREATE TABLE methods (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    method_id INTEGER NOT NULL,
    class_name TEXT NOT NULL,
    method_name TEXT NOT NULL,
    signature TEXT NOT NULL,
    source_file TEXT,
    PRIMARY KEY (session_id, method_id)
);

CREATE TABLE folded_stacks (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    kind TEXT NOT NULL,           -- 'cpu' | 'off_cpu' | 'syscall' | 'futex'
    tid INTEGER NOT NULL,
    thread_name TEXT NOT NULL,
    stack_text TEXT NOT NULL,     -- semicolon-delimited frames bottom->top
    sample_count INTEGER NOT NULL,
    total_ns INTEGER NOT NULL
);
CREATE INDEX idx_folded_lookup ON folded_stacks(session_id, kind, tid);

CREATE TABLE psi_samples (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    ts_mono_ns INTEGER NOT NULL,
    resource TEXT NOT NULL,       -- 'cpu' | 'memory' | 'io'
    some_avg10 REAL NOT NULL,
    full_avg10 REAL,
    some_total_us INTEGER NOT NULL,
    full_total_us INTEGER
);

CREATE TABLE uring_histograms (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    opcode INTEGER NOT NULL,
    bucket_us INTEGER NOT NULL,   -- log2 upper bound in microseconds
    count INTEGER NOT NULL,
    async_worker_count INTEGER NOT NULL
);

CREATE TABLE uring_outliers (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    submit_ts_ns INTEGER NOT NULL,
    complete_ts_ns INTEGER NOT NULL,
    latency_ns INTEGER NOT NULL,
    opcode INTEGER NOT NULL,
    user_data INTEGER NOT NULL,
    submit_tid INTEGER NOT NULL,
    went_async_wq INTEGER NOT NULL,
    block_latency_ns INTEGER,
    submit_stack_text TEXT,
    submit_stack_source TEXT,    -- 'jvmti-entry' | 'bpf-ffm-unwind' | NULL
    res INTEGER NOT NULL
);
CREATE INDEX idx_uring_outliers_lat ON uring_outliers(session_id, latency_ns DESC);

CREATE TABLE handoff_latency (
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
CREATE INDEX idx_handoff_session ON handoff_latency(session_id);

CREATE TABLE pmu_windows (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    cycles INTEGER,
    instructions INTEGER,
    llc_misses INTEGER,
    branch_misses INTEGER,
    dtlb_loads INTEGER,
    dtlb_load_misses INTEGER,
    dtlb_store_misses INTEGER,
    ipc REAL
);
```

`thread_cpu` stores the per-thread OS accounting sidecar.  `user_ns`/`system_ns`
are deltas of `/proc/<tid>/stat` `utime`/`stime` between snapshots taken at the
capture-window edges; the switch counters come from `/proc/<tid>/status` and
stay `NULL` when that file was unreadable (never defaulted to zero).  Only
threads readable in both snapshots get a row.

```sql
CREATE TABLE thread_cpu (
    session_id TEXT NOT NULL REFERENCES sessions(id),
    tgid INTEGER NOT NULL,
    tid INTEGER NOT NULL,
    thread_name TEXT NOT NULL,
    user_ns INTEGER NOT NULL,
    system_ns INTEGER NOT NULL,
    total_ns INTEGER NOT NULL,
    voluntary_ctxt_switches INTEGER,
    involuntary_ctxt_switches INTEGER,
    PRIMARY KEY (session_id, tid)
);
```

Additive columns are upgraded in place when a database is opened (for example
`uring_outliers.submit_stack_source`); `CREATE TABLE IF NOT EXISTS` alone
cannot add them.  Rows written before the column existed keep `NULL` and are
reported as `unattributed` rather than being assigned a guessed provenance.

### 4.4 Privilege Split & IPC Protocol

- **`jprof-daemon`** runs with `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` (or via `sudo` during development) and listens on a Unix domain socket (`/run/jprof/daemon.sock` or configurable `--socket` path with group permissions).
  - Hard guardrails enforced inside the daemon:
    - Max `capture_window` duration: `60` seconds.
    - Max sampling frequency: `1999` Hz.
    - Automatic probe detach and BPF map cleanup if the client disconnects or a capture timer expires.
    - Reject arbitrary SQL write queries (`SQLITE_OPEN_READ_ONLY` for `query_sql`, row limit 200, query timeout 2s).
- **`jprof-mcp`** runs completely unprivileged over `stdio`, translating MCP tool calls into newline-delimited JSON-RPC requests over the Unix socket to `jprof-daemon`.

### 4.5 MCP Tool Surface

Expose these exact tools (Phase 2 implements tools 1–5; Phase 3 adds 6–7; Phase 4 extends 1 & 3):

1. `configure_probes(pid?, pids?, pgid?, sample_hz?, tids?, enable_offcpu?, enable_uring?, enable_block_io?, uring_min_latency_us?)`
   - Builds a validated target set (max 16, deduplicated; `pgid` expanded from `/proc/*/stat` at configure time), updates the BPF config map (`BPF_MAP_TYPE_ARRAY`, key `0`) plus the `target_tgids` hash map, and attaches/detaches optional tracepoints.
2. `capture_window(pid?, duration_sec, label?)`
   - Bounded capture (`1..=60` sec). With `pid`, captures that single process; without `pid`, uses the most recently configured target set. Collects active probes + 1 Hz PSI, symbolizes each process with its own JVMTI log into SQLite, detaches heavy probes, returns `{ session_id, duration_ms, target_pids, handoff_count, dropped_events }`.
3. `get_overview(session_id)`
   - Compact JSON KPIs: CPU sample count, off-CPU total ms, top 5 threads by CPU/off-CPU, PSI stall deltas, `io_uring` p50/p95/p99/max and `io-wq` fallback count, PMU IPC/dTLB (Phase 4), OS CPU/context-switch totals from `thread_cpu`, c2c availability and `dropped_events`.
4. `get_folded_stacks(session_id, kind, thread_filter?, frame_prefix?, min_pct?)`
   - Default `min_pct = 0.5`. Returns compact folded-stack lines annotated with `[inlined]` and `file:line`, plus total sample count and percentage pruned.
5. `query_sql(session_id, sql)`
   - Read-only SQLite query against the session DB (enforced `LIMIT 200`, read-only connection).
6. `get_uring_outliers(session_id, limit?)` *(Phase 3)*
   - Returns top N slowest stitched `io_uring` ops with `opcode`, `latency_us`, `went_async_wq`, `block_latency_us`, `user_data`, and `submit_stack_text`.
7. `diff_sessions(baseline_id, candidate_id, kind?, min_delta_pct?)` *(Phase 3; extended post-Phase 4)*
   - Returns structured KPI deltas (CPU, off-CPU, `io_uring` p50/p99, `io-wq` fallbacks, IPC) and top positive/negative differential folded stacks.
   - Additive blocks compare `futex` waits/time, scheduler `handoffs` (all and cross-process), per-syscall preset `syscalls` (count/total/p50/p99/max/errors), per-thread PMU `pmu` counters, IPC and dTLB, per-thread OS CPU accounting `cpu_accounting` (utime/stime + context switches), JFR `custom_events`/`custom_pairs`/`custom_series`, c2c HITM with per-session `mappings_resolved`/mapping summaries, repeated-c2c rates/consistency, hot-method assembly, and JMH scores.
- `diff_sessions.c2c.repeat` carries `{baseline, candidate, comparable, hitm_per_sec{baseline, candidate, delta, delta_pct, direction}, transitions[]}`. Each side is `{present, requested, completed, failed, captured_sec, runs_with_hitm, evidence_sufficient, hitm_per_sec, run_rate_stats{min_per_sec, median_per_sec, max_per_sec}, groups_total, groups_truncated}` or `{present:false, evidence_sufficient:false, reason}`. `transitions` rows carry `mapping`, `pid`, `transition` (`stopped` | `started` | `still_consistent` | `not_consistent`), `baseline_consistent`, `candidate_consistent`, `baseline_hitm_per_sec`, `candidate_hitm_per_sec`, `delta_per_sec`, `baseline_runs_present`, `candidate_runs_present`, `in_baseline`, `in_candidate`; rows are ordered `stopped` first, then by absolute rate delta, capped at 16. `comparable` is true only when both sides have `completed >= 2`. Missing/insufficient repeat data adds `c2c_repeat_one_sided` or `c2c_repeat_insufficient` to `warnings`; when neither side repeated, no repeat warning is emitted. An `instrumentation` block plus an `instrumented_pmu` warning mark runs where JFR/JEP 520 method timing makes PMU/throughput non-comparable. Missing channels are `null`, never fabricated zero; an unconfigured syscall or an absent thread is `null`, while a configured-but-unused syscall is `0`.

---

## 5. Phased Execution Plan & Verification Gates

### Phase 0: Workspace, Environment Snapshot & Test Harness

**Deliverables:**
- Cargo workspace (`Cargo.toml` + crate skeletons) and `agent-jvmti/CMakeLists.txt`.
- `crates/jprof-bpf/build.rs` generating `vmlinux.h` via `bpftool btf dump file /sys/kernel/btf/vmlinux format c` (cached in `OUT_DIR`) and compiling a minimal placeholder BPF object via `libbpf-cargo` to verify the BPF toolchain early.
- SQLite initialization in `jprof-common` creating all tables in Section 4.3.
- Environment snapshot collector reading `/proc/cpuinfo`, `/sys/devices/system/cpu/online`, `/sys/block/*/queue/*`, `/proc/<pid>/cgroup` + cgroup v2 `cpu.max`/`memory.max`, and `jcmd <pid> VM.flags`.
- `bench-java/InlineBench.java` (deep chain of small helpers invoked in a tight loop + periodic `FileChannel` read/write so both Java inlining and kernel stacks appear).
- CLI command: `jprof env <pid> --db <path>`.

**Verification Gate (must pass before stopping):**
- `cargo check --workspace` succeeds with zero errors.
- `cmake` builds `libjprof_agent.so` cleanly (minimal `Agent_OnLoad` stub allowed ONLY in Phase 0).
- Running `jprof env <pid>` against a running `InlineBench` process populates `sessions` and `env_snapshot` in SQLite; print the verified row content.

---

### Phase 1: JVMTI Inline Capture + eBPF CPU/Off-CPU Sampler + Symbolizer

**Deliverables:**
- Complete `agent-jvmti/src/agent.cpp` implementing Section 4.1 (`METHOD_DEF`, `METHOD_LOAD` with `JVMTI_CMLR_INLINE_INFO`, `METHOD_UNLOAD`, mutex-guarded writes, `CLOCK_MONOTONIC`).
- `crates/jprof-bpf/src/bpf/config.h` and `sampler.bpf.c`:
  - Runtime config map (`target_tgid`, `tid_filter_enabled`, `enable_offcpu`, `uring_min_latency_us`).
  - `perf_event` CPU sampler capturing `(ts_mono_ns, tid, user_stack_id, kern_stack_id)` via `bpf_get_stackid` (separate user and kernel flags) aggregated in a BPF hash map or ring buffer.
  - `sched:sched_switch` + `sched:sched_wakeup` off-CPU tracker computing blocked duration per `(tid, user_stack_id, kern_stack_id)` in BPF maps.
  - Explicit `dropped_events` per-CPU or atomic counter.
- `crates/jprof-symbolizer`:
  - Parser for `/tmp/jprof-<pid>.jitbin`.
  - Timestamped `compiled_region` + `PCStackInfo` binary-search lookup (Section 4.2).
  - `blazesym` integration for native ELF and kernel addresses.
  - Unit tests verifying: (a) inline frame expansion with `[inlined]` tags, (b) `bci -> file:line` resolution, and (c) code-cache address reuse across `METHOD_UNLOAD` + reload at different timestamps.
- CLI command: `jprof record --pid <pid> --duration <sec> --db <path>` and `jprof summarize --db <path> --session <id>`.

**Verification Gate (must pass before stopping):**
- All Rust unit tests in `jprof-symbolizer` and `jprof-common` pass.
- Launch `InlineBench` with `-XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions -XX:+DebugNonSafepoints -agentpath:.../libjprof_agent.so`.
- Run `jprof record` for 5 seconds and `jprof summarize`.
- Confirm output shows folded stacks containing `InlineBench` root frames, nested `[inlined]` helper frames with `InlineBench.java:<line>`, native frames, and kernel frames, with `dropped_events == 0` (or accurately reported).

---

### Phase 2: Privilege Split (`jprof-daemon`) + Adaptive MCP Server (`jprof-mcp`) + PSI

**Deliverables:**
- `jprof-daemon`: Unix socket server managing BPF skeletons, live `configure_probes` BPF map updates, bounded `capture_window` execution (max 60s), 1 Hz `/proc/pressure/{cpu,memory,io}` polling, automatic probe detach on client disconnect or timer expiry, and SQLite persistence.
- `jprof-mcp`: Unprivileged stdio MCP server implementing tools 1–5 from Section 4.5 (`configure_probes`, `capture_window`, `get_overview`, `get_folded_stacks`, `query_sql`).
- `jprof-cli`: subcommands `jprof daemon`, `jprof mcp`, and the readiness check `jprof doctor`.

**Verification Gate (must pass before stopping):**
- Automated integration test spawning `jprof-daemon` (or testing over a local socket) and sending real MCP JSON-RPC `initialize`, `tools/list`, `tools/call` (`configure_probes` -> `capture_window` -> `get_overview` -> `get_folded_stacks` -> `query_sql`) requests over `jprof-mcp`'s stdin/stdout.
- Verify `query_sql` rejects `DROP TABLE` / `INSERT` statements.
- Verify killing the MCP client mid-capture cleanly detaches probes in `jprof-daemon`.

---

### Phase 3: `io_uring` + Block I/O Latency-Gated Stitching & Session Diffing

**Deliverables:**
- `crates/jprof-bpf/src/bpf/uring.bpf.c` (inspect `/sys/kernel/tracing/events/io_uring/*/format` and `block/*/format` first):
  - Hook `io_uring:io_uring_submit_req`, `io_uring:io_uring_queue_async_work`, `io_uring:io_uring_complete`, `block:block_rq_issue`, `block:block_rq_complete`.
  - Track in-flight requests in a BPF hash map keyed by request pointer (with cleanup on completion to prevent map exhaustion).
  - Record all completions in an in-kernel log2 latency histogram map (`opcode`, `bucket_us`, `count`, `async_worker_count`).
  - Only emit full outlier events (including submission `user_stack_id` and `user_data`) to the ring buffer when `latency_ns >= config.uring_min_latency_us * 1000`.
- Page-cache vs. block-I/O summary counters.
- `diff_sessions` implementation in `jprof-common`, exposed in both `jprof diff` CLI and MCP tool #7, plus `get_uring_outliers` (MCP tool #6).
- `bench-java/IoBench.java` (or small `io_uring` test harness) to validate latency-gated outlier capture and `diff_sessions`.

**Verification Gate (must pass before stopping):**
- Run two captures against `IoBench` (fast vs. artificially delayed / higher-overhead config).
- Verify `get_uring_outliers` returns stitched latency records above threshold without flooding SQLite with fast ops.
- Verify `diff_sessions` produces accurate p50/p99 and differential stack deltas.

---

### Phase 3+ (extension): Multi-PID / Process-Group Targeting + Handoff Latency

**Deliverables:**
- `crates/jprof-bpf/src/bpf/config.h`: replace the single `target_tgid` with a `target_count` plus a `BPF_MAP_TYPE_HASH target_tgids` (u32 tgid -> u8, max 16), mirrored in `sampler.bpf.c` and `uring.bpf.c`.
- `jprof_sample_key` gains `tgid` (still 16 bytes). `RawCpuSample`/`RawOffCpuSample`/`RawUringOutlier` carry the owning process; symbolization loads `/tmp/jprof-<tgid>.jitbin` per target (missing log is non-fatal for native targets).
- `sched_wakeup` stores the waker tgid/tid and `bpf_ktime_get_ns()` keyed by wakee tid; `sched_switch` to that wakee aggregates `handoff_ns` in count/total/max and a `log2(ns)` histogram keyed by `(producer_tgid, consumer_tid)`. Lost/overwritten wakeups are counted in the handoff diagnostics; map-full/update failures also increment `dropped_events`. Handoff shares the off-CPU sched tracepoint attachment (default enabled; `--no-offcpu` disables it).
- `handoff_latency` SQLite table (Section 4.3), `get_overview` top handoff pairs, and `jprof summarize` handoff output.
- CLI `--pid` (repeatable), `--pids`, `--pgid`; MCP `configure_probes` `pid?`/`pids?`/`pgid?` with 16-target validation and liveness checks.
- `bench-java/IpcBench.java` (two-process FIFO producer/consumer) and `scripts/multipid-vm-gate.sh`.

**Verification Gate:**
- Both IPC processes are recorded in one session on one `CLOCK_MONOTONIC` timeline.
- The session contains CPU and off-CPU samples for both processes, and `handoff_latency` has a positive producer -> consumer pair with sane p50/p99/max.
- A single-PID control capture records only the requested process.
- `cargo fmt --all --check`, `cargo check --workspace`, `cargo test --workspace`, and the Phase 1/2/3 + multi-PID VM gates all pass.

### Phase 3++ (extension): Cache-Line Contention / False Sharing (`perf c2c`)

**Deliverables:**
- `jprof-common::c2c`: structured `C2cAvailability { available, reason, vendor, virtualization, perf_path, perf_event_paranoid, events, probe_* }`; detects `perf`, `perf c2c` support (bounded `perf c2c record -e list`), CPU vendor (Intel PEBS / AMD IBS / Arm SPE), virtualization (`systemd-detect-virt` + hypervisor flag), `perf_event_paranoid`, and PMU access via a bounded `perf c2c record -- true` + `perf c2c report --stats` probe. Never fabricates HITM/PMU counters.
- Bounded `perf c2c` capture (`duration_sec` 1..=10, hard process-group timeout, self-cleaning private temp dir) and a parser for the real `perf c2c report --stdio --no-source -c pid,tid,iaddr,dso` format (exact cacheline table + Pareto attribution).
- SQLite `c2c_hotspots(session_id, cacheline, pid, tid, symbol, module, code_addr, java_method, local_hitm, remote_hitm, loads, stores, source, mapping, mapping_offset)` with index; `code_addr` is the Pareto `Code address`, `java_method` is resolved from the JVMTI JIT log when available, and `mapping`/`mapping_offset` are a best-effort `/proc/<pid>/maps` resolution of the cacheline at capture time; `get_c2c_hotspots` also groups rows by mapping path/kind and offsets (`mapping_groups`) and reports when Java method mapping is unavailable (`java_mapping`). Availability/reason and `java_methods_mapped` are stored in `sessions.config_json.c2c`; existing DBs auto-upgrade via `CREATE TABLE IF NOT EXISTS` plus idempotent `ALTER TABLE` columns.
- Daemon/MCP tools `capture_c2c(session_id?, pid?/pids?/pgid?, duration_sec?, repeat?)` and `get_c2c_hotspots(session_id, limit?)`; `get_overview` includes the c2c availability/reason and top hotspots.
- Repeated c2c (`repeat` 1..=5, default 1): each run is a separate bounded `perf c2c` capture; hotspot rows are merged by `(cacheline, pid, tid, code_addr, mapping)` with summed HITM (per-site `loads`/`stores` become `null` if any run lacked them), and `config_json.c2c.repeat` carries `{requested, completed, failed, duration_sec_each, captured_sec, wall_sec, runs_with_hitm, per_run[{index, available, reason, sampling_sec, wall_sec, hotspot_rows, local_hitm, remote_hitm, total_hitm, hitm_per_sec, loads, stores}], totals{local_hitm, remote_hitm, total_hitm, loads, stores, hitm_per_sec}, run_rate_stats{min_per_sec, median_per_sec, max_per_sec}, groups[{mapping, mapping_kind, pid, offsets, rows, local_hitm, remote_hitm, total_hitm, hitm_per_sec, runs_present, runs_total, presence, consistent}]}`. `consistent` requires `completed >= 2`, `runs_present >= 2` and `runs_present * 2 >= completed`. The block is written only when `repeat > 1`; a single-run capture leaves `config_json.c2c.repeat` absent (consumers see `null`). `hitm_per_sec` divides by the requested sampling window (`sampling_sec`, i.e. `duration_sec` per run; `captured_sec` is their sum), not by record wall time, because `perf c2c record` wall time includes process startup/teardown; `wall_sec` carries that measured overhead for diagnostics.
- `capture_window(auto_c2c=?, c2c_duration_sec=?, c2c_ipc_max=?, c2c_llc_misses_per_instruction_min=?)`: after a window, trigger a short c2c capture only if a `pmu_windows` row exists and `IPC < c2c_ipc_max` (default 1.0) and `LLC misses/instruction > c2c_llc_misses_per_instruction_min` (default 0.02). Without Phase 4 PMU data it skips with an explicit reason.
- CLI `jprof c2c --pid/--pids/--pgid --db --duration [--repeat 1..=5] [--session] [--json]`.
- `bench-java/FalseSharingBench.java` and `bench-java/false_sharing_bench.c`; committed real-format perf c2c fixture; `scripts/c2c-vm-gate.sh` (TCG asserts graceful `available:false` with a concrete reason; `JPROF_C2C_REQUIRE_HITM=1` runs bare-metal and asserts non-zero local/remote HITM).

**Verification Gate:**
- `cargo fmt --all --check`, `cargo check --workspace`, `cargo test --workspace` pass (existing Phase 1/2/3 + multi-PID tests preserved).
- `bash scripts/c2c-vm-gate.sh` passes in TCG: `capture_c2c` returns `available:false`, a concrete reason, zero rows; `get_c2c_hotspots`, `get_overview`, the CLI and the `auto_c2c` PMU-skip reason all work.
- `JPROF_C2C_REQUIRE_HITM=1 bash scripts/c2c-vm-gate.sh` on bare-metal Intel/AMD with usable PEBS/IBS asserts at least one symbolized cacheline with non-zero local/remote HITM.

### Phase 3+++ (extension): External Series / Generic Collectors (`jprof sample`)

Deliberately **not** a plugin ABI and not workload-specific: an out-of-process
collector samples `u64` counters at byte offsets in a mapped file and pushes
them to a live session.  The core stores and aggregates values; it never
interprets names, so ring occupancy, queue depth and any other gauge are the
same shape.

**Deliverables:**
- `session_series (session_id, source, name, group_key, ts_mono_ns, value)` with
  a `(session_id, name, group_key, ts_mono_ns)` index.  One row per sample.
- Daemon JSON-RPC `ingest_series(session_id, source?, samples[{name, group?,
  ts_mono_ns, value}])` — daemon-only, **not** an MCP tool.  It is rejected when
  `samples` is empty, a name/group/timestamp/value is invalid, the call carries
  more than 4096 samples, or the session would exceed 64 distinct series names.
  The per-session row cap is 500,000; when it is exceeded the oldest samples are
  evicted and `evicted` reports the count, so a gap is never silent.
- MCP tool `get_series(session_id, name?, bucket_ms?, limit?)`: bounded
  per-series/per-group `samples`, `min`, `max`, `mean`, `last`, `first_ts_ns`,
  `last_ts_ns`, `p50`/`p95`/`p99` (nearest rank, `ceil(p*n)-1`, over the raw
  samples), plus an optional sparse bucket curve.  Buckets coalesce by
  doubling the width when a group would exceed 256 buckets and report the final
  `bucket_ms` + `coalesced`.  Names (100), groups per series (16) and buckets
  (256) are capped with explicit `*_truncated` flags.  A session with no
  collector samples returns `available=false` and a concrete reason.
- CLI `jprof series --db <path> --session <id> [--name] [--bucket-ms]
  [--limit] [--json]` prints the same bounded summary from the database
  directly (no daemon needed).
- CLI `jprof sample --spec <file.json> --session <id> --socket <path>
  [--duration 1..=3600] [--interval-ms 1..=1000] [--json]`.  The spec is JSON:
  `{source?, path, sample_ms?, group?, counters[{name, offset}],
  derived[{name, a, b, modulus}]}`.  Each counter is a little-endian `u64` read
  with `pread` (no mmap, no unsafe, no BPF, no `CAP_*` beyond the socket).
  `derived` is `(a - b) mod modulus`, the free-running SPSC index case.
  Counters/derived are capped at 32 each and every offset is validated against
  the file length before sampling starts; a later short read is a hard error,
  never a zero.
- `examples/spsc-ring.json` is the reference layout (tail/head at 128/136,
  `occupancy = (tail - head) mod 65536`); other rings/DPDK stats files differ
  only in path/offsets.

**Verification Gate:**
- `cargo test -p jprof-common --lib series`, `cargo test -p jprof-daemon --lib
  series_dispatch_tests` and `cargo test -p jprof-cli --bins` pass.
- Local end-to-end: daemon + `jprof sample` against a file updated by a writer +
  `get_series` over MCP returns the pushed samples and a bucket curve.
- `jprof sample` with a spec whose offset exceeds the file length fails before
  sampling and writes nothing.

### Phase 4: Hardware PMU Counters, Lock Contention & JFR Integration

**Deliverables:**
- `perf_event_open` PMU counter collection (cycles, instructions, LLC misses, branch misses, `dTLB-loads`, `dTLB-load-misses`, `dTLB-store-misses`, computed IPC and dTLB miss rate) per capture window, with graceful fallback (`null` fields) if running in a VM without PMU access. Unsupported counters carry one top-level `unavailable_counters` reason map.
- `crates/jprof-bpf/src/bpf/locks.bpf.c` tracking `futex` wait durations aggregated with user stacks (stored as `kind = 'futex'` in `folded_stacks`).
- Hardware PMU counters are collected per thread; `pmu_windows` keeps the aggregate (including dTLB columns) and `sessions.config_json.pmu.threads`/`top_threads` expose the per-tid split.  No tid column is added to `pmu_windows`.
- `sessions.config_json.instrumentation` and `get_pmu.instrumentation` mark JFR/JEP 520 method-timing runs; `diff_sessions` refuses to present them as a clean PMU comparison (`pmu_comparable=false`, `instrumented_pmu` warning).
- Per-thread OS CPU accounting is captured as `/proc/<tid>/stat` and `/proc/<tid>/status` snapshot deltas around the window, stored in `thread_cpu`, and surfaced by `get_cpu_accounting`, `get_overview`/`get_session_details` and `diff_sessions`.  Threads that appeared or exited during the window are counted in metadata, not reported as zero; context switches are `NULL` when the status file was unreadable.
- Built-in syscall latency presets (`--syscall` / `configure_probes(syscalls:[...])`) materialize thread-scoped `syscalls:sys_enter_<name>` / `sys_exit_<name>` custom-probe pairs; `get_syscalls` reports count/total/avg/p50/p99/max and bounded outliers.  Only actual syscalls are visible (vDSO paths are not).  Matched pairs also accumulate into a bounded per-(pair, tid) map stored in `custom_probe_pair_threads` (count/total/max, no per-thread histogram) and exposed as per-thread slices; a pair is charged to the completing thread, and map overflow is reported as `pair_thread_dropped`, never by overwriting another thread.
- Optional JFR sidecar collection via `jcmd <pid> JFR.start`/`JFR.dump` for `jdk.GCPhasePause`, `jdk.SafepointBegin`/`SafepointEnd`, `jdk.ExecutionSample`, and (if target JDK >= 25) guarded on-demand JEP 520 method timing capped at max 5 methods per capture.  The Java-depth extension adds `jdk.ObjectAllocationSample`, `jdk.JavaMonitorEnter` and `jdk.VirtualThreadPinned` under the same bounded sidecar.
- On Linux with target JDK 25+, the recording also enables JEP 509 `jdk.CPUTimeSample` (`throttle=10ms`) and `jdk.CPUTimeSamplesLost`.  Parsed CPU-time stacks (including native FFM frames executed on the sampled thread) and the summed `lostSamples` counter are surfaced as `jfr.cputime` in `get_jfr` and as folded stacks with `kind = "jfr_cpu"` in `get_folded_stacks`.  Sample count is the weight; JFR attaches no per-sample duration, so no nanoseconds are synthesized.  If `JFR.start` rejects the experimental settings, the recording is retried without them and the zero-event reason is recorded.  `break=` Java-boundary capture remains an opt-in fallback and is not enabled by default.

**Verification Gate (must pass before stopping):**
- Capture a window on a lock-contended + GC-allocating Java workload.
- Verify `get_overview` reports IPC (or graceful `null` if PMU unavailable), `futex` folded stacks show contended lock sites, and GC/safepoint pause totals appear in the session overview.

### Post-Phase-4 Java-depth JFR data contract

`sessions.config_json.jfr` (and `get_jfr`) additionally exposes:

- `allocation_samples`: `available`, `reason`, `event_count`,
  `sampled_weight_bytes`/`sampled_weight_mib`, `top_classes`, `top_stacks`,
  `top_threads`, echoed `throttle`, and explicit `missing_weight_events` /
  `unknown_class_events` / `empty_stacks` / `truncated_stacks` /
  `events_truncated`.  `weight_bytes` is a sampled estimate, never exact
  allocated bytes.
- `monitor_enter`: `available`, `reason`, `event_count`, `total_ns`/`max_ns`,
  `top_monitor_classes`, `top_stacks`, `top_threads`, echoed `threshold`, and
  the same explicit diagnostics.
- `virtual_thread_pinned`: `available`, `reason`, `event_count`,
  `total_ns`/`max_ns`, `reasons`, `blocking_operations`, `top_carriers`,
  `top_stacks`, `top_threads`, echoed `threshold`, and diagnostics.
- `heap`: `available`, `reason`, `max_heap_bytes`/`min_heap_bytes`/
  `initial_heap_bytes`, `memory_usage` (samples, last used/committed/max,
  used min/max), `gc_summary` (events, last before/after, after-GC min/max),
  bounded `memory_series`/`gc_series` timelines (up to 256 points each,
  `series_truncated` when older points were dropped), and `old_object_samples`
  (`available`, reason, event count, truncation,
  top 20 by shallow `object_size` with class, array elements, age, allocation
  time, `last_known_heap_usage`, allocation stack and stack truncation).
  `object_size` is shallow size, not retained size; no heap dump is forced.

Every channel reports `available:false` with a concrete reason when no event
was parsed; zero is a real observation only when the event count is zero, and
no pause, allocation weight, contention or pinning duration is synthesized.

### Post-Phase-4 custom JFR event contract

`capture_window(..., jfr_events:[...])` / `record --jfr-event NAME` accepts up
to 16 exact application JFR event names.  No application-specific event or
field name is built into jprof; the caller chooses the types and the target JVM
must load/register its event class before `JFR.start`.

`sessions.config_json.jfr` (and `get_jfr`) additionally exposes:

```json
"custom_events": {
  "available": true,
  "reason": "parsed 3145 custom JFR event(s) for 2 requested type(s) from 1 JVM(s)",
  "requested": ["com.example.QueueEnqueue", "com.example.QueueDequeue"],
  "max_event_types": 16,
  "max_events_per_type": 20000,
  "max_fields_per_type": 64,
  "max_top_values_per_field": 10,
  "note": "top_values is a bounded first-seen sample, not a guaranteed global top N",
  "event_types": {
    "com.example.QueueEnqueue": {
      "event_count": 3145,
      "events_truncated": false,
      "fields_truncated": false,
      "fields": {
        "queue": {
          "observed": 3145, "nulls": 0, "types": {"string": 3145},
          "top_values": [{"value": "ring-0", "count": 3145}],
          "other_values": 0, "values_truncated": false,
          "numeric": {"count": 0, "min": null, "max": null, "sum": 0}
        }
      }
    }
  }
}
```

The contract is deliberately bounded and lossy:

- at most 16 requested event types, 20,000 parsed events per type, 64 fields
  per type and 10 retained scalar values per field;
- `top_values` is a bounded first-seen sample, not a guarantee of the true
  global top N; `values_truncated`/`other_values` report what was dropped;
- object/array fields contribute type counts, and conventional JFR object
  labels (`javaName`/`osName`/`name`) are used for scalar top values; full
  nested values and stack traces are not persisted;
- `events_truncated`/`fields_truncated` are explicit; a bounded aggregate must
  never be presented as a complete event census.

Custom events are printed with `jfr print --stack-depth 0` in a separate
command from the standard channels.  A custom-print failure marks only
`custom_events.available=false` with the exact reason; it does not discard the
GC/safepoint/execution data.  The class must be registered before `JFR.start`;
an unregistered type is accepted by `JFR.start` but produces zero events, which
is reported rather than treated as an error.

### Post-Phase-4 custom JFR pairing contract

`capture_window(..., jfr_pairs:[...])` / `record --jfr-pair-spec FILE` accepts
up to 8 generic recipes.  A recipe selects `start_event`, `end_event`, 1..=4
scalar `key_fields`, and an optional `timestamp_field`.  The start/end event
types are added to the custom-event capture automatically.

`sessions.config_json.jfr.custom_pairs` (and `get_jfr.custom_pairs`) exposes:

```json
"custom_pairs": {
  "available": true,
  "reason": "matched 1094 custom JFR pair(s) ...",
  "requested": [{"name":"ring","start_event":"...","end_event":"...",
                 "key_fields":["queue","seq"],"timestamp_field":null}],
  "max_pairs": 8,
  "max_key_fields": 4,
  "max_inflight_per_pair": 10000,
  "max_outliers_per_pair": 10,
  "pairs": {
    "ring": {
      "start_event": "com.example.QueueEnqueue",
      "end_event": "com.example.QueueDequeue",
      "matched": 1094,
      "unmatched_starts": 1,
      "unmatched_ends": 0,
      "negative_latency": 0,
      "missing_key_fields": 0,
      "non_scalar_key_fields": 0,
      "missing_timestamp": 0,
      "overwrites": 0,
      "inflight_overflow": 0,
      "events_truncated": false,
      "total_ns": 1246841554,
      "max_ns": 3164164,
      "avg_ns": 1139708.9,
      "p50_ns": 1570425.4,
      "p99_ns": 2093308.8,
      "max_us": 3164.164,
      "histogram_buckets": 32,
      "max_outliers": 10,
      "outliers": [
        {"key":"queue=ring-0;seq=1052",
         "key_values":{"queue":"ring-0","seq":"1052"},
         "start_ts_ns":1796905294881527565,
         "end_ts_ns":1796905294884691729,
         "latency_ns":3164164}
      ]
    }
  }
}
```

The default timestamp is the JFR `startTime`, parsed from ISO-8601 into epoch
nanoseconds.  A custom `timestamp_field` may be an integer or ISO-8601 string
and must be comparable on both sides; do not mix unrelated clock domains such
as `System.nanoTime()` from separate processes.  Latency is end minus start;
negative intervals are counted and dropped, not silently clamped.

Pairing is streaming with a bounded in-flight map; an end without a start is
`unmatched_ends`, a start without an end is `unmatched_starts`, and replacing a
live start is `overwrites`.  The 100,000-event cap and 10,000 in-flight cap are
explicit; `events_truncated`/`inflight_overflow` are never hidden.  This layer
does not infer a canonical application marker ABI.

### Post-Phase-4 custom JFR series contract

`capture_window(..., jfr_series:[...])` / `record --jfr-series FILE` accepts up
to 8 bounded metric-series recipes.  A recipe selects an `event`, a numeric
`field`, an optional scalar `group_by` field (for example `queue`) and an
optional `bucket_ms` (default 100).  The event type is added to the custom-event
capture automatically.

A series is a per-group, per-bucket aggregate of an integer event field.  It is
the intended path for application-defined queue occupancy or backpressure
telemetry: the application emits periodic events carrying the queue depth, and
the series reports the queue's depth over time without retaining every event.
It does not require the enqueue/dequeue start-end correlation used by
`custom_pairs`.

`sessions.config_json.jfr.custom_series` (and `get_jfr.custom_series`) exposes:

```json
"custom_series": {
  "available": true,
  "reason": "parsed 1000 series sample(s) across 1 spec(s) and 2 group(s) from 1 JVM(s)",
  "requested": [{"name":"backlog","event":"com.example.QueueStats",
                 "field":"backlogBytes","group_by":"queue","bucket_ms":100}],
  "max_specs": 8, "max_events": 20000, "max_groups": 16,
  "max_buckets_per_group": 256,
  "series": {
    "backlog": {
      "event": "com.example.QueueStats", "field": "backlogBytes",
      "group_by": "queue", "requested_bucket_ms": 100.0,
      "bucket_ms": 100.0, "coalesced": false,
      "start_ts_ns": 1796905294881527565, "end_ts_ns": 1796905304881527565,
      "events_seen": 1000, "events": 998, "nulls": 2, "non_numeric": 0,
      "missing_timestamp": 0, "null_groups": 0, "non_scalar_groups": 0,
      "events_truncated": false, "groups_truncated": false,
      "groups": {
        "ring-0": {
          "count": 500, "min": 0, "max": 65536, "sum": 8123456,
          "avg": 16246.9, "last": 1024, "points": 100,
          "buckets": [
            {"start_ts_ns": 1796905294900000000, "count": 5,
             "min": 0, "max": 8192, "sum": 12345, "avg": 2469.0, "last": 8192}
          ]
        }
      }
    }
  }
}
```

Bounds and semantics:

- at most 8 specs, 20,000 matching events considered per spec, 16 groups per
  spec and 256 buckets per group;
- groups beyond 16 fold into `__other__` and set `groups_truncated`; buckets
  beyond 256 are merged by doubling the effective bucket width, which is
  reported as `bucket_ms` (`coalesced=true`) while min/max/sum stay exact;
- buckets are absolute epoch-nanosecond ranges aligned to `bucket_ms`; only
  non-empty buckets exist, so a missing bucket is absent data, never a
  fabricated zero;
- only integer values are aggregated.  Null/missing values, floats, strings
  and booleans are counted in `nulls`/`non_numeric` and are never coerced;
- group keys are scalar values truncated to 160 characters, so two distinct
  long keys can merge; missing/null group keys use `(null)`;
- `events_truncated` is explicit when the 20,000-event cap was reached.

The parser uses the same `jfr print --stack-depth 0` output as custom events;
a series parse failure does not discard custom events, pairs, or the standard
channels.

---

## 6. Execution Protocol

Start with **Phase 0** (unless instructed to work on a later phase). On every phase:

1. Inspect the local environment, headers, kernel tracepoint formats, and installed crate versions relevant to that phase.
2. State any concrete environment mismatches before writing code.
3. Implement all deliverables for the active phase completely—no TODO stubs.
4. Run the phase's verification gate and show the actual observed output.
5. Stop and wait for approval before starting the next phase.
