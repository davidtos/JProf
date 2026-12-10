# BlindApp — blind profiling analysis

Target: `bench-java/blind/BlindApp.java` (not modified). Analysis is evidence-first: every
finding below is anchored to a completed jprof capture, not to source reading alone. The
source is cited only as the code location of the observed behaviour.

## Harness, evidence inventory, and limits

- Harness: `scripts/blind-vm.sh` (root QEMU) + guest driver `scripts/blind-guest.sh` +
  real `jprof daemon`/`jprof mcp` + `crates/jprof-mcp/examples/blind_probe.rs`.
- Completed run (no re-run needed): `bench-java/blind/profile-summary.txt`,
  `bench-java/blind/results/part{1..6}.{json,log,probe.log}`, raw DB `results/blind.db`
  (`folded_stacks`, `handoff_latency`, `psi_samples`, `methods`).
- Per mode: 6 s capture after 3 s warm-up, `sample_hz=249` (≈4.016 ms/sample),
  `-Xms32m -Xmx256m -XX:+PreserveFramePointer -XX:+DebugNonSafepoints`, one JVM.
- JFR is enabled by the harness only for **part4** and **part6** (`JFR_MODES` in
  `scripts/blind-guest.sh`); the other modes report `jfr_available=false`.
- **PMU / c2c are unavailable in the TCG guest** (`perf_event_open(cycles|instructions|
  branch-misses|LLC-load-misses) = ENOENT`, `virtualization=hypervisor`; `auto_c2c` is
  disabled by default). This is an environment limitation, **not an application fault**,
  and no finding below depends on it.
- Thread names are truncated to 15 chars by the kernel (`BlindApp-net-cl`,
  `BlindApp-read-`, `BlindApp-slot-`), which is cosmetic.

Session IDs used below:

| mode | session |
|---|---|
| part1 | `05a56e01-5751-43b5-a3f0-3073ceb43ca4` |
| part2 | `83d324f1-736f-4a1e-8543-898e7f5fba84` |
| part3 | `657d37be-cb61-4554-9499-55db9b3047ba` |
| part4 | `428fb418-861c-4773-bf88-b83e8aaa99b9` |
| part5 | `87d5b7a7-fcf3-4adf-a385-1aff21376865` |
| part6 | `302fa551-a807-48dc-9df3-05f52259f5a8` |

Per-mode capture totals (CPU = perf on-CPU samples; off-CPU/futex = sched_switch/futex probes):

| mode | CPU samples / CPU ms | off-CPU samples / ms | futex count / ms | JFR |
|---|---|---|---|---|
| part1 | 6092 / 24465.9 | 1020 / 22216.4 | 521 / 21845.3 | off |
| part2 | 1631 / 6550.2 | 14885 / 37293.2 | 103 / 32109.2 | off |
| part3 | 3129 / 12566.3 | 96 / 31836.6 | 94 / 31687.6 | off |
| part4 | 6000 / 24096.4 | 4072 / 69071.1 | 2874 / 61925.6 | on: 40 GC, 497.9 ms |
| part5 | 1566 / 6289.2 | 56899 / 59534.3 | 55992 / 62341.4 | off |
| part6 | 3220 / 12931.7 | 6680 / 94021.0 | 3651 / 88672.2 | on: 144 GC, 2871.1 ms |

Severity is based on measured cost (blocked time, GC/safepoint share, CPU share of the
faulty code) and on whether the code can be fixed independently.

---

## Findings

### 1. part1 — `fsync()` on every single byte, inside the shared monitor  [severity: HIGH]
- **Fault type:** blocking I/O (durability syscall per byte) + synchronization (lock held
  across the blocking syscall).
- **Location:** `bench-java/blind/BlindApp.java:87-90` — `synchronized (IO_LOCK)` at 87,
  `out.write(one, 0, 1)` at 89, `out.getFD().sync()` at 90; the shared `FileOutputStream`
  is created at 81 and is used by both `BlindApp-file-a` and `BlindApp-file-b` (98-99).
- **Evidence** (session `05a56e01-5751-43b5-a3f0-3073ceb43ca4`):
  - CPU 6092 samples / 24465.9 ms over an 8449.9 ms window. Writer-thread samples:
    `BlindApp-file-b` 1530 (25.1 %), `BlindApp-file-a` 1519 (24.9 %).
  - Deepest app frame on the writer path: `BlindApp.lambda$part1$0(BlindApp.java:89)`
    1162 samples (19.1 %) → `java.io.FileOutputStream.write` /
    `Java_java_io_FileOutputStream_writeBytes`; `BlindApp.lambda$part1$0(BlindApp.java:90)`
    366 samples (6.0 %) → `java.io.FileDescriptor.sync` → `sync0` →
    `__x64_sys_fsync;do_fsync` (81 samples, 1.3 %).
  - Monitor cost: `SharedRuntime::complete_monitor_locking_C` appears in 2994/6092 stacks
    (49.1 %), `LightweightSynchronizer::inflate_and_enter` in 1339 (22.0 %) — the monitor
    is inflated, and `SpinPause` accounts for 2166 samples (35.6 %): peers spin before
    parking while the lock holder is inside `write`/`fsync`.
  - Off-CPU 1020 samples / 22216.4 ms: 921 samples (90.3 %) end in `ObjectMonitor::enter`
    behind `lambda$part1$0:87` / `lambda$part1$1:117` (≈21.8 ms per off-CPU wait); futex
    521 events / 21845.3 ms.
- **Why it is a fault:** one disk durability flush per single byte, and the monitor is held
  for the whole `write + fsync`, so the second writer waits out every flush. Nothing in the
  workload requires per-byte durability.
- **Fix:** buffer writes (e.g. `BufferedOutputStream`/`FileChannel` with a 64 KiB buffer),
  `fsync` once per batch or only at close, and never hold the monitor across I/O.

### 2. part1 — `RandomAccessFile` `seek`/`readFully`/`seek`/`write` of 1 byte per iteration, two readers serialized  [severity: HIGH]
- **Fault type:** blocking I/O + unnecessary global synchronization.
- **Location:** `bench-java/blind/BlindApp.java:112-123` — `synchronized (FILE_LOCK)` at
  117, `file.seek(position)` 118, `file.readFully(one)` 119, `file.seek(position)` 121,
  `file.write(one)` 122; two reader threads started at 129-130 over the same 256 KiB file.
- **Evidence** (session `05a56e01-5751-43b5-a3f0-3073ceb43ca4`):
  - Reader threads: `BlindApp-read-b` 1536 (25.2 %), `BlindApp-read-a` 1499 (24.6 %).
  - Frames: `BlindApp.lambda$part1$1(BlindApp.java:117)` 1519 samples (24.9 %) in the
    monitor enter, `:122` 554 (9.1 %), `:119` 535 (8.8 %), `:118` 208 (3.4 %),
    `:121` 188 (3.1 %); `RandomAccessFile` frames in 1499 samples (24.6 %),
    `llseek@GLIBC_2.2.5` 265 (4.3 %), `ksys_read` 271 (4.4 %).
  - The reads are page-cache hits (`ksys_read` is on-CPU, not off-CPU): the cost is the
    four syscalls per byte plus the lock, not disk latency.
  - Off-CPU: 546/1020 samples (53.5 %) are readers parked in `ObjectMonitor::enter`
    (≈21.8 ms per off-CPU wait); futex rows for readers: 265 (50.9 %).
- **Why it is a fault:** four syscalls per one-byte update and a process-wide lock around
  independent file descriptors; the two readers serialize on `FILE_LOCK` even though each
  has its own `RandomAccessFile`.
- **Fix:** use one `FileChannel` per thread with a pooled `ByteBuffer` and positional
  `read`/`write` (`pread`/`pwrite`), batch many records per syscall, and drop the shared
  lock (per-thread descriptors/cursors, or a per-file lock only if atomicity is required).

### 3. part2 — per-byte TCP request/response with `TCP_NODELAY` (one syscall and one tiny segment per byte)  [severity: HIGH]
- **Fault type:** socket behavior / blocking network I/O; no batching or buffering.
- **Location:** server `bench-java/blind/BlindApp.java:146-152` (`in.read(one)` at 146,
  `out.write(one,0,1)` 150, `out.flush()` 151, `setTcpNoDelay(true)` 141); client
  `:168-176` (write 170, flush 171, read 172, `setTcpNoDelay(true)` 165).
- **Evidence** (session `83d324f1-736f-4a1e-8543-898e7f5fba84`):
  - CPU 1631 samples / 6550.2 ms over 7899.4 ms. Client 803 (49.2 %), server 590 (36.2 %).
  - Frame names prove the cost is the write syscall, not computation:
    `ksys_write` in 786 samples (48.2 %), `tcp_sendmsg` 751 (46.0 %),
    `SocketDispatcher.write0` 835 (51.2 %), `ksys_read` 186 (11.4 %), `Net.poll` 156
    (9.6 %). Example top stack:
    `...;java.net.Socket$SocketOutputStream.write;SocketDispatcher.write0;Java_sun_nio_ch_SocketDispatcher_write0;__syscall_cancel_arch_end`
    (59 samples) and `tcp_sendmsg → tcp_write_xmit → __ip_queue_xmit` (49 samples).
  - Off-CPU 14885 samples / 37293.2 ms: `tcp_recvmsg;tcp_recvmsg_locked;sk_wait_data`
    7428 (49.9 %) and `NioSocketImpl.park;Net.poll` 7353 (49.4 %) — each side blocks
    waiting for the peer's single byte (RTT-bound ping-pong).
- **Why it is a fault:** a 1-byte payload per `write()` produces one syscall and one
  ~1-byte TCP segment per byte of data; `TCP_NODELAY` disables coalescing and the explicit
  `flush()` per byte adds nothing (raw `SocketOutputStream` is unbuffered). accept/connect
  never appear in the profile, so connection setup is *not* the issue.
- **Fix:** wrap both sides in `BufferedInputStream`/`BufferedOutputStream` and exchange
  batched frames (4–64 KiB); flush per batch, not per byte; consider `SocketChannel` +
  `Selector` or the NIO buffer APIs; keep `TCP_NODELAY` only once messages are batched.

### 4. part3 — `process()` is a 64-case megamethod and is never inlined  [severity: MEDIUM]
- **Fault type:** method size / inlining absence (dispatch overhead + I-cache/uop-cache
  pressure, no cross-boundary optimisation).
- **Location:** `bench-java/blind/BlindApp.java:213-293`, hot call at 192,
  `switch ((int)(x & 63L))` at 215-280, 6-iteration fix-up loop 281-291.
- **Evidence** (session `657d37be-cb61-4554-9499-55db9b3047ba`, CPU 3129 samples /
  12566.3 ms):
  - `BlindApp.process(BlindApp.java)` 293 samples (9.4 %), plus line-specific
    `BlindApp.process(BlindApp.java:287)` 149 (4.8 %), `:285` 72 (2.3 %), `:278` 38
    (1.2 %), `:245`/`:284`/`:286` smaller — ≈20 % of CPU in callee frames that carry
    **no `[inlined]` marker**.
  - Caller: `BlindApp.lambda$part3$0(BlindApp.java:192)` 1184 samples (37.8 %).
  - Contrast: inlined callees are explicitly tagged in the same capture, e.g.
    `BlindApp.dispatch(BlindApp.java:381)[inlined]` — `process` is not.
- **Why it is a fault:** a ~64-way tableswitch plus a loop is far above C2's
  `FreqInlineSize` (325 bytecodes), so every iteration pays a real call and the switch
  body can never be specialised/folded into the caller.
- **Fix:** split `process` into small, per-case helpers (or a table of method handles that
  C2 can inline piecewise), and move the 6-iteration fix-up loop into its own small
  method so the hot switch remains inlinable.

### 5. part3 — megamorphic interface dispatch: `Op.apply` is a real call for 8 receiver types  [severity: MEDIUM]
- **Fault type:** dispatch / inlining absence at a megamorphic call site.
- **Location:** interface `Op` at `bench-java/blind/BlindApp.java:295-297`, 8
  implementations 299-378, wrapper `dispatch(Op,long)` 380-382, hot call at 202-203
  (`acc += dispatch(op, i)`).
- **Evidence** (session `657d37be-cb61-4554-9499-55db9b3047ba`):
  - `BlindApp.lambda$part3$1(BlindApp.java:203)` 485 samples (15.5 %) with
    `BlindApp.dispatch(BlindApp.java:381)[inlined]` — the wrapper *is* inlined, so samples
    land on the `op.apply(value)` call site.
  - The callee is never inlined: eight separate callee frames,
    `BlindApp$FoldOp.apply` 75, `BlindApp$MixOp.apply` 71, `BlindApp$XorOp.apply` 69,
    `BlindApp$SwapOp.apply` 68, `BlindApp$RotateOp.apply` 62, `BlindApp$ShiftOp.apply` 62,
    `BlindApp$AddOp.apply` 62, `BlindApp$MulOp.apply` 51 — 520 samples (16.6 %) — plus an
    unresolved JIT frame at the call site, `[unknown]@0x7f6957a81368`, 449 samples
    (14.35 %). None of these frames is annotated `[inlined]`.
- **Why it is a fault:** the call site sees 8 receivers (bimorphic inlining limit is 2),
  so C2 emits an indirect/vtable call per element and loses constant propagation into the
  small arithmetic kernels.
- **Fix:** replace the interface with an `int`/`enum` opcode and a `switch` (or a
  table-driven formula) so the op is monomorphic, or specialise the loop once per op
  (8 loop bodies / method handles) so the body is inlined.

### 6. part4 — autoboxing `Long.valueOf(i)` into `Long[] BOX` on the hot path  [severity: MEDIUM]
- **Fault type:** allocation / GC pressure from boxing.
- **Location:** `bench-java/blind/BlindApp.java:413-419`, allocation at 414
  (`BOX[(int)(i & (BOX.length-1))] = Long.valueOf(i)`), extra box at 418.
- **Evidence** (session `428fb418-861c-4773-bf88-b83e8aaa99b9`; JFR sidecar on):
  - CPU: `BlindApp.lambda$part4$0(BlindApp.java:414);java.lang.Long.valueOf(Long.java:1000)[inlined];
    OptoRuntime::new_instance_C;InstanceKlass::allocate...` — 79 samples (1.3 %), all on
    `BlindApp-box` (1069 samples, 17.8 % of CPU).
  - JFR (6 s window): `gc_count=40`, `gc_total_ms=497.882`, max GC pause 25.83 ms;
    `safepoint_count=45`, `safepoint_pause_ms=178.716` — ~8.3 % of the JFR window in GC
    pauses, on an allocation-only workload with `-Xmx256m`.
- **Why it is a fault:** `Long.valueOf` allocates for every value outside −128..127, so the
  loop creates one object per iteration and `BOX` keeps 8192 of them alive (promotion
  pressure). The GC is caused by the application, not by "normal" idle collection.
- **Fix:** use a primitive `long[]` (or a padded per-thread ring buffer) and drop the
  boxing; if a heap structure is required, use primitive collections.

### 7. part4 — false sharing: four threads write distinct `volatile long` fields of one `Slots` object  [severity: MEDIUM, latent]
- **Fault type:** false sharing / cache-line contention (no lock is involved).
- **Location:** `bench-java/blind/BlindApp.java:384-406` (`Slots` with `volatile long
  slot0..slot7` at 385-392, `put` switch 394-405), call at 431 from four threads
  (`BlindApp-slot-0..3`, started 423-434); hot loop at 428.
- **Evidence** (session `428fb418-861c-4773-bf88-b83e8aaa99b9`):
  - The four slot threads are CPU-bound in the shared object's code path:
    `BlindApp.lambda$part4$1(BlindApp.java:428)` — 4502/6000 CPU samples (75.0 %).
  - The writes go through `Slots.put` at line 431; only 11 samples (0.18 %) land inside
    `put`, because the put is outside the 1M-iteration inner loop. There is **no app lock**
    (each app thread shows only ≈20-22 futex events, matching the JFR sampler's
    suspend/resume handshakes whose off-CPU stacks are `rt_sigsuspend`/`SR_handler`;
    `JFR Sampler Thr` alone owns 2051/2874 futex rows). So the cost of sharing would be
    pure cache-coherence traffic.
  - The fields are eight `long`s in one object (header + 8×8 B), so `slot0..slot3` share a
    cache line and four threads invalidate it in turn.
  - c2c/HITM cannot quantify it here: PMU/c2c are unavailable in the TCG guest
    (`capture_c2c` reports "no c2c capture recorded"; `auto_c2c` disabled). This is an
    environment limit, not the app's fault.
- **Why it is a fault:** the `Slots` layout is the textbook false-sharing pattern; the
  measured impact is currently *bounded* because `put` is outside the hot loop, but moving
  the publish into the loop (or shortening the loop) would make the 4-thread 75 % CPU path
  ping-pong on one line. Reported as a deliberate, latent structural fault.
- **Fix:** pad each slot to its own cache line (`@Contended`, or 8×`long` padding per
  slot), or give each thread its own cell object, or accumulate locally and publish once
  per batch.

### 8. part5 — fair-mode `ReentrantLock(true)` with six threads: lock convoy  [severity: HIGH]
- **Fault type:** synchronization / lock contention (fairness + park/unpark handoff).
- **Location:** `bench-java/blind/BlindApp.java:21` (`new ReentrantLock(true)`), used at
  452 (`lock()`) and 456 (`unlock()`) by six `BlindApp-lock-*` threads (447-460).
- **Evidence** (session `87d5b7a7-fcf3-4adf-a385-1aff21376865`):
  - futex: **55992** events / 62341.4 ms (≈1.11 ms per park); the six threads park almost
    identically often (≈9.3k each): `BlindApp-lock-5` 9322 waits / 5408.9 ms,
    `-1` 9317 / 5411.9, `-3` 9319 total, `-4` 9314 total, `-0` 9315 total,
    `-2` 9310 total.
  - Off-CPU: 56899 samples / 59534.3 ms, 99.8 % end in
    `Thread.lambda$part5$0:452;ReentrantLock.lock[inlined];AbstractQueuedSynchronizer.acquire:1030/790;
    LockSupport.park:223;Unsafe_Park;Parker::park`.
  - CPU 1566 samples: `ReentrantLock.unlock:495[inlined];AbstractQueuedSynchronizer.release:1100[inlined];
    AbstractQueuedSynchronizer.signalNext:646;LockSupport.unpark:183;
    pthread_cond_signal` — 356 samples (22.7 %), and `Unsafe_Park` in 984 (62.8 %).
  - The actual locked work is small: `BlindApp.critical(BlindApp.java:441)` appears in only
    102 CPU samples (6.5 %); each thread is parked roughly 65-70 % of wall time
    (4.7-5.4 s of the 7.78 s window). The lock is held only ≈5 % of the time, yet
    throughput collapses to the handoff rate.
- **Why it is a fault:** fair mode forces FIFO handoff and an unpark on every release
  (no barging), so each of the 6 threads pays a park/unpark round trip for a critical
  section of a few microseconds; measured lock duty cycle is only ≈5 % (0.41 s of critical
  work over 7.8 s of wall), yet throughput is roughly an order of magnitude below the
  1/hold-time ceiling — the rest is park/unpark handoff.
- **Fix:** use the default unfair lock (or `tryLock` with backoff), and preferably remove
  the lock (finding 9). Batch work per acquisition rather than acquiring per unit.

### 9. part5 — needless global lock around independent per-thread work + oversized critical section  [severity: MEDIUM]
- **Fault type:** coarse-grained synchronization / no shared state to protect.
- **Location:** `bench-java/blind/BlindApp.java:452-456` calling `critical(n)` (438-444,
  2048-iteration loop) under `QUEUE_LOCK`; `n` is thread-local (`long n = id;` at 450).
- **Evidence** (session `87d5b7a7-fcf3-4adf-a385-1aff21376865`):
  - The lock protects nothing shared: every thread mutates only its own `n`, yet
    off-CPU is 56899 samples / 59534.3 ms vs only 1566 CPU samples / 6289.2 ms over a
    7775.8 ms window (≈0.8 core busy, six threads parked).
  - Only 102/1566 CPU samples (6.5 %) are inside `BlindApp.critical(BlindApp.java:441)`;
    the rest is `Parker::park` / `unpark` / `signalNext` (finding 8).
- **Why it is a fault:** the workload is embarrassingly parallel but is serialized through
  one lock; the 2048-iteration `critical()` body additionally lengthens the hold time that
  every peer must wait for.
- **Fix:** delete the lock entirely; keep `n` local and publish once (or use a
  `LongAdder`/striped accumulator). If a lock must stay, shrink the critical section
  (e.g. 1/1000 of the iterations per acquisition) and use the unfair lock.

### 10. part6 — 6 MiB `byte[]` per iteration: humongous allocations → allocation failure, full GC, zeroing/page-fault storm  [severity: HIGH]
- **Fault type:** allocation / GC (humongous-object churn + first-touch/zeroing cost).
- **Location:** `bench-java/blind/BlindApp.java:470` (`byte[] block = new byte[6 * 1024 * 1024]`),
  sparse touch 471-472, retained in `lastBuffer` at 478; two `BlindApp-alloc-*` threads
  (465-483).
- **Evidence** (session `302fa551-a807-48dc-9df3-05f52259f5a8`; JFR sidecar on):
  - CPU 3220 samples / 12931.7 ms: `OptoRuntime::new_array_C → TypeArrayKlass::allocate_common
    → MemAllocator::allocate → __memset_avx2_unaligned_erms` at
    `BlindApp.lambda$part6$0(BlindApp.java:470)` — 1765 (54.8 %) / 1651 (51.3 %) samples;
    `asm_exc_page_fault → do_anonymous_page → alloc_anon_folio → alloc_pages_mpol`
    1399 samples (43.4 %); `mmap64` 253 (7.9 %); `G1FullGC*` 399 (12.4 %).
  - Off-CPU 6680 samples / 94021.0 ms: `G1CollectedHeap::attempt_allocation_humongous`
    **1291 (19.3 %)** — the 6 MiB object is a humongous allocation (G1 region is 1 MiB for
    this 256 MiB heap; threshold is region/2); `G1PageBasedVirtualSpace::commit` 1159
    (17.4 %) with `vm_mmap_pgoff;down_write_killable;rwsem_down_write_slowpath`;
    `new_array_C` 1968 (29.5 %); `G1CollectedHeap::satisfy_failed_allocation →
    do_full_collection → G1FullCollector::collect` 161 samples — allocation failure
    triggered real full GCs.
  - JFR (6 s window): `gc_count=144`, `gc_total_ms=2871.060` (**47.9 %** of the window),
    107 `GC Pause` (max 121.4 ms), 20 `Pause Remark` (310.6 ms), 17 `Pause Cleanup`;
    `safepoint_count=136`, `safepoint_pause_ms=2119.783` (max 277.9 ms).
  - futex: `G1FullGCMarkTask::work → G1FullGCMarker::complete_marking` 369 samples (10.1 %).
- **Why it is a fault:** two threads allocate a fresh 6 MiB object continuously (≈12 MiB
  per iteration), each object spans six humongous regions, and the JVM zeroes all 6 MiB and
  faults in every page. The heap (256 MiB) cannot absorb the churn, so allocations fail and
  fall back to full GC. The GC threads parking in futex (seen in the profile) are a symptom,
  not the fault.
- **Fix:** reuse a preallocated per-thread buffer (or a small pool of buffers) instead of
  allocating per iteration; if fresh data is needed, use chunked buffers sized below the
  humongous threshold; drop the `lastBuffer` retention; consider `-XX:G1HeapRegionSize` /
  larger heap only as a mitigation, not a fix.

### 11. part6 — per-iteration `StringBuilder` + 256 `Integer.toHexString` allocations  [severity: LOW]
- **Fault type:** allocation churn (secondary to finding 10, but a distinct code site).
- **Location:** `bench-java/blind/BlindApp.java:474-479` —
  `new StringBuilder(1024)` 474, 256× `append(Integer.toHexString(i)).append('-')` 475-476,
  `text.toString()` 479, stored in `lastText` 479.
- **Evidence** (session `302fa551-a807-48dc-9df3-05f52259f5a8`):
  - Direct CPU cost is small: `StringBuilder` frames in 10 samples (0.3 %),
    `Integer.toHexString` in 2 (0.1 %) — it is not a top hotspot.
  - Every iteration nonetheless allocates 256 `String`s (one per `toHexString`), one
    `StringBuilder` and one result `String` (~1–2 KiB total per iteration), feeding the
    same GC that finding 10 measures (`gc_count=144`, 2871 ms). The honest ranking is
    low: the 6 MiB arrays dominate the GC.
- **Why it is a fault:** the strings are only measured via `lastText.length()`; building
  256 fresh strings per iteration is pure allocation overhead.
- **Fix:** reuse one `StringBuilder`/`char[]` (clear per iteration), append hex directly
  without intermediate `String`s, or drop the string work if only its length is needed.

---

## Summary table

| # | mode | fault | severity | location |
|---|---|---|---|---|
| 1 | part1 | fsync per byte + 1-byte write under shared monitor | high | BlindApp.java:87-90 |
| 2 | part1 | RandomAccessFile seek/read/seek/write 1 byte, readers serialized | high | BlindApp.java:112-123 |
| 3 | part2 | per-byte TCP ping-pong with TCP_NODELAY | high | BlindApp.java:146-152, 168-176 |
| 4 | part3 | `process()` 64-case megamethod, not inlined | medium | BlindApp.java:213-293 (call 192) |
| 5 | part3 | megamorphic `Op.apply` (8 receivers), not inlined | medium | BlindApp.java:295-297, 380-382, 202-203 |
| 6 | part4 | autoboxing `Long.valueOf` into `Long[]` | medium | BlindApp.java:414 (also 418) |
| 7 | part4 | false sharing across 8 volatile slots | medium (latent) | BlindApp.java:384-406, 431 |
| 8 | part5 | fair `ReentrantLock(true)` convoy (6 threads) | high | BlindApp.java:21, 452-456 |
| 9 | part5 | needless global lock + 2048-iteration critical section | medium | BlindApp.java:452-456, 438-444 |
| 10 | part6 | 6 MiB humongous allocation per iteration → full GC | high | BlindApp.java:470 |
| 11 | part6 | StringBuilder / toHexString allocation churn | low | BlindApp.java:474-479 |

---

## Not faults (normal JVM/GC/profiler behaviour, excluded from the list)

- **PMU/c2c unavailability**: `perf_event_open` returns ENOENT for cycles/instructions/
  branch-misses/LLC-load-misses under the TCG hypervisor; `auto_c2c` is disabled by default
  and `capture_c2c` reports "no c2c capture recorded". Environment, not application.
- **JFR sampler overhead** in part4/part6 (only those modes have JFR): `JfrSamplerThread::
  sample_java_thread → SuspendedThreadTask::internal_do_task → PosixSemaphore::timedwait`
  owns 2051/2874 futex rows in part4 (71.4 %) and the app threads' `sigsuspend` off-CPU
  entries. This is profiling-side, not app blocking; it also explains the 3314 "handoffs"
  in part4 (producer 536/537 → consumer 585 = sampler).
- **VM/GC idle threads**: `Monitor Deflation Thread`, `Service Thread`, `G1 Service`,
  `GC Thread#0..3`, `VM Thread` parked in `Monitor::wait` / `PosixSemaphore::wait` are
  normal; their 5–6 s of off-CPU is just daemon sleep.
- **C2 compiler thread** in part2 (`tid-369`, `CompileBroker::compiler_thread_loop →
  C2Compiler::compile_method`: 107 CPU samples, 6.6 %, ~5 s parked) is normal warm-up JIT,
  not an app fault.
- **Main `java` thread sleeping** (`JVM_SleepNanos → PlatformEvent::park_nanos`) for
  ~5.9–6.0 s in every mode is the harness keep-alive loop (`Thread.sleep(100)` in
  `BlindApp.main`), expected.
- **`sink` volatile increments** (part1 lines 95/124, part4 line 418): measurable but
  negligible compared with the I/O, lock and GC faults above; not reported.
- **G1 young collections themselves** are normal mechanics; in part4/part6 the *rate and
  volume* are application-driven and are reported as findings 6 and 10, not as "GC is bad".

## Coverage checklist

- blocking I/O and synchronization: findings 1, 2
- socket behaviour: finding 3
- method inlining / dispatch: findings 4, 5
- synchronization / false sharing: findings 7, 8, 9 (and 1/2 for lock-across-I/O)
- allocation / GC: findings 6, 10, 11

## Caveats

- One 6 s capture per mode after 3 s warm-up; the JVM is still warming up in part2
  (`C2 CompilerThre` active), so absolute rates are indicative, not benchmark-grade.
- JFR is only available for part4/part6 by harness design; part1/2/3/5 findings therefore
  rest on CPU/off-CPU/futex stacks only (which is sufficient for the mechanisms shown).
- c2c/HITM data does not exist in this environment, so finding 7 is structural plus
  CPU-share evidence only; its measured cost is bounded by the write frequency.
- `block_io`, `uring` and PMU probes were off/unavailable; no finding depends on them.
