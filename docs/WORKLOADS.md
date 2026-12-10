# Workload coverage: JVM, io_uring, DPDK, AF_XDP and IPC

jprof is a **sampling and contention profiler** with a small number of
first-class latency-stitching paths. It is not limited to `io_uring`, but
`io_uring` is currently the only datapath for which jprof reconstructs
per-operation latency.

This page separates three things that are easy to confuse:

1. signals that apply to any target process (CPU, off-CPU, PMU, c2c),
2. first-class paths with dedicated probes (io_uring, block I/O, futex),
3. workloads that can be observed today but do **not** yet have packet-,
   message- or queue-level instrumentation (DPDK, AF_XDP, application IPC).

The normative data contracts remain in [SPEC.md](../SPEC.md).

## At a glance

| Workload | Works today | Not implemented |
|---|---|---|
| JVM / Java | JVMTI CPU/off-CPU stacks with `[inlined]` frames, futex, JFR, PMU, c2c, io_uring submission attribution | — |
| io_uring | submit → complete latency, async-work flag, in-kernel histograms, latency-gated outliers, block-I/O stitching | block latency for requests issued by io-wq/filesystem kworkers |
| Generic native process | CPU/off-CPU stacks, PMU/IPC, cache-line contention, scheduler handoff | application-level latency unless the app exposes markers |
| DPDK | CPU stacks for EAL/PMD threads, PMU/IPC, c2c ring-buffer false sharing | per-packet/burst/queue latency, descriptor and drop counters, PMD/NIC tracepoints |
| AF_XDP | CPU/off-CPU stacks, PMU, c2c, scheduler handoff when the consumer blocks | `xsk_*`/XDP/NAPI latency, per-packet queue latency, busy-poll handoff |
| IPC ring / channel between two apps | up to 16 PIDs on one timeline, producer wakeup → consumer switch latency, c2c shared-memory rings | application enqueue/dequeue or per-message latency, ring occupancy, queue depth, backpressure |

PMU and `perf c2c` are host-dependent. In a VM they often return
`available:false` with a reason; jprof does not substitute zero.

## DPDK

DPDK's fast path is a userspace poll-mode loop, so there are no syscalls per
packet to trace. jprof still profiles the process normally:

- CPU samples show the EAL/PMD threads and their native call stacks.
- Off-CPU is only recorded when a thread actually blocks; a busy-polling PMD
  thread is expected to have almost no off-CPU time.
- PMU counters and IPC show whether the poll loop is retiring work efficiently.
- `perf c2c` is the useful signal for false sharing in mempools, descriptor
  rings and lock-free queues between PMD/lcore threads.
- Multi-process targeting works if the DPDK application uses multiple
  processes, up to 16 PIDs.

What is **not** available:

- RX/TX burst latency, per-packet latency, queue occupancy, burst size.
- Descriptor exhaustion, mbuf-pool exhaustion, NIC drops/errors.
- A DPDK tracepoint or PMD-specific probe.
- Per-packet correlation between an mbuf/descriptor and a Java or native
  consumer.

For usable native stacks, build the DPDK application with frame pointers and
symbols, for example `-fno-omit-frame-pointer -g` (keep the unstripped binary
or separate debuginfo). Otherwise kernel stacks may resolve while userspace
stacks are shallow or unresolved.

Current capture recipe:

```sh
# CPU/off-CPU/PMU/futex; no io_uring flags are needed for DPDK.
jprof record --pid "$DPDK_PID" --duration 10 \
  --db /tmp/jprof-dpdk.db --label dpdk-poll

# Cache-line contention between PMD/lcore threads (separate capture).
jprof c2c --pid "$DPDK_PID" --duration 3 \
  --db /tmp/jprof-dpdk.db --label dpdk-c2c
```

Read the CPU and off-CPU folded stacks first, then PMU and c2c. Do not read
absence of off-CPU as absence of stalls: a poll loop is running by design.

## AF_XDP

AF_XDP has a userspace ring plus kernel `xsk_*`/XDP/NAPI work. Today jprof
observes the userspace process:

- CPU stacks for the application's RX/TX loop, including kernel frames when a
  sample lands in a syscall or kernel helper.
- Off-CPU/blocked time and producer→consumer handoff **if** the application
  sleeps or waits (for example in `poll()`); a busy-polling socket has no
  `sched_wakeup → sched_switch` pair to measure.
- PMU/IPC and `perf c2c` for UMEM/ring false sharing.
- Futex waits if the application uses them.

What is **not** available:

- A dedicated AF_XDP tracepoint or kprobe set (`xsk_recvmsg`, `xsk_sendmsg`,
  `xsk_rcv`, `xsk_tx`, redirect paths, and so on).
- Per-packet or per-descriptor latency through the XSK rings.
- Queue occupancy, fill/completion-ring pressure, UMEM frame exhaustion.
- XDP program runtime, NAPI/softirq time, or driver RX/TX queue attribution.
- Generic syscall latency for `recvfrom`/`sendto`/`poll`; jprof does not attach
  a syscall-wide latency tracer.

Current capture recipe is the same as DPDK:

```sh
jprof record --pid "$XSK_PID" --duration 10 \
  --db /tmp/jprof-afxdp.db --label afxdp
jprof c2c --pid "$XSK_PID" --duration 3 \
  --db /tmp/jprof-afxdp.db --label afxdp-c2c
```

If the application has a sleep/wakeup handoff, record both sides with repeated
`--pid` and use `get_handoffs`; that measures the scheduler handoff, not the
time a packet spent in the XSK ring.

## IPC (process-to-process)

This is the part jprof supports most directly today, but the measurement has a
precise meaning.

`jprof record --pid A --pid B` (or `--pids`, or `--pgid`) puts both processes
on one `CLOCK_MONOTONIC` timeline. `get_handoffs` reports:

```text
t0 = producer calls sched_wakeup(wakee=consumer_tid)
t1 = consumer is actually scheduled in (sched_switch)
latency = t1 - t0
```

It therefore includes scheduler wakeup, runnable wait and context-switch time.
It excludes:

- the producer's work before it decided to wake the consumer,
- the consumer's work after it is switched in,
- anything that happened while a message sat in a queue before the wakeup.

The key is `(producer_tgid, consumer_tid)`. There is no channel, queue or
message identifier. If the same two processes exchange data over several
queues, their handoffs are aggregated together. The most recent producer thread
is stored as `producer_tid`.

A handoff is only measured when the consumer actually sleeps and is woken. A
busy-polling consumer produces **no** handoff rows. `handoff_dropped_events`
counts lost wakeup→switch pairs (for example, a second wakeup before the first
switch); those are separate from `dropped_events`.

For shared-memory IPC, use `jprof c2c` on both PIDs to find cache lines being
bounced between producer and consumer. This is often the more actionable signal
for ring-buffer throughput than scheduler handoff.

### Ring between two applications

For a shared-memory SPSC/MPSC ring between two apps, the current release gives
you three independent views:

1. **CPU/off-CPU stacks for both apps** — the producer's enqueue path, the
   consumer's dequeue path, and any spin/wait loop. Run with repeated `--pid`
   so both processes are in one session.
2. **`perf c2c` HITM rows** — find the cache line containing the ring head,
   tail, sequence counters or hot slot metadata that both apps keep
   invalidating. This is sampled contention evidence, not a per-message trace.
3. **Producer wakeup → consumer switch** — only if the consumer actually
   sleeps and is woken (futex, eventfd, pipe, socket, condvar). It measures
   scheduler handoff latency, not ring residence time.

```sh
jprof record --pid "$PRODUCER" --pid "$CONSUMER" --duration 10 \
  --db /tmp/jprof-ring.db --label ring
jprof c2c --pid "$PRODUCER" --pid "$CONSUMER" --duration 3 \
  --db /tmp/jprof-ring.db --label ring-c2c
```

A lock-free ring with both sides busy-spinning will produce **zero**
`get_handoffs` rows. That is expected: no `sched_wakeup`/`sched_switch` pair
exists. It does not mean the capture failed.

What is still missing for rings:

- enqueue/dequeue timestamps and per-message ring residence time,
- ring occupancy, head/tail distance, wrap count, backpressure,
- dropped/full/empty events,
- a message or slot identifier tying a wakeup to a specific ring entry.

Measuring those requires application markers at enqueue/dequeue (USDT, or
stable noinline functions for uprobes) plus a correlation key such as a
sequence number or ring slot. jprof does not currently define that marker ABI.
For a Java ring library, the same information needs either a JFR custom event
or a JVMTI/native marker; jprof's current JFR support does not ingest custom
application events.

## Instructions per cycle (also abbreviated IPC)

The PMU section's `IPC` means **instructions per cycle**, not inter-process
communication. It is available through `get_pmu` when `perf_event_open` works.
It is `null` with a concrete reason when the host/VM does not expose the
event. On AMD, per-thread LLC misses are typically unavailable even when IPC
is available.

## What first-class support would require

These are design options, not implemented features.

### AF_XDP datapath probes

1. Attach to stable kernel functions or tracepoints on the XSK receive,
   transmit and redirect paths (kprobe/fentry/tracepoint as available on the
   target kernel).
2. Key an in-flight map by the XSK/UMEM descriptor or a kernel object pointer,
   the same way the io_uring collector keys `struct io_kiocb *`.
3. Aggregate a log2 latency histogram in BPF; emit only outliers above a gate.
4. Persist a small set of queue counters (fills, completions, wakeups,
   failures) and expose an MCP tool plus a `get_overview` section.
5. Add a `doctor` probe so an unsupported kernel says why, rather than silently
   producing no rows.

### DPDK burst/queue probes

1. Prefer an application-provided USDT/noinline marker around
   `rte_eth_rx_burst`/`rte_eth_tx_burst` and ring enqueue/dequeue. DPDK's
   burst APIs are often inlined, so uprobes on the public symbol may not exist.
2. If markers are unavailable, support opt-in uprobes on a small set of
   exported, non-inlined functions and document the required build flags.
3. Aggregate burst size, empty polls and queue depth; do not pretend to have
   per-packet timestamps when the API only exposes a burst.
4. Keep PMU and `perf c2c` as the primary contention signals; they already work
   on an unmodified DPDK binary.

### IPC message latency

1. Keep the existing scheduler handoff as the zero-instrumentation baseline.
2. Add optional application markers at enqueue/dequeue to measure true message
   latency and queue residence time.
3. If using futex/eventfd/pipe as the wakeup mechanism, pair the syscall
   timestamp with the scheduler handoff so the report separates "waiting for
   the queue" from "waiting for a CPU".
4. Do not infer a queue from scheduler data; require an explicit marker or a
   known channel identity.

## Choosing the next target

- **Need CPU/cache evidence on DPDK or AF_XDP now?** The current release is
  enough: CPU/off-CPU, PMU and c2c work on either workload.
- **Need AF_XDP packet/queue latency?** This is the smaller kernel-side
  project: XSK paths are stable kernel functions/tracepoints, and the existing
  io_uring inflight-map + histogram + outlier-ring pattern can be reused.
- **Need DPDK packet/queue latency?** Start with application markers; generic
  uprobes on inlined burst APIs are unreliable. PMU/c2c remain useful
  immediately.
- **Need IPC?** The scheduler handoff and c2c paths already work. Add markers
  only if you need per-message or queue-residence numbers.

## See also

- [USAGE.md](USAGE.md) — capture and MCP workflow.
- [../REFERENCE.md](../REFERENCE.md) — design notes and observed evidence.
- [../SPEC.md](../SPEC.md) — schemas and measurement contracts.
