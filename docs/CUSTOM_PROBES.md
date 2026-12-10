# Custom probes

`jprof` has a declarative custom-probe layer.  An AI or human supplies a
**probe specification** as JSON; jprof validates it, attaches fixed generic eBPF
programs, aggregates in kernel maps, and persists the results in the session
database.  The client never supplies BPF C or BPF bytecode.

This is the API to use when the built-in probe set (io_uring, block I/O, futex,
CPU/off-CPU, PMU, c2c) is not enough: a ring between two applications, a native
function, a kernel symbol, a tracepoint, a JDK USDT probe, or an
entry-to-exit latency pair.

## Built-in syscall presets

`jprof record --syscall futex --syscall clock_gettime ...` (or
`configure_probes(syscalls:[...])`) materializes thread-scoped
`syscalls:sys_enter_<name>` / `sys_exit_<name>` pairs using this custom-probe
layer.  No BPF is supplied by the client.  The presets are capped at 16 syscalls,
share the 32-probe budget, and stack capture is opt-in with `syscall_stacks`.
Read them with `get_syscalls`; the pair names are `syscall_<name>`.

## Supported probe kinds

| `kind` | Target fields | Argument source |
|---|---|---|
| `uprobe` | `binary`, `symbol`, optional `offset`, optional `pid` | registers 0..5 |
| `uretprobe` | `binary`, `symbol`, optional `offset`, optional `pid` | return value only (`source: "ret"`) |
| `kprobe` | `symbol` | registers 0..5 |
| `kretprobe` | `symbol` | return value only (`source: "ret"`) |
| `tracepoint` | `category`, `event` | named scalar field via `field` |
| `raw_tracepoint` | `event` | raw args by index 0..7 |
| `usdt` | `binary`, `provider`, `probe`, optional `pid` | USDT argument index 0..7 |

All kinds support target-tgid filtering (the same target set as the rest of the
capture), stacks, filters and an optional argument histogram.

### Raw tracepoint limitation

Raw tracepoints do not reliably carry a per-attachment BPF cookie on all
kernels, and the verifier enforces the maximum context offset against the
tracepoint's argument count.  jprof therefore supports **one raw tracepoint
probe per capture**, read with `bpf_probe_read_kernel` by index.  Use typed
`tracepoint` probes for additional tracepoints.  An out-of-range raw argument
index reads zero or invalid data; choose indices that exist for that
tracepoint.

## Specification reference

```json
{
  "name": "ring_enqueue",
  "kind": "uprobe",
  "binary": "/opt/app/producer",
  "symbol": "ring_enqueue",
  "offset": 0,
  "pid": 1234,
  "args": [
    {"name": "ring", "index": 0, "kind": "ptr"},
    {"name": "seq",  "index": 1, "kind": "u64"}
  ],
  "stacks": true,
  "sample_period": 1,
  "arg_histogram": "seq",
  "filters": [
    {"arg": "seq", "op": "ge", "value": 1}
  ],
  "pair": {
    "name": "ring",
    "role": "start",
    "key": "seq",
    "scope": "global",
    "threshold_ns": 50000
  }
}
```

### Top-level fields

| Field | Meaning |
|---|---|
| `name` | Unique token, max 64 bytes; used by MCP/CLI results. |
| `kind` | One of the kinds above. |
| `binary` | Absolute or daemon-relative path; required for uprobe/USDT. |
| `symbol` | Function symbol; required for uprobe/kprobe. |
| `offset` | Optional function-relative uprobe offset. |
| `category`, `event` | Typed tracepoint target. |
| `event` | Raw tracepoint name (without category). |
| `provider`, `probe` | USDT provider and probe name. |
| `pid` | Optional process id to attach to; default is global with the BPF target filter. |
| `args` | Up to 8 typed arguments. |
| `stacks` | Capture user + kernel stacks (default `true`). |
| `sample_period` | Record one in N events for count/stack/hist (default 1). Pair probes require 1. |
| `arg_histogram` | Argument name to bucket into a log2 histogram. |
| `filters` | Up to 4 ANDed argument filters. |
| `pair` | Optional start/end latency pairing. |

### Arguments

```json
{"name": "seq", "source": "arg", "index": 1, "kind": "u64"}
```

- `source`: `"arg"` (default) or `"ret"`.  Return probes must use `"ret"`; entry
  probes must use `"arg"`.
- `index`: register/raw/USDT argument index.  For `uprobe`/`kprobe`, 0..5
  (x86_64 `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`; ABI macros handle other
  architectures).  For raw tracepoints and USDT, 0..7.
- `field`: tracepoint format field name.  Defaults to `name` for `tracepoint`.
- `kind`: `u64`, `u32`, `u16`, `u8`, `i64`, `i32`, `i16`, `i8`, `ptr`, `bool`.
  Values are truncated/sign-extended to the requested width before filters and
  histograms.

Typed tracepoint fields are read from the tracefs `format` file.  Only scalar
fields of size 1, 2, 4 or 8 are supported; arrays, strings and `__data_loc`
fields are rejected.

### Filters

```json
{"arg": "seq", "op": "ge", "value": 100}
{"arg": "seq", "op": "mask_eq", "value": 1, "mask": 2}
```

Ops: `eq`, `ne`, `lt`, `le`, `gt`, `ge`, `mask_eq`, `mask_ne`.  Filters are
unsigned 64-bit comparisons after argument kind conversion.  All filters must
match for the event to be recorded.

### Argument histogram

```json
"arg_histogram": "seq"
```

One argument per probe.  The BPF program aggregates bucket counts for
`floor(log2(value))`: bucket `i` covers `[2^i, 2^(i+1))`; 0 and 1 are bucket 0.
The exact histogram sample count and sum are persisted with the probe row
(`hist_count`/`hist_sum`); `count`/`seen` distinguish recorded vs total events.

### Latency pairs

```json
"pair": {
  "name": "ring",
  "role": "start",
  "key": "seq",
  "scope": "global",
  "threshold_ns": 50000
}
```

- A pair group needs at least one `role: "start"` and one `role: "end"` probe.
- `key` names an argument present in **both** probes.  With `scope: "global"`,
  the key matches across threads/processes; without a key the pair is scoped to
  the same thread and the tid is the key.
- All probes in a pair must use the same key, scope and threshold.
- Start timestamps are stored in a BPF hash map.  An end without a start is an
  **orphan end**; a duplicate start before its end is an **overwrite**.  Both are
  reported separately.  If the in-flight map fills, the event is dropped and
  counted.
- A completion is recorded in the log2 latency histogram.  An individual
  outlier is ring-buffered only when `latency >= threshold_ns` (0 disables
  outliers).
- Outliers are bounded by `MAX_CUSTOM_OUTLIERS` (5000) in userspace and are
  symbolized with the start/end timestamps, so JVMTI code-cache reuse is
  respected.

## MCP tools

`configure_probes` accepts a `custom_probes` array in addition to the existing
CPU/io_uring/futex switches:

```json
{
  "pid": 1234,
  "custom_probes": [ ... ]
}
```

Then capture with `capture_window`, and query:

- `get_custom_probes(session_id)` — definitions, counts, pair summaries.
- `get_custom_probe_stacks(session_id, probe_id?, limit?)` — folded stacks.
- `get_custom_probe_histograms(session_id, probe_id?)` — log2 arg buckets.
- `get_custom_probe_latency(session_id, pair_id?)` — count/total/max/p50/p99
  and diagnostics.
- `get_custom_probe_outliers(session_id, pair_id?, limit?, offset?)` — slowest
  start/end records with stacks.

`get_session_details` includes a bounded custom-probe section.  `query_sql` can
read `custom_probes`, `custom_probe_stacks`, `custom_probe_arg_histograms`,
`custom_probe_latency`, `custom_probe_pair_threads` and
`custom_probe_outliers` directly.

Per-custom-pair latency is also split by thread: each matched pair is charged
to the tid that completed it, stored in `custom_probe_pair_threads` (count,
total, max; no per-thread histogram), and shown as `threads` on each
`get_syscalls` row.  The BPF side is a bounded 8192-entry hash; overflow is
reported as `pair_thread_dropped` in the session config, never by overwriting
another thread's counters.

## CLI

`jprof record` accepts one or more JSON files:

```sh
jprof record --pid "$PRODUCER" --pid "$CONSUMER" --duration 10 \
  --db /tmp/ring.db --probe-spec ring-probes.json
```

A file may be a JSON array of specs or an object `{"probes": [...]}`.  Multiple
`--probe-spec` arguments are concatenated.  `jprof summarize` prints the custom
probe counts, pair percentiles and a few outlier previews.

## Limits and safety

- Max 32 probes, 8 args/probe, 4 filters/probe, 16 pairs.
- Max one `raw_tracepoint` per capture.
- Max 5000 persisted outliers per session.
- No arbitrary BPF/BPF bytecode; no runtime compiler on the benchmark host.
- No arbitrary pointer dereference or string/array decoding.
- BPF maps are bounded; map-full/ring-full losses increment the custom
  `dropped_events`, which is merged into the session `dropped_events`.
- Probes are attached only for the capture window and detached before drain.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `binary ... does not exist` | Path was resolved on the daemon host, not the client. |
| uprobe attach succeeds but count 0 | Function was inlined/optimized out, wrong symbol, or target filter excludes the task. |
| tracepoint format not found | Wrong `category`/`event` or tracefs not mounted. |
| `tracepoint ... has no scalar field` | Field is an array/string/`__data_loc`, or the name is misspelled. |
| `at most one raw_tracepoint` | Use typed tracepoints for additional events. |
| pair has orphan ends | Consumer dequeues a key whose start was never seen (wrong key, producer/consumer order, or in-flight map pressure). |
| pair has overwrites | Producer ran ahead of consumer and reused a key before the end. |
| USDT attach fails | Probe/provider typo, stripped/absent `.note.stapsdt`, or process exited. |
| `dropped_events > 0` | Map/ring pressure; lower probe rate, narrow filters, or raise the outlier threshold. |

## Verification gate

`scripts/custom-probe-gate.sh` boots a root QEMU guest and checks a real
uprobe latency pair, an argument histogram, a kprobe, a kretprobe, a uretprobe,
a typed tracepoint, a raw tracepoint and a JDK `hotspot:gc__begin` USDT probe,
plus MCP configure/capture/query.  It fails if any kind produces no events or
the latency pair has no completions.
