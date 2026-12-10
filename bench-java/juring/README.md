# JUring / FFM visibility evidence

This directory holds the raw output from `scripts/juring-vm.sh`: the sibling
JUring benchmark (`bench.juring.JUringFileBench`, Java 25 FFM -> io_uring,
O_DIRECT, registered files/buffers) driven through the real `jprof daemon` and
`jprof mcp` client.  Nothing here is synthesized; zero/`null` values are
reported as observed.

Reproduce:

```sh
. scripts/env.sh
bash scripts/juring-vm.sh
```

The client captures 8 s per workload with `enable_uring`, `enable_block_io`,
a 100 us outlier gate, and `enable_jfr:true` (10 ms
`jdk.ExecutionSample`), then prints:

* `JURING-CAPTURE` / `JURING-HIST` / `JURING-OPCODES` / `JURING-OUTLIERS`
* `JURING-OUTLIER-AGG` and `JURING-TOPFRAME` (all persisted outliers, top 10
  resolved Java frames, resolved/unknown counts)
* `JURING-BLOCK-STITCH` (`block_issues`, `block_completions`,
  `unmatched_block_completions`, block latency null counts)
* `JURING-OFFCPU`, `JURING-TOPOFFCPU`, `JURING-OFFCPU-THREAD`,
  `JURING-FUTEX-STACKS`
* `JURING-JFR`, `JURING-JFR-METHOD`, `JURING-JFR-STACK`

## Files

| File | Contents |
| --- | --- |
| `results/<w>-overview.json` | `get_overview`: CPU/off-CPU, `io_uring.outlier_stacks`, `io_uring.block_stitch`, `jfr.execution_samples` |
| `results/<w>-outliers.json` | first 2000 slowest outliers + full-DB `stack_aggregate` + `block_stitch` |
| `results/<w>-outliers-page2.json` | `offset:2000` page, proving paging and the same aggregate |
| `results/<w>-folded-cpu.json` | CPU folded stacks |
| `results/<w>-folded-offcpu.json` | off-CPU folded stacks / wait sites |
| `results/<w>-folded-futex.json` | futex waits (zero is reported if none) |
| `results/summary.json` | per-workload outcome incl. `resolved_outliers`, `resolved_pct`, `offcpu_samples`, `jfr_execution_events` |
| `results/juring-client.out` | full client console log |
| `results/daemon.log` | daemon log (JFR start/stop, PMU fallback, probe counters) |

## Observed final run (QEMU TCG)

| Workload | io_uring completions | outliers | resolved | resolved_pct | unknown frames | off-CPU samples | futex waits | JFR execution events | dropped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| randread | 126855 | 126855 | 126855 | 100.0% | 1522260 | 1219 | 166 | 183 | 0 |
| randwrite | 55833 | 55833 | 55833 | 100.0% | 669996 | 3183 | 561 | 221 | 0 |

Frame-level resolution (`resolved_frames / (resolved_frames + unknown_frames)`)
is 42.9% for randread and 42.9% for randwrite: every outlier has a JUring
frame, but more than half of all frames are still `[unknown]@0x...` FFM-stub
frames.

Top resolved outlier frames (both workloads, count = 126855 / 55833):
`IoUringDispatcher.enter`, `IoUringDispatcher.enterObserved`,
`IoUringDispatcher.submitAndWaitForBatchResult`,
`JUring.submitAndWaitForBatchResult`, and the FFM
`LambdaForm$DMH...invokeStatic` frame.

JFR execution samples (10 ms period):

* randread: `JUringFileBench$Job.fill` self 32 / inclusive 47,
  `JUringFileBench$Job.runPhase` 27 / 96,
  `IoUringDispatcher.submitAndWaitForBatchResult` 7 / 32,
  `JUring.submitAndWaitForBatchResult` inclusive 30.
* randwrite: `DualPivotQuicksort.mixedInsertionSort` self 57,
  `IoUringDispatcher.submitAndWaitForBatchResult` 14 / 28,
  `JUring.submitAndWaitForBatchResult` inclusive 28.
* Top stacks include
  `jdk.internal.foreign.abi.DowncallStub...invoke[inlined]` and
  `JUring.submitAndWaitForBatchResult:2499;IoUringDispatcher...`; these are
  the code-level frames that frame-pointer unwinding loses.

Off-CPU / block stitch:

* randread off-CPU top sites: `clock_nanosleep` and `futex_wait`; block
  stitch `block_issues=129692`, `block_completions=8524`,
  `unmatched_block_completions=271`, `outliers_without_block_latency=126562`
  (page-cache reads; null is not zero).
* randwrite off-CPU top sites: `io_wq_worker;schedule_timeout` (31,512 io-wq
  fallbacks) plus `clock_nanosleep`/`futex_wait`; block stitch
  `block_issues=55829`, `block_completions=35792`,
  `unmatched_block_completions=9`, `outliers_without_block_latency=55160`.

Inspect:

```sh
jq '.jfr.execution_samples | {available, event_count, period, top_methods, top_inclusive_methods, top_stacks}' \
    bench-java/juring/results/randread-overview.json
jq '.io_uring.outlier_stacks, .io_uring.block_stitch' \
    bench-java/juring/results/randread-overview.json
jq '.stack_aggregate, .block_stitch' \
    bench-java/juring/results/randread-outliers.json
jq '{total_samples, returned_rows, lines}' \
    bench-java/juring/results/randread-folded-offcpu.json
```
