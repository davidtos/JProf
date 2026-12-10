#!/bin/bash
# JUring + jprof end-to-end gate in a root QEMU guest.
#
# Stages the sibling JUring project (target/classes + the standalone
# bench.juring.JUringFileBench compiled on the host with the project JDK) into
# the minimal rootfs, boots the root guest with jprof.gate=juring, creates a
# 256 MiB O_DIRECT file, and runs the real MCP client while JUring performs
# randread and randwrite I/O.  The capture enables JFR execution samples and
# the client also fetches off-CPU/futex folded stacks plus the full-DB outlier
# aggregate.  All raw MCP responses are extracted back into
# bench-java/juring/results/.
#
# Usage: bash scripts/juring-vm.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-juring.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
IMG="$VM/root.img"
JURING_DIR=${JPROF_JURING_DIR:-$ROOT/../JUring}
STAGE="$ROOT/.toolchain/juring"
OUT="$ROOT/bench-java/juring/results"
mkdir -p "$OUT"

if [ ! -d "$JURING_DIR/target/classes" ]; then
    echo "JURING-GATE: FAIL: $JURING_DIR/target/classes is missing (build JUring first)" >&2
    exit 1
fi

echo "== build jprof, JUring MCP client and agent =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example juring_vm_client
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

echo "== stage JUring classes and benchmark =="
JURING_HASH=$(
    {
        sha256sum "$JURING_DIR/bench/juring/JUringFileBench.java"
        find "$JURING_DIR/target/classes" -type f -print0 |
            sort -z | xargs -0 sha256sum
    } | sha256sum | awk '{print $1}'
)
STAGE_CHANGED=0
if [ ! -f "$STAGE/.juring-hash" ] || \
   [ "$(cat "$STAGE/.juring-hash" 2>/dev/null || true)" != "$JURING_HASH" ] || \
   [ ! -f "$STAGE/bench/bench/juring/JUringFileBench.class" ]; then
    STAGE_CHANGED=1
    rm -rf "$STAGE"
    mkdir -p "$STAGE/bench"
    cp -a "$JURING_DIR/target/classes" "$STAGE/classes"
    "$JAVA_HOME/bin/javac" -cp "$JURING_DIR/target/classes" -d "$STAGE/bench" \
        --release 25 "$JURING_DIR/bench/juring/JUringFileBench.java"
    printf '%s\n' "$JURING_HASH" > "$STAGE/.juring-hash"
fi
echo "JUring classes: $(find "$STAGE/classes" -type f | wc -l) files, benchmark class: $STAGE/bench/bench/juring/JUringFileBench.class"

need_rootfs=0
[ -x "$VM/busybox" ] || need_rootfs=1
[ -f "$IMG" ] || need_rootfs=1
[ -d "$VM/root/opt/juring/classes" ] || need_rootfs=1
[ -f "$VM/root/opt/juring/bench/bench/juring/JUringFileBench.class" ] || need_rootfs=1
[ -x "$VM/root/opt/jprof/juring-vm-client" ] || need_rootfs=1
[ "$STAGE_CHANGED" -eq 1 ] && need_rootfs=1
for artifact in \
    "$ROOT/target/debug/jprof" \
    "$ROOT/target/debug/examples/juring_vm_client" \
    "$ROOT/agent-jvmti/build/libjprof_agent.so" \
    "$ROOT/scripts/juring-guest.sh"; do
    [ "$artifact" -nt "$IMG" ] && need_rootfs=1
done
if [ "$need_rootfs" -eq 1 ]; then
    echo "== rebuild rootfs with JUring staging =="
    JPROF_JURING_STAGE="$STAGE" bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 1500 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=juring" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

extract() {
    local guest=$1
    local dest=$2
    local tmp="$dest.tmp"
    debugfs -R "cat $guest" "$IMG" 2>/dev/null >"$tmp" || true
    if [ -s "$tmp" ]; then
        mv "$tmp" "$dest"
    else
        rm -f "$tmp"
    fi
}

# Pull the raw MCP responses and benchmark reports out of the ext4 image.
rm -rf "$OUT"
mkdir -p "$OUT"
cp "$CONSOLE" "$OUT/console.log"
for workload in randread randwrite; do
    extract "/work/results/juring-$workload.json" "$OUT/juring-$workload.json"
    for kind in configure capture overview outliers outliers-page2 folded-cpu \
                folded-offcpu folded-futex sql-histograms sql-opcodes sql-outliers \
                sql-sessions bench-report; do
        extract "/work/results/$workload-$kind.json" "$OUT/$workload-$kind.json"
    done
done
extract "/work/results/summary.json" "$OUT/summary.json"
extract "/work/juring-client.out" "$OUT/juring-client.out"
extract "/work/daemon.log" "$OUT/daemon.log"

fail() {
    echo "JURING-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -160 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-JURING-CLIENT-EXIT: 0" "$CONSOLE" || fail "juring-vm-client exited non-zero"
grep -aq "GUEST-JURING-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"
grep -aq "JURING-DEMO: PASS" "$CONSOLE" || fail "client did not report JURING-DEMO: PASS"
grep -aq "JURING-MCP: INITIALIZE PASS" "$CONSOLE" || fail "MCP initialize failed"
grep -aq "JURING-MCP: TOOLS PASS" "$CONSOLE" || fail "MCP tools/list failed"
grep -aq "JURING-CONFIGURE\[randread\]: PASS" "$CONSOLE" || fail "configure_probes failed for randread"
grep -aq "JURING-CAPTURE\[randread\]: PASS" "$CONSOLE" || fail "randread capture failed"
grep -aq "JURING-BENCH\[randread\]: PASS" "$CONSOLE" || fail "JUring randread benchmark did not pass"
grep -aq "JURING-OVERVIEW\[randread\]: PASS" "$CONSOLE" || fail "randread overview missing percentiles"
grep -aq "JURING-HIST\[randread\]: PASS" "$CONSOLE" || fail "randread uring_histograms empty"
grep -aq "JURING-SESSION\[randread\]: PASS" "$CONSOLE" || fail "randread session not persisted"
grep -aq "JURING-OFFCPU\[randread\]:" "$CONSOLE" || fail "randread off-CPU folded stacks were not fetched"
grep -aq "JURING-JFR\[randread\]:" "$CONSOLE" || fail "randread JFR execution samples were not fetched"
grep -aq "JURING-OUTLIER-AGG\[randread\]: PASS" "$CONSOLE" || fail "randread outlier stack aggregate missing"
grep -aq "JURING-OUTLIERS-PAGE2\[randread\]: PASS" "$CONSOLE" || fail "randread outlier offset paging missing"
grep -aq "JURING-BLOCK-STITCH\[randread\]:" "$CONSOLE" || fail "randread block-stitch diagnostics missing"
grep -aq "JURING-SESSION-DATA\[randread\]: PASS" "$CONSOLE" || fail "direct session-data tools failed"
grep -aq "JURING-GRANULAR\[randread\]: PASS" "$CONSOLE" || fail "granular session-data tools failed"

[ -s "$OUT/randread-capture.json" ] || fail "randread-capture.json missing from image"
[ -s "$OUT/randread-sql-histograms.json" ] || fail "randread-sql-histograms.json missing from image"
[ -s "$OUT/randread-outliers.json" ] || fail "randread-outliers.json missing from image"
[ -s "$OUT/randread-outliers-page2.json" ] || fail "randread-outliers-page2.json missing from image"
[ -s "$OUT/randread-folded-offcpu.json" ] || fail "randread-folded-offcpu.json missing from image"
[ -s "$OUT/randread-folded-futex.json" ] || fail "randread-folded-futex.json missing from image"
[ -s "$OUT/juring-randread.json" ] || fail "JUring randread JSON missing from image"
[ -s "$OUT/summary.json" ] || fail "summary.json missing from image"

# Structural assertions on the real artifacts (not on console text alone).
jq -e '.outcomes.randread.bench_iops > 0 and .outcomes.randread.bench_mibs > 0' \
    "$OUT/summary.json" >/dev/null || fail "JUring randread reported no IOPS/throughput"
jq -e '.outcomes.randread.completions > 0' "$OUT/summary.json" >/dev/null ||
    fail "jprof randread session has zero io_uring completions"
jq -e '.outcomes.randread.opcodes | any(.[]; . == 4 or . == 22)' \
    "$OUT/summary.json" >/dev/null || fail "randread opcode family (READ_FIXED=4 / READ=22) missing"
jq -e '.outcomes.randread.dropped_events == 0' "$OUT/summary.json" >/dev/null ||
    fail "randread dropped_events is not zero (see juring-client.out)"
jq -e '.outcomes.randread.resolved_outliers > 0 and .outcomes.randread.resolved_pct > 0' \
    "$OUT/summary.json" >/dev/null ||
    fail "randread outlier stack aggregate did not resolve any Java frame"
jq -e '.outcomes.randread.offcpu_samples > 0' "$OUT/summary.json" >/dev/null ||
    fail "randread has no off-CPU waits"
jq -e '.outcomes.randread.jfr_execution_events > 0' "$OUT/summary.json" >/dev/null ||
    fail "randread JFR execution samples are empty"
jq -e '(.outliers | length) == ([.total_outliers, 2000] | min)' \
    "$OUT/randread-outliers.json" >/dev/null ||
    fail "get_uring_outliers did not honor the raised 2000-row cap"
jq -e '.stack_aggregate.resolved_pct > 0 and (.stack_aggregate.top_frames | length) > 0' \
    "$OUT/randread-outliers.json" >/dev/null ||
    fail "randread outlier stack aggregate missing resolved frames"
jq -e '[.stack_aggregate.top_frames[].method] | any(.[]; test("JUring|IoUringDispatcher|JUringFileBench"))' \
    "$OUT/randread-outliers.json" >/dev/null ||
    fail "randread outlier top frames do not contain a JUring/dispatcher method"
# The Java-boundary METHOD_ENTER path must supply the full stack: provenance is
# jvmti-entry and the frame-pointer FFM gap ([unknown] frames) is gone.
jq -e '.stack_aggregate.submit_stack_sources["jvmti-entry"] > 0 and
       .stack_aggregate.unknown_frames == 0 and
       (.outliers | any(.submit_stack_source == "jvmti-entry"))' \
    "$OUT/randread-outliers.json" >/dev/null ||
    fail "randread outlier stacks are not fully attributed to jvmti-entry"
jq -e '[.stack_aggregate.top_frames[].method] |
       (any(.[]; test("JUringFileBench")) and
        any(.[]; test("IoUringDispatcher\\.enter")) and
        any(.[]; test("JUring\\.submitAndWaitForBatchResult")))' \
    "$OUT/randread-outliers.json" >/dev/null ||
    fail "randread outlier stacks do not contain the full benchmark/JUring/enter Java chain"
jq -e '.block_stitch.unmatched_block_completions != null and .block_stitch.block_issues != null' \
    "$OUT/randread-outliers.json" >/dev/null ||
    fail "randread block-stitch diagnostics missing"
jq -e '.jfr.execution_samples.available == true and (.jfr.execution_samples.top_methods | length) > 0 and (.jfr.execution_samples.top_stacks | length) > 0' \
    "$OUT/randread-overview.json" >/dev/null ||
    fail "randread JFR execution samples are unavailable or empty"
jq -e '[.jfr.execution_samples.top_methods[].method, .jfr.execution_samples.top_stacks[].stack] | any(.[]; test("JUring|IoUringDispatcher|DowncallStub|JUringFileBench"))' \
    "$OUT/randread-overview.json" >/dev/null ||
    fail "randread JFR methods/stacks do not mention JUring/FFM/benchmark frames"
jq -e '.total_samples > 0 and (.lines | length) > 0' \
    "$OUT/randread-folded-offcpu.json" >/dev/null ||
    fail "randread off-CPU folded stacks are empty"
jq -e '.offset == 2000 and .stack_aggregate.resolved_pct > 0' \
    "$OUT/randread-outliers-page2.json" >/dev/null ||
    fail "randread outlier page 2 missing the full-DB aggregate"
jq -e '.uring_completions > 0 and .uring_histogram_rows > 0' \
    "$OUT/randread-capture.json" >/dev/null || fail "randread capture has no histogram rows"
jq -e '.io_uring.p50_us != null and .io_uring.p95_us != null and .io_uring.p99_us != null and .io_uring.max_us != null' \
    "$OUT/randread-overview.json" >/dev/null || fail "randread overview percentiles missing"
jq -e '.io_uring.io_wq_fallback_count != null' "$OUT/randread-overview.json" >/dev/null ||
    fail "randread overview io-wq count missing"
jq -e '.rows | length > 0 and (map(.count) | add) > 0' \
    "$OUT/randread-sql-histograms.json" >/dev/null || fail "randread uring_histograms query empty"
RANDREAD_OUTLIERS=$(jq -r '.outcomes.randread.outliers' "$OUT/summary.json")
if [ "$RANDREAD_OUTLIERS" -gt 0 ]; then
    jq -e '.rows[0].min_ns >= 100000' "$OUT/randread-sql-outliers.json" >/dev/null ||
        fail "randread outlier below the 100 us gate"
fi

# randwrite is optional (writable O_DIRECT file permitting), but if the client
# captured it, assert the write opcode family and non-empty histogram.
RANDWRITE_PRESENT=0
if jq -e '.outcomes.randwrite' "$OUT/summary.json" >/dev/null 2>&1; then
    RANDWRITE_PRESENT=1
    jq -e '.outcomes.randwrite.completions > 0' "$OUT/summary.json" >/dev/null ||
        fail "randwrite session has zero io_uring completions"
    jq -e '.outcomes.randwrite.opcodes | any(.[]; . == 5 or . == 23)' \
        "$OUT/summary.json" >/dev/null || fail "randwrite opcode family (WRITE_FIXED=5 / WRITE=23) missing"
    jq -e '.rows | length > 0 and (map(.count) | add) > 0' \
        "$OUT/randwrite-sql-histograms.json" >/dev/null || fail "randwrite histogram query empty"
    WRITE_OUTLIERS=$(jq -r '.outcomes.randwrite.outliers' "$OUT/summary.json")
    if [ "$WRITE_OUTLIERS" -gt 0 ]; then
        jq -e '.rows[0].min_ns >= 100000' "$OUT/randwrite-sql-outliers.json" >/dev/null ||
            fail "randwrite outlier below the 100 us gate"
    fi
else
    echo "JURING-GATE: randwrite was skipped in the guest" >&2
fi

echo "== JUring benchmark results =="
jq -r '.outcomes | to_entries[] |
    "\(.key): iops=\(.value.bench_iops|floor) throughput_mib_s=\(.value.bench_mibs * 10 | round / 10) " +
    "p50_us=\(.value.bench_p50_us * 1000 | round / 1000) p99_us=\(.value.bench_p99_us * 1000 | round / 1000) " +
    "session=\(.value.session_id) opcodes=\(.value.opcodes|join(",")) completions=\(.value.completions) " +
    "outliers=\(.value.outliers) io_wq=\(.value.io_wq) dropped=\(.value.dropped_events)"' \
    "$OUT/summary.json"

echo "== jprof capture evidence =="
for workload in randread randwrite; do
    [ -s "$OUT/$workload-overview.json" ] || continue
    printf '%s: ' "$workload"
    jq -r '"p50_us=\(.io_uring.p50_us * 1000 | round / 1000) p95_us=\(.io_uring.p95_us * 1000 | round / 1000) " +
        "p99_us=\(.io_uring.p99_us * 1000 | round / 1000) max_us=\(.io_uring.max_us * 1000 | round / 1000) " +
        "io_wq=\(.io_uring.io_wq_fallback_count) outliers=\(.io_uring.outlier_count) " +
        "hist_opcodes=\(.io_uring.histogram_opcodes|join(","))"' "$OUT/$workload-overview.json"
    jq -r '"  outlier_stacks: total=\(.io_uring.outlier_stacks.total_outliers) " +
        "resolved=\(.io_uring.outlier_stacks.resolved_outliers) " +
        "unknown=\(.io_uring.outlier_stacks.unknown_outliers) " +
        "resolved_pct=\(.io_uring.outlier_stacks.resolved_pct * 1000 | round / 1000) " +
        "block_issues=\(.io_uring.block_stitch.block_issues) " +
        "block_completions=\(.io_uring.block_stitch.block_completions) " +
        "unmatched_block_completions=\(.io_uring.block_stitch.unmatched_block_completions) " +
        "outliers_without_block_latency=\(.io_uring.block_stitch.outliers_without_block_latency)"' \
        "$OUT/$workload-overview.json"
    jq -r '"  outlier_top_frames: " + ([.io_uring.outlier_stacks.top_frames[] | "\(.method)=\(.count)"] | join(", "))' \
        "$OUT/$workload-overview.json" | head -2
    jq -r '"  jfr_execution: available=\(.jfr.execution_samples.available) events=\(.jfr.execution_samples.event_count) " +
        "top_method=\(.jfr.execution_samples.top_methods[0].method // "<none>") " +
        "top_stack=\(.jfr.execution_samples.top_stacks[0].stack // "<none>")"' \
        "$OUT/$workload-overview.json"
    jq -r '"  off_cpu: samples=\(.total_samples) rows=\(.returned_rows)"' \
        "$OUT/$workload-folded-offcpu.json"
    jq -r '.rows[] | "  bucket_us=\(.bucket_us) opcode=\(.opcode) count=\(.count) async=\(.async_worker_count)"' \
        "$OUT/$workload-sql-histograms.json" | head -8
done

echo "== key guest output =="
grep -aE "GUEST-KERNEL|GUEST-CAPS|GUEST-MEMLOCK|GUEST-IOURING-DISABLED|GUEST-URING-EVENTS|GUEST-JURING-FILE|JURING-BENCH-PID|JURING-CONFIGURE|JURING-CAPTURE|JURING-HIST|JURING-OPCODES|JURING-OVERVIEW|JURING-OUTLIERS|JURING-OUTLIER-AGG|JURING-TOPFRAME|JURING-BLOCK-STITCH|JURING-OFFCPU|JURING-TOPOFFCPU|JURING-JFR|JURING-JFR-METHOD|JURING-JFR-STACK|JURING-SESSION|JURING-BENCH\[|JURING-DEMO|GUEST-JURING-CLIENT-EXIT|GUEST-JURING-GATE" \
    "$CONSOLE" | head -140

echo "JURING-DEMO: PASS (root VM)"
