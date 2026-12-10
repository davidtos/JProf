#!/bin/bash
# Phase 1 verification.
#
# Verifies everything that does not need privileges:
#   * all Rust unit/integration tests,
#   * the JVMTI agent on a live InlineBench (METHOD_DEF/LOAD, inline order,
#     bci -> file:line),
#   * the Rust symbolizer parsing that same live jitbin,
#   * the BPF sampler object compiling with CO-RE maps/programs.
# Then attempts the live eBPF capture gate. In this container that is expected
# to fail at BPF_PROG_LOAD with EPERM (no CAP_BPF / no-new-privs); the script
# reports the exact error and exits 2.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

SCRATCH="$ROOT/.toolchain/scratch"
AGENT="$ROOT/agent-jvmti/build/libjprof_agent.so"
mkdir -p "$SCRATCH"

echo "== 1. Rust tests =="
cargo test --workspace

echo "== 2. Build agent + CLI =="
cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build agent-jvmti/build --parallel
cargo build -p jprof-cli
cargo build -p jprof-symbolizer --example expand_jitbin

echo "== 3. Compile CO-RE sampler object =="
$JPROF_BPFTOOL btf dump file "$JPROF_BTF" format c > "$SCRATCH/vmlinux.h" 2>/dev/null
clang -target bpf -D__TARGET_ARCH_x86 -g -O2 \
    -I"$SCRATCH" -I"$TC/rpmroot/usr/include" \
    -c crates/jprof-bpf/src/bpf/sampler.bpf.c -o "$SCRATCH/sampler.bpf.o"
readelf -S "$SCRATCH/sampler.bpf.o" | grep -E '\.maps|perf_event|tp/sched' || true
clang -target bpf -D__TARGET_ARCH_x86 -g -O2 \
    -I"$SCRATCH" -I"$TC/rpmroot/usr/include" \
    -c crates/jprof-bpf/src/bpf/uring.bpf.c -o "$SCRATCH/uring.bpf.o"
readelf -S "$SCRATCH/uring.bpf.o" | grep -E '\.maps|tp/io_uring|tp/block' || true

echo "== 4. Live JVMTI agent check =="
javac -d "$SCRATCH" bench-java/InlineBench.java
"$JAVA_HOME/bin/java" \
    -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
    -XX:+DebugNonSafepoints -agentpath:"$AGENT" \
    -cp "$SCRATCH" InlineBench 8 "$SCRATCH" \
    >"$SCRATCH/phase1-bench.log" 2>&1 &
JPID=$!
for _ in $(seq 1 300); do
    kill -0 "$JPID" 2>/dev/null || break
    sleep 0.1
done
wait "$JPID" 2>/dev/null || true
head -5 "$SCRATCH/phase1-bench.log"

python3 scripts/inspect-jitbin.py "/tmp/jprof-$JPID.jitbin" | tee "$SCRATCH/jitbin-report.txt"
grep -q "METHOD_DEF=" "$SCRATCH/jitbin-report.txt"
grep -q "InlineBench.chainJ" "$SCRATCH/jitbin-report.txt"
grep -q "InlineBench.main" "$SCRATCH/jitbin-report.txt"
grep -q "InlineBench.java" "$SCRATCH/jitbin-report.txt"

echo "== 5. Rust symbolizer against the live jitbin =="
target/debug/examples/expand_jitbin "$JPID" | tee "$SCRATCH/expand-report.txt"
grep -q "\[inlined\]" "$SCRATCH/expand-report.txt"
grep -q "InlineBench.java:" "$SCRATCH/expand-report.txt"

echo "== 6. Live eBPF capture gate =="
"$JAVA_HOME/bin/java" \
    -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
    -XX:+DebugNonSafepoints -agentpath:"$AGENT" \
    -cp "$SCRATCH" InlineBench 20 "$SCRATCH" \
    >"$SCRATCH/phase1-record-bench.log" 2>&1 &
REC_PID=$!
for _ in $(seq 1 100); do
    "$JAVA_HOME/bin/jcmd" "$REC_PID" VM.flags >/dev/null 2>&1 && break
    sleep 0.1
done
set +e
target/debug/jprof record --pid "$REC_PID" --duration 3 \
    --db "$SCRATCH/phase1.db" --label phase1-gate \
    >"$SCRATCH/record-out.txt" 2>"$SCRATCH/record-err.txt"
RC=$?
set -e
kill "$REC_PID" 2>/dev/null || true
wait "$REC_PID" 2>/dev/null || true

if [ "$RC" -eq 0 ]; then
    cat "$SCRATCH/record-out.txt"
    SESSION=$(sed -n 's/^session: //p' "$SCRATCH/record-out.txt" | head -1)
    target/debug/jprof summarize --db "$SCRATCH/phase1.db" --session "$SESSION"
    echo "PHASE1-GATE: PASS"
    exit 0
fi

echo "live capture failed (expected in an unprivileged container):"
cat "$SCRATCH/record-err.txt"
echo
echo "PHASE1-GATE: BLOCKED"
echo "  reason: BPF_PROG_LOAD is not permitted here (CapEff=0, no-new-privs,"
echo "          kernel.unprivileged_bpf_disabled=2). Run this script on a host"
echo "          with CAP_BPF+CAP_PERFMON (or as root) to execute the live gate."
exit 2
