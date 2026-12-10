#!/bin/bash
# Phase 3 gate: io_uring + block latency stitching and session diffing.
#
# Runs inside a root QEMU guest (the development container has no CAP_BPF):
#   * boots the host kernel with scripts/build-vm-rootfs.sh's ext4 rootfs,
#   * creates a 32 MiB ext4 file,
#   * starts `jprof daemon`,
#   * runs the Phase 3 MCP client, which launches IoBench (Java 25 FFM ->
#     committed C io_uring harness) in fast page-cache mode and slow
#     O_DIRECT/fsync mode, captures both through real MCP tool calls, and
#     asserts the stitched outliers, histogram percentiles and diff.
#
# Usage: bash scripts/phase3-vm-gate.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-phase3.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
IMG="$VM/root.img"

echo "== build jprof, Phase 3 client and agent =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example phase3_vm_client
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

need_rootfs=0
[ -x "$VM/busybox" ] || need_rootfs=1
[ -f "$IMG" ] || need_rootfs=1
[ "$ROOT/target/debug/jprof" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/target/debug/examples/phase3_vm_client" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/agent-jvmti/build/libjprof_agent.so" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/io_uring_bench.c" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/IoBench.java" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/phase3-guest.sh" -nt "$IMG" ] && need_rootfs=1
if [ "$need_rootfs" -eq 1 ]; then
    bash scripts/build-vm-rootfs.sh
fi
if [ ! -x "$VM/root/opt/jprof/phase3-vm-client" ] || \
   [ ! -f "$VM/root/opt/jprof/libjprof_iobench.so" ] || \
   [ ! -f "$VM/root/work/IoBench.class" ]; then
    echo "phase3 client/IoBench missing from the rootfs; rebuilding it" >&2
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 900 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=phase3" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "PHASE3-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -120 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-PHASE3-CLIENT-EXIT: 0" "$CONSOLE" || fail "phase3-vm-client exited non-zero"
grep -aq "PHASE3-CLIENT: PASS" "$CONSOLE" || fail "client did not report PASS"
grep -aq "INITIALIZE: PASS" "$CONSOLE" || fail "initialize failed"
TOOLS_LINE=$(grep -ao "TOOLS-LIST: PASS tools=[0-9]*" "$CONSOLE" | head -1 || true)
TOOLS_COUNT=${TOOLS_LINE##*=}
[ -n "$TOOLS_LINE" ] && [ "${TOOLS_COUNT:-0}" -ge 17 ] || fail "tools/list did not expose at least 17 tools (got: ${TOOLS_LINE:-no tools/list line})"
grep -aq "BENCH-CONFIG\[phase3-fast\]: PASS" "$CONSOLE" || fail "fast configure_probes failed"
grep -aq "BENCH-CONFIG\[phase3-slow\]: PASS" "$CONSOLE" || fail "slow configure_probes failed"
grep -aq "FAST-CAPTURE: PASS" "$CONSOLE" || fail "fast capture failed"
grep -aq "FAST-NOT-FLOODED: PASS" "$CONSOLE" || fail "fast capture flooded outliers or had no histogram data"
grep -aq "SLOW-CAPTURE: PASS" "$CONSOLE" || fail "slow capture failed"
grep -aq "SLOW-OUTLIERS: PASS" "$CONSOLE" || fail "slow outliers missing stitched block latency / io-wq / stacks"
grep -aq "OUTLIER-FIELDS: PASS" "$CONSOLE" || fail "outlier response fields missing"
grep -aq "FAST-OVERVIEW: PASS" "$CONSOLE" || fail "fast overview percentiles mismatch"
grep -aq "SLOW-OVERVIEW: PASS" "$CONSOLE" || fail "slow overview percentiles mismatch"
grep -aq "DIFF-SESSIONS: PASS" "$CONSOLE" || fail "diff_sessions assertions failed"
grep -aq "CLI-DIFF: PASS" "$CONSOLE" || fail "jprof diff CLI failed"
grep -aq "GUEST-PHASE3-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"

echo "== key guest output =="
grep -aE "GUEST-KERNEL|GUEST-CAPS|GUEST-BTF|GUEST-IOURING-DISABLED|GUEST-URING-EVENTS|GUEST-IOBENCH|BENCH\[|BENCH-CONFIG|TOOLS-LIST|FAST-BENCH-PID|SLOW-BENCH-PID|FAST-CAPTURE|FAST-NOT-FLOODED|FAST-OVERVIEW|SLOW-CAPTURE|SLOW-OUTLIERS|OUTLIER-FIELDS|SLOW-OVERVIEW|DIFF-SESSIONS|CLI-DIFF|PHASE3-CLIENT: PASS|GUEST-PHASE3-CLIENT-EXIT|GUEST-PHASE3-GATE" "$CONSOLE" | head -60
echo "== daemon io_uring/block evidence =="
grep -aE "configure_probes:.*uring=true|probes detached:.*uring_hist_rows|capture finished: session=.*dropped_events" "$CONSOLE" | head -20
echo "PHASE3-GATE: PASS (root VM)"
