#!/bin/bash
# Phase 4 gate: hardware PMU counters (or graceful NULL fallback in TCG),
# futex contention stacks, JFR GC/safepoint totals and JEP 520 method timing,
# and the PMU-driven auto-c2c policy.
#
# The container has no CAP_BPF/CAP_PERFMON, so this boots the host kernel with
# the ext4 rootfs built by scripts/build-vm-rootfs.sh and runs the real daemon +
# MCP path as root.
#
# Usage: bash scripts/phase4-vm-gate.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-phase4.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
IMG="$VM/root.img"

echo "== build jprof, Phase 4 client, agent and LockBench =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example phase4_vm_client
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

need_rootfs=0
[ -x "$VM/busybox" ] || need_rootfs=1
[ -f "$IMG" ] || need_rootfs=1
[ "$ROOT/target/debug/jprof" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/target/debug/examples/phase4_vm_client" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/agent-jvmti/build/libjprof_agent.so" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/LockBench.java" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/phase4-guest.sh" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/build-vm-rootfs.sh" -nt "$IMG" ] && need_rootfs=1
if [ "$need_rootfs" -eq 1 ]; then
    bash scripts/build-vm-rootfs.sh
fi
if [ ! -x "$VM/root/opt/jprof/phase4-vm-client" ] || \
   [ ! -f "$VM/root/work/LockBench.class" ] || \
   [ ! -f "$VM/root/work/phase4-gate.sh" ]; then
    echo "phase4 client/LockBench missing from the rootfs; rebuilding it" >&2
    bash scripts/build-vm-rootfs.sh
fi

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    echo "== boot root VM (KVM, host PMU) =="
    ACCEL=(-accel kvm -cpu host -smp 4 -m 4096)
else
    echo "== boot root VM (TCG) =="
    ACCEL=(-accel tcg,thread=multi -cpu max -smp 2 -m 4096)
fi
rm -f "$CONSOLE"
set +e
timeout 1200 qemu-system-x86_64 \
    "${ACCEL[@]}" \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=phase4" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "PHASE4-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -160 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-PHASE4-CLIENT-EXIT: 0" "$CONSOLE" || fail "phase4 client exited non-zero"
TOOLS_LINE=$(grep -ao "PHASE4-TOOLS-LIST: PASS tools=[0-9]*" "$CONSOLE" | head -1 || true)
TOOLS_COUNT=${TOOLS_LINE##*=}
[ -n "$TOOLS_LINE" ] && [ "${TOOLS_COUNT:-0}" -ge 17 ] || fail "tools/list did not expose at least 17 tools (got: ${TOOLS_LINE:-no tools/list line})"
grep -aq "PHASE4-CONFIG: PASS" "$CONSOLE" || fail "configure_probes(enable_futex) failed"
grep -aq "PHASE4-CAPTURE: PASS" "$CONSOLE" || fail "capture_window failed"
grep -aq "PHASE4-PMU: PASS" "$CONSOLE" || fail "PMU result was neither real nor explicit NULL+reason"
grep -aq "PHASE4-JFR: PASS" "$CONSOLE" || fail "JFR GC/safepoint totals missing"
grep -aq "PHASE4-C2C-AUTO: PASS" "$CONSOLE" || fail "auto-c2c decision inconsistent with PMU availability"
grep -aq "PHASE4-OVERVIEW: PASS" "$CONSOLE" || fail "overview PMU/futex/JFR assertions failed"
grep -aq "PHASE4-FUTEX-STACKS: PASS" "$CONSOLE" || fail "futex folded stacks missing lock sites"
grep -aq "PHASE4-SQL: PASS" "$CONSOLE" || fail "pmu_windows/futex SQL assertions failed"
grep -aq "PHASE4-CLI: PASS" "$CONSOLE" || fail "CLI record/summarize Phase 4 path failed"
grep -aq "PHASE4-CLIENT: PASS" "$CONSOLE" || fail "client did not report PASS"
grep -aq "GUEST-PHASE4-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"

echo "== key guest output =="
grep -aE "GUEST-KERNEL|GUEST-CAPS|GUEST-JAVA|GUEST-JCMD|GUEST-JFR|GUEST-FUTEX-EVENTS|GUEST-LOCKBENCH-PID|PHASE4-|FUTEX-TOP|GUEST-PHASE4-CLIENT-EXIT|GUEST-PHASE4-GATE" "$CONSOLE" | head -80
echo "== daemon Phase 4 evidence =="
grep -aE "capture started:.*futex=|probes detached:.*futex_keys|pmu: available=|jfr: enabled=|futex: entries=|capture finished:.*futex_waits" "$CONSOLE" | head -30
echo "PHASE4-GATE: PASS (root VM)"
