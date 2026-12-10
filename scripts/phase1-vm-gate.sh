#!/bin/bash
# Run the complete Phase 1 gate inside a root QEMU guest.
#
# The development container has no CAP_BPF, so `jprof record` cannot attach
# there. This boots the host kernel on a throwaway ext4 image (created by
# scripts/build-vm-rootfs.sh) with full guest capabilities, runs InlineBench +
# `jprof record --duration 5` + `jprof summarize`, then powers off.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}

if [ ! -x "$VM/busybox" ] || [ ! -f "$VM/root.img" ] || \
   [ "$ROOT/target/debug/jprof" -nt "$VM/root.img" ]; then
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 300 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6" \
    -drive file="$VM/root.img",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC"

fail() {
    echo "PHASE1-GATE: FAIL: $1" >&2
    exit 1
}

grep -aq "GUEST-RECORD-EXIT: 0" "$CONSOLE" || fail "record failed (see $CONSOLE)"
grep -aq "GUEST-SUMMARIZE-EXIT: 0" "$CONSOLE" || fail "summarize failed"
grep -aq "dropped_events: 0" "$CONSOLE" || fail "dropped_events != 0"
grep -aq "InlineBench.main(InlineBench.java:" "$CONSOLE" || fail "no InlineBench root frame"
grep -aq "InlineBench.chainJ(InlineBench.java:" "$CONSOLE" || fail "no chainJ inlined frame"
grep -aq "InlineBench.chainA(InlineBench.java:82)\[inlined\]" "$CONSOLE" || fail "chainA frame missing [inlined]"
grep -aq "libjvm.so" "$CONSOLE" || fail "no native frame"
grep -aq "__x64_sys_" "$CONSOLE" || fail "no kernel frame"

echo "== guest summary =="
grep -aE "^\[cpu\]|^\[off_cpu\]|dropped_events:|stack_failures:|GUEST-CAPS" "$CONSOLE" | head -10
echo "== inline chain =="
grep -ao 'InlineBench\.[A-Za-z]*(InlineBench.java:[0-9]*)\(\[inlined\]\)\?' "$CONSOLE" | sort -u
echo "PHASE1-GATE: PASS (root VM)"
