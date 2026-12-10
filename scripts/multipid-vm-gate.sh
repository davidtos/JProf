#!/bin/bash
# Multi-PID / process-group targeting + producer -> consumer handoff latency gate.
#
# Runs in a root QEMU guest (the development container has no CAP_BPF):
#   * builds the CLI, the multipid verifier example and the JVMTI agent,
#   * boots the host kernel on the ext4 image from build-vm-rootfs.sh,
#   * starts IpcBench producer + consumer JVMs on a FIFO with the required
#     -XX flags and -agentpath,
#   * runs `jprof record --pid A --pid B` and asserts both processes have
#     CPU/off-CPU samples in the same session, handoff_latency rows exist with
#     sane positive latencies, and a single-PID control capture still works.
#
# Usage: bash scripts/multipid-vm-gate.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-multipid.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
IMG="$VM/root.img"

echo "== build jprof, multi-PID client, IpcBench and agent =="
cargo build -p jprof-cli
cargo build -p jprof-cli --example multipid_vm_client
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

need_rootfs=0
[ -x "$VM/busybox" ] || need_rootfs=1
[ -f "$IMG" ] || need_rootfs=1
[ "$ROOT/target/debug/jprof" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/target/debug/examples/multipid_vm_client" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/agent-jvmti/build/libjprof_agent.so" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/IpcBench.java" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/multipid-guest.sh" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/build-vm-rootfs.sh" -nt "$IMG" ] && need_rootfs=1
if [ "$need_rootfs" -eq 1 ]; then
    bash scripts/build-vm-rootfs.sh
fi
if [ ! -x "$VM/root/opt/jprof/multipid-vm-client" ] || \
   [ ! -f "$VM/root/work/IpcBench.class" ]; then
    echo "multipid client/IpcBench missing from the rootfs; rebuilding it" >&2
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 900 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=multipid" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "MULTIPID-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -120 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-MULTIPID-CLIENT-EXIT: 0" "$CONSOLE" || fail "multipid-vm-client exited non-zero"
grep -aq "MULTIPID-PIDS: producer=[0-9]* consumer=[0-9]*" "$CONSOLE" || fail "benchmark PIDs missing"
grep -aq "MULTIPID-RECORD\[multipid-vm-gate\]: OK" "$CONSOLE" || fail "multi-PID record failed"
grep -aq "MULTIPID-CPU: producer=[1-9][0-9]* consumer=[1-9][0-9]*" "$CONSOLE" || fail "CPU samples missing for one of the processes"
grep -aq "MULTIPID-OFFCPU: producer=[1-9][0-9]*ns consumer=[1-9][0-9]*ns" "$CONSOLE" || fail "off-CPU time missing for one of the processes"
grep -aq "MULTIPID-HANDOFF: pair=[0-9]*->[0-9]* count=[1-9][0-9]*" "$CONSOLE" || fail "handoff_latency pair missing"
grep -aq "MULTIPID-RECORD\[single-pid-vm-gate\]: OK" "$CONSOLE" || fail "single-PID control record failed"
grep -aq "MULTIPID-SINGLE-PID: PASS" "$CONSOLE" || fail "single-PID behaviour regressed"
grep -aq "MULTIPID-CLIENT: PASS" "$CONSOLE" || fail "verifier did not report PASS"
grep -aq "GUEST-MULTIPID-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"

echo "== key guest output =="
grep -aE "GUEST-KERNEL|GUEST-CAPS|GUEST-BTF|MULTIPID-PIDS|MULTIPID-RECORD|MULTIPID-SESSION|MULTIPID-CPU|MULTIPID-OFFCPU|MULTIPID-HANDOFF|MULTIPID-SINGLE-PID|MULTIPID-CLIENT: PASS|GUEST-MULTIPID-CLIENT-EXIT|GUEST-MULTIPID-GATE" "$CONSOLE" | head -40
echo "== handoff rows (summarize) =="
grep -aE "^target_pids|^\[handoffs\]|^producer=" "$CONSOLE" | head -20
echo "MULTIPID-GATE: PASS (root VM)"
