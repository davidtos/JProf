#!/bin/bash
# Root-VM live gate for declarative custom probes.
#
# Verifies a real uprobe latency pair (enqueue -> dequeue), kprobe, typed
# tracepoint and raw tracepoint, then checks the persisted SQLite/summarize
# output.  The development container has no CAP_BPF, so this boots a root QEMU
# guest in the same way as the other phase gates.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-custom.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}

echo "== build jprof CLI + custom BPF skeleton =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example custom_probe_vm_client

if [ ! -x "$VM/busybox" ] || [ ! -f "$VM/root.img" ] || \
   [ "$ROOT/target/debug/jprof" -nt "$VM/root.img" ] || \
   [ "$ROOT/bench-c/custom-probes.json" -nt "$VM/root.img" ] || \
   [ "$ROOT/scripts/custom-probe-guest.sh" -nt "$VM/root.img" ]; then
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 600 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=custom" \
    -drive file="$VM/root.img",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "CUSTOM-PROBE-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -120 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-CUSTOM-RECORD-EXIT: 0" "$CONSOLE" || fail "record failed"
grep -aq "GUEST-CUSTOM-SUMMARIZE-EXIT: 0" "$CONSOLE" || fail "summarize failed"
grep -aq "GUEST-CUSTOM-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"
grep -aq "custom_probes: probes=[1-9]" "$CONSOLE" || fail "no custom probes in summary"
grep -aq "probe\[.*ring_enqueue.*recorded=[1-9]" "$CONSOLE" || fail "enqueue uprobe had no events"
grep -aq "probe\[.*ring_dequeue.*recorded=[1-9]" "$CONSOLE" || fail "dequeue uprobe had no events"
grep -aq "probe\[.*getpid_kprobe.*recorded=[1-9]" "$CONSOLE" || fail "kprobe had no events"
grep -aq "probe\[.*getpid_tracepoint.*recorded=[1-9]" "$CONSOLE" || fail "typed tracepoint had no events"
grep -aq "probe\[.*sched_raw.*recorded=[1-9]" "$CONSOLE" || fail "raw tracepoint had no events"
grep -aq "pair\[.*ring.*count=[1-9]" "$CONSOLE" || fail "ring latency pair had no completions"

grep -aq 'probe\[.*gc_begin.*recorded=[1-9]' "$CONSOLE" || fail "USDT probe had no events"
grep -aq 'probe\[.*ring_enqueue_ret.*recorded=[1-9]' "$CONSOLE" || fail "uretprobe had no events"
grep -aq 'probe\[.*getpid_kretprobe.*recorded=[1-9]' "$CONSOLE" || fail "kretprobe had no events"
grep -aq 'hist_rows=[1-9]' "$CONSOLE" || fail "argument histogram rows were not persisted"
grep -aq 'outliers=[1-9]' "$CONSOLE" || fail "latency outliers were not persisted"
grep -aq 'outlier pair\[' "$CONSOLE" || fail "outlier preview missing from summarize"
grep -aq 'syscall=clock_gettime count=[1-9]' "$CONSOLE" || fail "clock_gettime syscall preset had no events"
grep -aq 'syscall=futex count=[1-9]' "$CONSOLE" || fail "futex syscall preset had no events"
grep -aqE '^  tid=[0-9]+ .*count=[1-9]' "$CONSOLE" || fail "per-thread syscall slices missing"
grep -aq 'SYSCALL-THREADS: PASS' "$CONSOLE" || fail "MCP per-thread syscall gate failed"
grep -aq 'CUSTOM-MCP: PASS' "$CONSOLE" || fail "MCP custom-probe query gate failed"
grep -aq 'MCP-CAPTURE: PASS' "$CONSOLE" || fail "MCP custom-probe configure/capture gate failed"

echo "== custom probe evidence =="
grep -aE "GUEST-CUSTOM|probe\[|pair\[|custom_probes:" "$CONSOLE" | head -40
echo "CUSTOM-PROBE-GATE: PASS (root VM)"
