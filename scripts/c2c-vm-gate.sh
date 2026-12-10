#!/bin/bash
# Cache-line contention / false-sharing gate.
#
# Default mode (TCG root VM):
#   * builds the CLI, c2c verifier, JVMTI agent and native false-sharing bench,
#   * stages the host `perf` binary + dependencies into the ext4 guest rootfs,
#   * boots the host kernel under QEMU TCG and runs the real daemon + MCP path,
#   * asserts `capture_c2c` returns available=false with a concrete structured
#     reason, zero hotspot rows, and that get_c2c_hotspots/get_overview/CLI keep
#     working.  This is the expected VM/cloud outcome: no PEBS/IBS memory
#     sampling,
#   * runs `capture_c2c` with `repeat: 2` and diffs two such sessions, asserting
#     the graceful repeat block (0 completed runs) and the insufficient-evidence
#     warning on the unavailable path.
#
# Bare-metal mode (`JPROF_C2C_REQUIRE_HITM=1`):
#   * runs the same verifier directly on the host (no QEMU),
#   * starts bench-java/false_sharing_bench.c, captures with the real perf c2c,
#   * requires at least one cacheline with non-zero local/remote HITM and a
#     symbolized module.  Run this only on bare-metal Intel/AMD with perf c2c
#     support and permission to open the memory-sampling event.
#
# Usage:
#   bash scripts/c2c-vm-gate.sh                         # TCG: graceful unavailable
#   JPROF_C2C_REQUIRE_HITM=1 bash scripts/c2c-vm-gate.sh # bare metal: real HITM
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
IMG="$VM/root.img"
CONSOLE="$VM/console-c2c.log"

echo "== build jprof, c2c verifier and agent =="
cargo build -p jprof-cli
cargo build -p jprof-cli --example c2c_vm_client
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

if [ "${JPROF_C2C_REQUIRE_HITM:-0}" = "1" ]; then
    echo "== bare-metal mode: JPROF_C2C_REQUIRE_HITM=1 =="
    DIRECT="$VM/c2c-direct"
    rm -rf "$DIRECT"
    mkdir -p "$DIRECT"
    "$JPROF_CLANG" -O2 -fno-omit-frame-pointer -pthread \
        -o "$DIRECT/false-sharing-bench" bench-java/false_sharing_bench.c
    set +e
    "$ROOT/target/debug/examples/c2c_vm_client" \
        --db "$DIRECT/c2c.db" \
        --jprof "$ROOT/target/debug/jprof" \
        --socket "$DIRECT/c2c.sock" \
        --bench "$DIRECT/false-sharing-bench" \
        --daemon-log "$DIRECT/daemon.log" \
        --skip-window \
        --require-hitm \
        >"$DIRECT/client.out" 2>&1
    CLIENT_RC=$?
    set -e
    cat "$DIRECT/client.out"
    if [ "$CLIENT_RC" -ne 0 ]; then
        echo "C2C-GATE: FAIL: bare-metal verifier exited $CLIENT_RC" >&2
        exit 1
    fi
    grep -aq "C2C-HITM: PASS" "$DIRECT/client.out" || {
        echo "C2C-GATE: FAIL: no real HITM evidence" >&2
        exit 1
    }
    grep -aq "C2C-CLIENT: PASS" "$DIRECT/client.out" || {
        echo "C2C-GATE: FAIL: verifier did not report PASS" >&2
        exit 1
    }
    echo "C2C-GATE: PASS (bare metal, real HITM)"
    exit 0
fi

need_rootfs=0
[ -x "$VM/busybox" ] || need_rootfs=1
[ -f "$IMG" ] || need_rootfs=1
[ "$ROOT/target/debug/jprof" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/target/debug/examples/c2c_vm_client" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/agent-jvmti/build/libjprof_agent.so" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/false_sharing_bench.c" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/FalseSharingBench.java" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/c2c-guest.sh" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/build-vm-rootfs.sh" -nt "$IMG" ] && need_rootfs=1
if [ "$need_rootfs" -eq 1 ]; then
    bash scripts/build-vm-rootfs.sh
fi
if [ ! -x "$VM/root/opt/jprof/c2c-vm-client" ] || \
   [ ! -x "$VM/root/opt/jprof/false-sharing-bench" ] || \
   [ ! -x "$VM/root/opt/jprof/perf" ] || \
   [ ! -x "$VM/root/work/c2c-gate.sh" ]; then
    echo "c2c assets missing from the rootfs; rebuilding it" >&2
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 900 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 2 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=c2c" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "C2C-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -160 "$CONSOLE" >&2 || true
    exit 1
}

grep -aq "GUEST-C2C-CLIENT-EXIT: 0" "$CONSOLE" || fail "c2c verifier exited non-zero"
TOOLS_LINE=$(grep -ao "C2C-TOOLS-LIST: PASS tools=[0-9]*" "$CONSOLE" | head -1 || true)
TOOLS_COUNT=${TOOLS_LINE##*=}
[ -n "$TOOLS_LINE" ] && [ "${TOOLS_COUNT:-0}" -ge 17 ] || fail "tools/list did not expose at least 17 tools (got: ${TOOLS_LINE:-no tools/list line})"
grep -aq "C2C-CAPTURE: PASS" "$CONSOLE" || fail "capture_c2c did not return a structured result"
grep -aq "C2C-UNAVAILABLE: PASS reason=." "$CONSOLE" || fail "no concrete unavailability reason"
grep -aq "C2C-HOTSPOTS: PASS count=0" "$CONSOLE" || fail "unavailable path fabricated hotspot rows"
grep -aq "C2C-OVERVIEW: PASS" "$CONSOLE" || fail "get_overview c2c block mismatch"
grep -aq "C2C-ATTACH: PASS" "$CONSOLE" || fail "capture_c2c could not attach to an existing session"
grep -aq "C2C-CLI: PASS" "$CONSOLE" || fail "jprof c2c CLI failed"
grep -aq "C2C-REPEAT: PASS" "$CONSOLE" || fail "repeated c2c capture did not report a repeat block"
grep -aq "C2C-REPEAT-HOTSPOTS: PASS" "$CONSOLE" || fail "get_c2c_hotspots did not surface the repeat summary"
grep -aq "C2C-REPEAT-DIFF: PASS" "$CONSOLE" || fail "diff_sessions did not compare the repeat evidence"
grep -aq "C2C-AUTO-SKIP: PASS" "$CONSOLE" || fail "auto_c2c skip path did not report the PMU reason"
grep -aq "C2C-CLIENT: PASS" "$CONSOLE" || fail "verifier did not report PASS"
grep -aq "GUEST-C2C-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"

echo "== key guest output =="
grep -aE "GUEST-KERNEL|GUEST-CAPS|GUEST-PERF|GUEST-CPU-VENDOR|GUEST-HYPERVISOR|GUEST-PARANOID|GUEST-C2C-BENCH-PID|C2C-BENCH-PID|C2C-TOOLS-LIST|C2C-CAPTURE|C2C-UNAVAILABLE|C2C-HOTSPOTS|C2C-OVERVIEW|C2C-ATTACH|C2C-CLI|C2C-REPEAT|C2C-AUTO-SKIP|C2C-CLIENT: PASS|GUEST-C2C-CLIENT-EXIT|GUEST-C2C-GATE" "$CONSOLE" | head -60
echo "== c2c unavailability evidence =="
grep -aE "perf c2c|vendor=|virtualization=|no usable|not available|Unable to parse" "$CONSOLE" | head -20
echo "C2C-GATE: PASS (root VM, graceful unavailable)"
