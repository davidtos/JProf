#!/bin/bash
# JMH demo gate: build a real JMH benchmark with deliberate imperfections,
# boot the root QEMU guest, profile four JMH workloads through the real
# `jprof daemon` + `jprof mcp` path, and assert CPU/futex/JFR detection plus
# baseline-vs-imperfect diff_sessions output.
#
# The guest sees the host kernel as root, so the eBPF probes work; this script
# only orchestrates the build, the ext4 rootfs and QEMU.  No profiling result is
# synthesized: every assertion is checked against guest console output produced
# by daemon/BPF/JFR or JMH's CSV result file.
#
# Usage: bash scripts/jmh-demo-vm.sh
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
CONSOLE="$VM/console-jmh.log"
KERNEL=${JPROF_VM_KERNEL:-/boot/vmlinuz-7.3.6-300.fc45.x86_64}
IMG="$VM/root.img"
JMH_DIR="$ROOT/.toolchain/jmh"
PROBE="$ROOT/target/debug/examples/jmh_probe"

echo "== build jprof, JMH probe and agent =="
cargo build -p jprof-cli
cargo build -p jprof-mcp --example jmh_probe
if [ ! -f agent-jvmti/build/libjprof_agent.so ]; then
    cmake -S agent-jvmti -B agent-jvmti/build -DCMAKE_BUILD_TYPE=Release >/dev/null
    cmake --build agent-jvmti/build --parallel
fi

echo "== build JMH 1.37 benchmark artifacts =="
bash scripts/build-jmh-bench.sh

need_rootfs=0
[ -x "$VM/busybox" ] || need_rootfs=1
[ -f "$IMG" ] || need_rootfs=1
[ "$ROOT/target/debug/jprof" -nt "$IMG" ] && need_rootfs=1
[ "$PROBE" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/agent-jvmti/build/libjprof_agent.so" -nt "$IMG" ] && need_rootfs=1
[ "$JMH_DIR/jmh-bench.jar" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/bench-java/jmh/JmhBench.java" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/jmh-demo-guest.sh" -nt "$IMG" ] && need_rootfs=1
[ "$ROOT/scripts/build-vm-rootfs.sh" -nt "$IMG" ] && need_rootfs=1
if [ "$need_rootfs" -eq 1 ]; then
    bash scripts/build-vm-rootfs.sh
fi
if [ ! -x "$VM/root/opt/jprof/jmh-probe" ] || \
   [ ! -f "$VM/root/opt/jmh/jmh-bench.jar" ] || \
   [ ! -f "$VM/root/work/jmh-demo-gate.sh" ]; then
    echo "JMH/probe/guest script missing from the rootfs; rebuilding it" >&2
    bash scripts/build-vm-rootfs.sh
fi

echo "== boot root VM (TCG) =="
rm -f "$CONSOLE"
set +e
timeout 1500 qemu-system-x86_64 \
    -accel tcg,thread=multi -cpu max -smp 4 -m 4096 \
    -kernel "$KERNEL" \
    -append "console=ttyS0 root=/dev/vda rootfstype=ext4 rw rootwait init=/init panic=-1 loglevel=6 jprof.gate=jmh" \
    -drive file="$IMG",if=virtio,format=raw,cache=unsafe \
    -display none -serial stdio -monitor none -no-reboot \
    >"$CONSOLE" 2>&1
QEMU_RC=$?
set -e
echo "qemu-exit=$QEMU_RC (console: $CONSOLE)"

fail() {
    echo "JMH-DEMO-GATE: FAIL: $1" >&2
    echo "---- guest console tail ----" >&2
    tail -200 "$CONSOLE" >&2 || true
    exit 1
}

# --- MCP protocol / capture ------------------------------------------------
grep -aq "MCP-INITIALIZE\[baseline\]: PASS" "$CONSOLE" || fail "MCP initialize failed"
TOOLS_LINE=$(grep -ao "MCP-TOOLS\[baseline\]: PASS count=[0-9]*" "$CONSOLE" | head -1 || true)
TOOLS_COUNT=${TOOLS_LINE##*=}
[ -n "$TOOLS_LINE" ] && [ "${TOOLS_COUNT:-0}" -ge 17 ] || fail "MCP tools/list did not expose at least 17 tools (got: ${TOOLS_LINE:-no MCP-TOOLS line})"
for label in baseline falseSharing lockContention allocation; do
    grep -aq "MCP-CAPTURE\[$label\]: PASS" "$CONSOLE" || fail "capture_window failed for $label"
    grep -aq "TARGET-ALIVE-DURING-CAPTURE\[$label\]: PASS" "$CONSOLE" || fail "target died during $label capture"
    grep -aq "MCP-PROBE-EXIT\[$label\]: 0" "$CONSOLE" || fail "MCP probe failed for $label"
    grep -aqE "JMH-SCORE\[$label\]: [0-9]" "$CONSOLE" || fail "JMH ops/s missing for $label"
done

# --- false sharing ---------------------------------------------------------
grep -aq "MCP-EXPECT\[falseSharing\]: PASS substr=JmhBench.falseSharing" "$CONSOLE" \
    || fail "false-sharing CPU stacks missing"
grep -aq "MCP-CPU-STACK\[falseSharing\]: .*JmhBench.falseSharing" "$CONSOLE" \
    || fail "false-sharing CPU top stacks missing JmhBench.falseSharing"
grep -aq "ASSERT\[falseSharing\]: PASS" "$CONSOLE" \
    || fail "false-sharing assertion failed"
grep -aq "MCP-DIFF\[falseSharing\]: PASS kind=cpu .*positive_stacks=[1-9]" "$CONSOLE" \
    || fail "false-sharing CPU diff has no positive stacks"

# --- lock contention -------------------------------------------------------
grep -aq "MCP-OVERVIEW\[lockContention\]: .*futex_count=[1-9]" "$CONSOLE" \
    || fail "lock-contention overview futex count is zero"
grep -aqE "MCP-FUTEX-MARKERS\[lockContention\]: PASS .*markers=.*(ReentrantLock|LockSupport\.park|Parker::park|Unsafe\.park)" "$CONSOLE" \
    || fail "lock-contention futex stacks have no lock marker"
grep -aq "ASSERT\[lockContention\]: PASS" "$CONSOLE" \
    || fail "lock-contention assertion failed"
grep -aq "MCP-DIFF\[lockContention\]: PASS kind=futex .*positive_stacks=[1-9]" "$CONSOLE" \
    || fail "lock-contention futex diff has no positive stacks"

# --- allocation / GC -------------------------------------------------------
grep -aqE "MCP-JFR\[allocation\]: PASS available=true gc_count=[1-9]" "$CONSOLE" \
    || fail "allocation JFR GC totals are zero"
grep -aq "MCP-EXPECT\[allocation\]: PASS substr=JmhBench.allocation" "$CONSOLE" \
    || fail "allocation CPU stacks missing"
grep -aq "ASSERT\[allocation\]: PASS" "$CONSOLE" \
    || fail "allocation assertion failed"
grep -aq "MCP-DIFF\[allocation\]: PASS kind=cpu .*positive_stacks=[1-9]" "$CONSOLE" \
    || fail "allocation CPU diff has no positive stacks"

# --- PMU/c2c honesty and overall verdict ----------------------------------
grep -aq "MCP-PMU\[baseline\]: available=" "$CONSOLE" \
    || fail "overview did not report PMU availability/reason"
grep -aq "MCP-C2C\[baseline\]: captured=" "$CONSOLE" \
    || fail "overview did not report c2c availability"
grep -aq "GUEST-JMH-DEMO-GATE: OK" "$CONSOLE" || fail "guest gate did not report OK"
grep -aq "JMH-DEMO: PASS" "$CONSOLE" || fail "guest did not report JMH-DEMO: PASS"

echo "== key guest output =="
grep -aE "GUEST-KERNEL|GUEST-CAPS|GUEST-JAVA|GUEST-BTF|GUEST-FUTEX-EVENTS|GUEST-DAEMON-PID|JMH-START|JMH-PID|JMH-READY|JMH-FINISH|MCP-INITIALIZE|MCP-TOOLS|MCP-CAPTURE|MCP-OVERVIEW|MCP-PMU|MCP-C2C|MCP-FUTEX-MARKERS|MCP-JFR|MCP-EXPECT|MCP-DIFF|JMH-SCORE|ASSERT|JMH-RESULTS-TABLE|JMH-COMPARE|JMH-EVIDENCE|GUEST-JMH-DEMO-GATE|JMH-DEMO" \
    "$CONSOLE" | head -140
echo "== folded-stack evidence =="
grep -aE "MCP-CPU-STACK|MCP-FUTEX-STACK" "$CONSOLE" | head -40
echo "== daemon evidence =="
grep -aE "capture started:|probes detached:|capture finished:|pmu: available=|jfr: enabled=|futex: entries=" \
    "$CONSOLE" | head -40
echo "JMH-DEMO-GATE: PASS (root VM)"
