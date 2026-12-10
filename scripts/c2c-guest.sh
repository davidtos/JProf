#!/bin/sh
# Guest-side cache-line contention gate (runs as root inside QEMU).
#
# Booted by scripts/c2c-vm-gate.sh via `jprof.gate=c2c`.  It starts the native
# false-sharing benchmark (two threads read-modify-writing adjacent volatile
# longs in one cache line), runs the c2c verifier through the real daemon/MCP
# path, and prints the observed availability/reason.
export JAVA_HOME=/opt/jdk
# /opt/jprof contains the staged host perf binary and the jprof tools.
export PATH=/opt/jprof:/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
rm -f /work/c2c.db /work/c2c.db-wal /work/c2c.db-shm
rm -f /work/c2c.sock /work/c2c-daemon.log /work/c2c-client.out
rm -f /work/c2c.bench.log /work/false-sharing.log

echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-PERF: $(command -v perf 2>&1) $(perf --version 2>&1)"
echo "GUEST-CPU-VENDOR: $(grep -m1 vendor_id /proc/cpuinfo 2>&1)"
echo "GUEST-HYPERVISOR: $(grep -m1 -o hypervisor /proc/cpuinfo 2>&1)"
echo "GUEST-PARANOID: $(cat /proc/sys/kernel/perf_event_paranoid 2>&1)"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

if [ ! -x /opt/jprof/c2c-vm-client ]; then
    echo "GUEST-C2C-CLIENT: MISSING"
    poweroff -f
fi
if [ ! -x /opt/jprof/false-sharing-bench ]; then
    echo "GUEST-FALSE-SHARING-BENCH: MISSING"
    poweroff -f
fi

/opt/jprof/false-sharing-bench 120 > /work/false-sharing.log 2>&1 &
BPID=$!
sleep 1
echo "GUEST-C2C-BENCH-PID: $BPID"
if [ ! -e "/proc/$BPID" ]; then
    echo "GUEST-C2C-BENCH: FAIL"
    cat /work/false-sharing.log 2>/dev/null
fi

# The verifier starts its own daemon and MCP child.  It uses --pid so it does
# not spawn a second benchmark.
/opt/jprof/c2c-vm-client \
    --db /work/c2c.db \
    --jprof /opt/jprof/jprof \
    --socket /work/c2c.sock \
    --bench /opt/jprof/false-sharing-bench \
    --daemon-log /work/c2c-daemon.log \
    --pid "$BPID" \
    > /work/c2c-client.out 2>&1
CLIENT=$?
echo "GUEST-C2C-CLIENT-EXIT: $CLIENT"
cat /work/c2c-client.out

echo "GUEST-C2C-DAEMON-LOG:"
tail -60 /work/c2c-daemon.log 2>/dev/null
echo "GUEST-C2C-BENCH-LOG:"
tail -5 /work/false-sharing.log 2>/dev/null

kill "$BPID" 2>/dev/null
sync
if [ "$CLIENT" -eq 0 ]; then
    echo "GUEST-C2C-GATE: OK"
else
    echo "GUEST-C2C-GATE: FAIL"
fi
poweroff -f
