#!/bin/sh
# Guest-side Phase 3 gate (runs as root inside the QEMU guest).
#
# Booted by scripts/phase3-vm-gate.sh via `jprof.gate=phase3`.  It starts the
# daemon, creates the I/O test file, runs the Phase 3 MCP client (which spawns
# IoBench in fast and slow modes), and powers off.
export JAVA_HOME=/opt/jdk
export PATH=/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
rm -f /work/phase3.db /work/phase3.db-wal /work/phase3.db-shm
rm -f /work/daemon.log /work/phase3-client.out /work/daemon.sock
echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-IOURING-DISABLED: $(cat /proc/sys/kernel/io_uring_disabled 2>&1)"
echo 0 > /proc/sys/kernel/io_uring_disabled 2>/dev/null
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null
echo "GUEST-URING-EVENTS: $(ls /sys/kernel/tracing/events/io_uring 2>/dev/null | wc -l) block_issue=$(ls /sys/kernel/tracing/events/block/block_rq_issue/id 2>/dev/null | wc -l)"

if [ ! -x /opt/jprof/phase3-vm-client ]; then
    echo "GUEST-PHASE3-CLIENT: MISSING"
    poweroff -f
fi
if [ ! -f /opt/jprof/libjprof_iobench.so ] || [ ! -f /work/IoBench.class ]; then
    echo "GUEST-IOBENCH: MISSING"
    poweroff -f
fi

echo "GUEST-IOBENCH: creating /work/io-test.bin"
dd if=/dev/zero of=/work/io-test.bin bs=1M count=32 2>/dev/null
sync

/opt/jprof/jprof daemon --socket /work/daemon.sock --db /work/phase3.db \
    > /work/daemon.log 2>&1 &
DPID=$!
i=0
while [ ! -e /work/daemon.sock ] && [ "$i" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
done
if [ ! -e /work/daemon.sock ]; then
    echo "GUEST-DAEMON-SOCKET: FAIL"
    cat /work/daemon.log
fi

/opt/jprof/phase3-vm-client --socket /work/daemon.sock \
    --jprof /opt/jprof/jprof --db /work/phase3.db \
    --java /opt/jdk/bin/java --agent /opt/jprof/libjprof_agent.so \
    --lib /opt/jprof/libjprof_iobench.so --file /work/io-test.bin \
    --classpath /work --daemon-log /work/daemon.log \
    > /work/phase3-client.out 2>&1
CLIENT=$?
echo "GUEST-PHASE3-CLIENT-EXIT: $CLIENT"
cat /work/phase3-client.out

echo "GUEST-DAEMON-LOG-TAIL:"
tail -80 /work/daemon.log

kill "$DPID" 2>/dev/null
sync
if [ "$CLIENT" -eq 0 ]; then
    echo "GUEST-PHASE3-GATE: OK"
else
    echo "GUEST-PHASE3-GATE: FAIL"
fi
poweroff -f
