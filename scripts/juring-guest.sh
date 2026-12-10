#!/bin/sh
# Guest-side JUring demo (runs as root inside the QEMU guest).
#
# Booted by scripts/juring-vm.sh via `jprof.gate=juring`.  It creates a
# 256 MiB O_DIRECT test file on the guest ext4 root, starts `jprof daemon`,
# and runs the real MCP client (juring-vm-client), which launches the JUring
# standalone benchmark for randread and randwrite while capturing both through
# jprof's io_uring + block-I/O probes.
export JAVA_HOME=/opt/jdk
export PATH=/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work

rm -f /work/juring.db /work/juring.db-wal /work/juring.db-shm
rm -f /work/daemon.log /work/daemon.sock /work/juring-client.out
rm -f /work/juring-randread.json /work/juring-randwrite.json
rm -rf /work/results
mkdir -p /work/results

echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-IOURING-DISABLED: $(cat /proc/sys/kernel/io_uring_disabled 2>&1)"
echo 0 > /proc/sys/kernel/io_uring_disabled 2>/dev/null
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null
echo "GUEST-URING-EVENTS: $(ls /sys/kernel/tracing/events/io_uring 2>/dev/null | wc -l) block_issue=$(ls /sys/kernel/tracing/events/block/block_rq_issue/id 2>/dev/null | wc -l)"

# Registered buffers are accounted against RLIMIT_MEMLOCK.  The benchmark has
# its own arena fallback, but the fast path (registered-fixed) needs headroom.
ulimit -l unlimited 2>/dev/null || ulimit -l 1048576 2>/dev/null || true
echo "GUEST-MEMLOCK: $(ulimit -l 2>&1)"
echo "GUEST-ULIMIT-ALL:"
ulimit -a 2>&1

echo "GUEST-JURING: creating 256 MiB O_DIRECT test file /work/juring.bin"
dd if=/dev/zero of=/work/juring.bin bs=1048576 count=256 2>/dev/null
sync
ls -l /work/juring.bin
echo "GUEST-JURING-FILE: $(stat -c '%s bytes mode=%a' /work/juring.bin 2>&1)"

if [ ! -x /opt/jprof/juring-vm-client ]; then
    echo "GUEST-JURING-CLIENT: MISSING"
    poweroff -f
fi
if [ ! -d /opt/juring/classes ] || [ ! -f /opt/juring/bench/bench/juring/JUringFileBench.class ]; then
    echo "GUEST-JURING-BENCH: MISSING"
    poweroff -f
fi

/opt/jprof/jprof daemon --socket /work/daemon.sock --db /work/juring.db \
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

/opt/jprof/juring-vm-client \
    --socket /work/daemon.sock \
    --jprof /opt/jprof/jprof \
    --java /opt/jdk/bin/java \
    --agent /opt/jprof/libjprof_agent.so \
    --classpath /opt/juring/classes:/opt/juring/bench \
    --file /work/juring.bin \
    --outdir /work/results \
    --seconds 45 --warmup 3 \
    --workloads randread,randwrite \
    > /work/juring-client.out 2>&1
CLIENT=$?
echo "GUEST-JURING-CLIENT-EXIT: $CLIENT"
cat /work/juring-client.out

echo "GUEST-DAEMON-LOG-TAIL:"
tail -80 /work/daemon.log

echo "GUEST-RESULTS:"
ls -l /work/results
sync

kill "$DPID" 2>/dev/null
sync
if [ "$CLIENT" -eq 0 ]; then
    echo "GUEST-JURING-GATE: OK"
else
    echo "GUEST-JURING-GATE: FAIL"
fi
poweroff -f
