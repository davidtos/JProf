#!/bin/bash
# Build a minimal bootable ext4 rootfs that runs the real Phase 1 gate inside
# QEMU. The container has no CAP_BPF, but a root guest on the same kernel does.
# This is a verification harness only; it does not alter the host filesystem.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
cd "$ROOT"
. scripts/env.sh

VM="$ROOT/.toolchain/vm"
ROOTFS="$VM/root"
IMG="$VM/root.img"
mkdir -p "$VM"

if [ ! -x "$VM/busybox" ]; then
    curl -fsSL -o "$VM/busybox" \
        https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox
    chmod +x "$VM/busybox"
fi

echo "== assemble rootfs =="
rm -rf "$ROOTFS"
mkdir -p "$ROOTFS"/{bin,proc,sys,dev,tmp,run,root,etc,work,opt/jprof,opt/jdk,usr/lib64}
cp "$VM/busybox" "$ROOTFS/bin/busybox"
# Install applet symlinks as relative names so they work inside the guest.
for applet in $("$ROOTFS/bin/busybox" --list); do
    [ "$applet" = "busybox" ] && continue
    ln -sf busybox "$ROOTFS/bin/$applet"
done
ln -s usr/lib64 "$ROOTFS/lib64"
cp -L /lib64/ld-linux-x86-64.so.2 "$ROOTFS/usr/lib64/"

copy_lib() {
    local name=$1
    local path
    path=$(ldconfig -p | awk -v n="$name" '$1 == n { print $NF; exit }')
    if [ -n "$path" ] && [ -e "$path" ]; then
        cp -L "$path" "$ROOTFS/usr/lib64/$name"
    fi
}

for lib in libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 librt.so.1 \
           libgcc_s.so.1 libstdc++.so.6 libelf.so.1 libz.so.1 libzstd.so.1 \
           libnss_files.so.2 libnss_dns.so.2 libresolv.so.2 libcrypt.so.1 \
           libselinux.so.1 libpcre2-8.so.0 libcap.so.2; do
    copy_lib "$lib"
done

# JDK shared objects may dlopen further libraries; collect their deps too.
for so in "$JAVA_HOME"/lib/*.so "$JAVA_HOME"/lib/server/*.so \
          "$ROOT/target/debug/jprof" "$ROOT/target/debug/examples/jmh_probe" \
          "$ROOT/agent-jvmti/build/libjprof_agent.so"; do
    [ -e "$so" ] || continue
    ldd "$so" 2>/dev/null | awk '/=> \// { print $3 }' | while read -r dep; do
        [ -f "$dep" ] && cp -L "$dep" "$ROOTFS/usr/lib64/$(basename "$dep")"
    done
done

# Copy a host binary plus its shared-library dependencies into the guest.
# Used for `perf`, which is not part of the minimal rootfs.
copy_guest_binary() {
    local src=$1
    local dest=$2
    [ -x "$src" ] || return 0
    cp -L "$src" "$dest"
    ldd "$src" 2>/dev/null | awk '/=> \// { print $3 }' | while read -r dep; do
        [ -f "$dep" ] && cp -L "$dep" "$ROOTFS/usr/lib64/$(basename "$dep")"
    done
}

# perf c2c needs the real perf binary and its (large) library set.  The guest
# kernel/PMU decides whether c2c actually works; the TCG gate asserts the
# graceful unavailable path when QEMU exposes no PEBS/IBS memory sampling.
HOST_PERF=${JPROF_HOST_PERF:-$(command -v perf 2>/dev/null || true)}
if [ -n "$HOST_PERF" ] && [ -x "$HOST_PERF" ]; then
    echo "PERF: staging $HOST_PERF for the guest c2c gate"
    copy_guest_binary "$HOST_PERF" "$ROOTFS/opt/jprof/perf"
    # perf may invoke objdump/addr2line for annotations; --no-source avoids
    # needing them in the normal path, but stage them when available.
    for tool in objdump addr2line; do
        path=$(command -v "$tool" 2>/dev/null || true)
        [ -n "$path" ] && [ -x "$path" ] && copy_guest_binary "$path" "$ROOTFS/opt/jprof/$tool"
    done
else
    echo "PERF: no host perf found; the c2c guest gate will report perf missing" >&2
fi

cp -a "$JAVA_HOME"/. "$ROOTFS/opt/jdk/"
cp "$ROOT/target/debug/jprof" "$ROOTFS/opt/jprof/jprof"
cp "$ROOT/agent-jvmti/build/libjprof_agent.so" "$ROOTFS/opt/jprof/"
if [ -x "$ROOT/target/debug/examples/phase2_vm_client" ]; then
    cp "$ROOT/target/debug/examples/phase2_vm_client" "$ROOTFS/opt/jprof/phase2-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/phase3_vm_client" ]; then
    cp "$ROOT/target/debug/examples/phase3_vm_client" "$ROOTFS/opt/jprof/phase3-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/multipid_vm_client" ]; then
    cp "$ROOT/target/debug/examples/multipid_vm_client" "$ROOTFS/opt/jprof/multipid-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/c2c_vm_client" ]; then
    cp "$ROOT/target/debug/examples/c2c_vm_client" "$ROOTFS/opt/jprof/c2c-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/phase4_vm_client" ]; then
    cp "$ROOT/target/debug/examples/phase4_vm_client" "$ROOTFS/opt/jprof/phase4-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/juring_vm_client" ]; then
    cp "$ROOT/target/debug/examples/juring_vm_client" "$ROOTFS/opt/jprof/juring-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/custom_probe_vm_client" ]; then
    cp "$ROOT/target/debug/examples/custom_probe_vm_client" "$ROOTFS/opt/jprof/custom-probe-vm-client"
fi
if [ -x "$ROOT/target/debug/examples/jmh_probe" ]; then
    cp "$ROOT/target/debug/examples/jmh_probe" "$ROOTFS/opt/jprof/jmh-probe"
else
    echo "JMH: jmh_probe example missing; the jmh gate will report it" >&2
fi
if [ -f "$ROOT/.toolchain/jmh/jmh-bench.jar" ]; then
    mkdir -p "$ROOTFS/opt/jmh"
    cp "$ROOT/.toolchain/jmh/"*.jar "$ROOTFS/opt/jmh/"
    cp "$ROOT/.toolchain/jmh/classpath.txt" "$ROOTFS/opt/jmh/"
else
    echo "JMH: benchmark artifacts missing; run scripts/build-jmh-bench.sh" >&2
fi

cp "$ROOT/.toolchain/scratch/InlineBench.class" "$ROOTFS/work/" 2>/dev/null || true
if [ ! -f "$ROOTFS/work/InlineBench.class" ]; then
    javac -d "$ROOTFS/work" "$ROOT/bench-java/InlineBench.java"
fi
javac -d "$ROOTFS/work" "$ROOT/bench-java/IpcBench.java"
javac -d "$ROOTFS/work" "$ROOT/bench-java/FalseSharingBench.java"
javac -d "$ROOTFS/work" "$ROOT/bench-java/LockBench.java"
javac -d "$ROOTFS/work" "$ROOT/bench-java/GcBench.java"

# Native false-sharing harness for the c2c gate (no JVM startup cost, and it
# pins the two workers to distinct CPUs).
"$JPROF_CLANG" -O2 -fno-omit-frame-pointer -pthread \
    -o "$ROOTFS/opt/jprof/false-sharing-bench" \
    "$ROOT/bench-java/false_sharing_bench.c"

# Native two-thread ring used by the declarative custom-probe gate.
"$JPROF_CLANG" -O2 -g -fno-omit-frame-pointer -no-pie -pthread \
    -o "$ROOTFS/opt/jprof/custom-ring-bench" \
    "$ROOT/bench-c/custom_ring_bench.c"
cp "$ROOT/bench-c/custom-probes.json" "$ROOTFS/work/custom-probes.json"
cp "$ROOT/scripts/custom-probe-guest.sh" "$ROOTFS/work/custom-gate.sh"
chmod +x "$ROOTFS/work/custom-gate.sh"

echo "== build IoBench (Java FFM + C io_uring harness) =="
javac -d "$ROOTFS/work" "$ROOT/bench-java/IoBench.java"
"$JPROF_CLANG" -O2 -fno-omit-frame-pointer -fPIC -shared \
    -o "$ROOTFS/opt/jprof/libjprof_iobench.so" \
    "$ROOT/bench-java/io_uring_bench.c"
# Standalone binary for manual calibration inside the guest.
"$JPROF_CLANG" -O2 -fno-omit-frame-pointer \
    -o "$ROOTFS/opt/jprof/io-uring-bench" \
    "$ROOT/bench-java/io_uring_bench.c"

cat > "$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
EOF
cat > "$ROOTFS/etc/group" <<'EOF'
root:x:0:
EOF
cat > "$ROOTFS/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files dns
EOF
printf '127.0.0.1 localhost\n' > "$ROOTFS/etc/hosts"

cat > "$ROOTFS/work/gate.sh" <<'EOF'
#!/bin/sh
export JAVA_HOME=/opt/jdk
export PATH=/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-TRACEFS: $(ls /sys/kernel/tracing/events/sched/sched_switch/id 2>&1)"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

/opt/jdk/bin/java -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
    -XX:+DebugNonSafepoints -agentpath:/opt/jprof/libjprof_agent.so \
    -cp /work InlineBench 60 /tmp > /work/bench.log 2>&1 &
JPID=$!
for _ in $(seq 1 200); do
    /opt/jdk/bin/jcmd "$JPID" VM.flags >/dev/null 2>&1 && break
    sleep 0.2
done
echo "GUEST-BENCH-PID: $JPID"
sleep 8

/opt/jprof/jprof record --pid "$JPID" --duration 5 --db /work/gate.db --label vm-gate \
    > /work/record.out 2> /work/record.err
REC=$?
echo "GUEST-RECORD-EXIT: $REC"
cat /work/record.out
cat /work/record.err
SID=$(sed -n 's/^session: //p' /work/record.out | head -1)
if [ -n "$SID" ]; then
    /opt/jprof/jprof summarize --db /work/gate.db --session "$SID" \
        > /work/summary.txt 2>&1
    echo "GUEST-SUMMARIZE-EXIT: $?"
    cat /work/summary.txt
fi
kill "$JPID" 2>/dev/null
sync
poweroff -f
EOF
cat > "$ROOTFS/work/phase2-gate.sh" <<'EOF'
#!/bin/sh
export JAVA_HOME=/opt/jdk
export PATH=/opt/jdk/bin:/bin
export LD_LIBRARY_PATH=/usr/lib64
cd /work
rm -f /work/phase2.db /work/phase2.db-wal /work/phase2.db-shm
rm -f /work/daemon.log /work/bench.log /work/phase2-client.out /work/phase2-summary.txt
rm -f /work/daemon.sock
echo "GUEST-KERNEL: $(uname -r)"
echo "GUEST-CAPS: $(grep CapEff /proc/self/status)"
echo "GUEST-BTF: $(ls -l /sys/kernel/btf/vmlinux 2>&1)"
echo "GUEST-PSI: $(ls /proc/pressure 2>&1 | tr '\n' ' ')"
echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null
echo -1 > /proc/sys/kernel/perf_event_paranoid 2>/dev/null

if [ ! -x /opt/jprof/phase2-vm-client ]; then
    echo "GUEST-PHASE2-CLIENT: MISSING"
    poweroff -f
fi

/opt/jdk/bin/java -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
    -XX:+DebugNonSafepoints -agentpath:/opt/jprof/libjprof_agent.so \
    -cp /work InlineBench 120 /tmp > /work/bench.log 2>&1 &
JPID=$!
for _ in $(seq 1 300); do
    /opt/jdk/bin/jcmd "$JPID" VM.flags >/dev/null 2>&1 && break
    sleep 0.2
done
echo "GUEST-BENCH-PID: $JPID"
sleep 8

/opt/jprof/jprof daemon --socket /work/daemon.sock --db /work/phase2.db \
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

/opt/jprof/phase2-vm-client --socket /work/daemon.sock --pid "$JPID" \
    --jprof /opt/jprof/jprof --daemon-log /work/daemon.log \
    > /work/phase2-client.out 2>&1
CLIENT=$?
echo "GUEST-PHASE2-CLIENT-EXIT: $CLIENT"
cat /work/phase2-client.out

echo "GUEST-DAEMON-LOG-TAIL:"
tail -40 /work/daemon.log

SID=$(sed -n 's/^SESSION-ID: //p' /work/phase2-client.out | head -1)
if [ -n "$SID" ]; then
    /opt/jprof/jprof summarize --db /work/phase2.db --session "$SID" \
        > /work/phase2-summary.txt 2>&1
    echo "GUEST-SUMMARIZE-EXIT: $?"
    head -40 /work/phase2-summary.txt
fi

kill "$DPID" 2>/dev/null
kill "$JPID" 2>/dev/null
sync
if [ "$CLIENT" -eq 0 ]; then
    echo "GUEST-PHASE2-GATE: OK"
else
    echo "GUEST-PHASE2-GATE: FAIL"
fi
poweroff -f
EOF
chmod +x "$ROOTFS/work/phase2-gate.sh"

cp "$ROOT/scripts/phase3-guest.sh" "$ROOTFS/work/phase3-gate.sh"
chmod +x "$ROOTFS/work/phase3-gate.sh"

cp "$ROOT/scripts/multipid-guest.sh" "$ROOTFS/work/multipid-gate.sh"
chmod +x "$ROOTFS/work/multipid-gate.sh"

cp "$ROOT/scripts/c2c-guest.sh" "$ROOTFS/work/c2c-gate.sh"
chmod +x "$ROOTFS/work/c2c-gate.sh"

cp "$ROOT/scripts/phase4-guest.sh" "$ROOTFS/work/phase4-gate.sh"
chmod +x "$ROOTFS/work/phase4-gate.sh"

cp "$ROOT/scripts/jmh-demo-guest.sh" "$ROOTFS/work/jmh-demo-gate.sh"
chmod +x "$ROOTFS/work/jmh-demo-gate.sh"

cp "$ROOT/scripts/juring-guest.sh" "$ROOTFS/work/juring-gate.sh"
chmod +x "$ROOTFS/work/juring-gate.sh"

# Optional JUring staging tree for the sibling Java project.  The directory
# must contain classes/ (JUring target/classes) and bench/ (the compiled
# bench.juring.JUringFileBench classes); both are copied verbatim so the guest
# runs the real FFM io_uring benchmark, not a synthetic stand-in.
if [ -n "${JPROF_JURING_STAGE:-}" ]; then
    if [ ! -d "$JPROF_JURING_STAGE/classes" ] || [ ! -d "$JPROF_JURING_STAGE/bench" ]; then
        echo "JURING: staging directory needs classes/ and bench/: $JPROF_JURING_STAGE" >&2
        exit 1
    fi
    echo "== stage JUring from $JPROF_JURING_STAGE =="
    mkdir -p "$ROOTFS/opt/juring/classes" "$ROOTFS/opt/juring/bench"
    cp -a "$JPROF_JURING_STAGE/classes"/. "$ROOTFS/opt/juring/classes/"
    cp -a "$JPROF_JURING_STAGE/bench"/. "$ROOTFS/opt/juring/bench/"
fi

# Optional extra workload tree for out-of-tree harnesses.  The tree is copied
# verbatim under /work/blind; scripts/blind-guest.sh is staged as the gate.
if [ -n "${JPROF_BLIND_EXTRAS:-}" ]; then
    if [ ! -d "$JPROF_BLIND_EXTRAS" ]; then
        echo "BLIND: extras directory not found: $JPROF_BLIND_EXTRAS" >&2
        exit 1
    fi
    echo "== stage blind extras from $JPROF_BLIND_EXTRAS =="
    mkdir -p "$ROOTFS/work/blind"
    cp -a "$JPROF_BLIND_EXTRAS"/. "$ROOTFS/work/blind/"
    cp "$ROOT/scripts/blind-guest.sh" "$ROOTFS/work/blind-guest.sh"
    chmod +x "$ROOTFS/work/blind-guest.sh"
fi

cat > "$ROOTFS/init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null
GATE=/work/gate.sh
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        jprof.gate=phase2) GATE=/work/phase2-gate.sh ;;
        jprof.gate=phase3) GATE=/work/phase3-gate.sh ;;
        jprof.gate=multipid) GATE=/work/multipid-gate.sh ;;
        jprof.gate=c2c) GATE=/work/c2c-gate.sh ;;
        jprof.gate=phase4) GATE=/work/phase4-gate.sh ;;
        jprof.gate=jmh) GATE=/work/jmh-demo-gate.sh ;;
        jprof.gate=blind) GATE=/work/blind-guest.sh ;;
        jprof.gate=juring) GATE=/work/juring-gate.sh ;;
        jprof.gate=custom) GATE=/work/custom-gate.sh ;;
    esac
done
echo "GUEST-INIT: starting $GATE"
/bin/sh "$GATE"
EOF
chmod +x "$ROOTFS/init"

echo "== build ext4 image =="
mkdir -p "$VM"
rm -f "$IMG"
mke2fs -q -t ext4 -F -d "$ROOTFS" "$IMG" 2G
ls -lh "$IMG"
