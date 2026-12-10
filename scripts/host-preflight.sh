#!/bin/bash
# Read-only preflight for a benchmark host, before installing jprof.
#
#   bash scripts/host-preflight.sh
#
# No root, no build, no writes.  Prints the facts that decide whether a jprof
# bundle can run there: distro/glibc, kernel BTF/tracefs/tracepoints, sysctls,
# capabilities, CPU/virtualization, perf, JDK/agent prerequisites and systemd.
set -uo pipefail

say() { printf '%s\n' "$*"; }
check() { printf '%-38s %s\n' "$1:" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
file_has() { [ -e "$1" ] && printf present || printf MISSING; }

say "jprof host preflight (read-only)"
say "================================"

if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    check "distro" "${PRETTY_NAME:-unknown}"
else
    check "distro" "unknown (/etc/os-release missing)"
fi
check "kernel" "$(uname -r)"
check "arch" "$(uname -m)"
check "glibc" "$(getconf GNU_LIBC_VERSION 2>/dev/null || echo unknown)"
check "systemd" "$( [ -d /run/systemd/system ] && echo yes || echo no )"
virt=$(systemd-detect-virt 2>/dev/null || true)
check "virtualization" "${virt:-unknown}"
check "cpu" "$(awk -F: '/model name/ {gsub(/^ +/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo unknown)"
check "online cpus" "$(nproc 2>/dev/null || echo unknown)"
check "btf" "$(file_has /sys/kernel/btf/vmlinux)"
check "tracefs" "$(file_has /sys/kernel/tracing/events)"
for group in sched io_uring block syscalls; do
    if [ -d "/sys/kernel/tracing/events/$group" ]; then
        check "tracepoint group $group" "present"
    else
        check "tracepoint group $group" "MISSING"
    fi
done
for tp in sched/sched_switch sched/sched_wakeup io_uring/io_uring_submit_req \
          io_uring/io_uring_queue_async_work io_uring/io_uring_complete \
          block/block_rq_issue block/block_rq_complete \
          syscalls/sys_enter_futex syscalls/sys_exit_futex; do
    check "tracepoint $tp" "$(file_has "/sys/kernel/tracing/events/$tp")"
done
for sysctl in kernel.io_uring_disabled kernel.unprivileged_bpf_disabled \
              kernel.perf_event_paranoid kernel.kptr_restrict; do
    check "$sysctl" "$(cat "/proc/sys/${sysctl//./\/}" 2>/dev/null || echo unknown)"
done
cap_eff=$(awk '/^CapEff:/ {print $2; exit}' /proc/self/status 2>/dev/null || true)
check "CapEff" "${cap_eff:-unknown}"
if [ "$(id -u)" -eq 0 ]; then
    check "user" "root"
else
    check "user" "$(id -un) (uid $(id -u))"
fi

say ""
say "runtime libraries"
for lib in libelf.so.1 libz.so.1 libzstd.so.1 libstdc++.so.6 libgcc_s.so.1; do
    if ldconfig -p 2>/dev/null | grep -q "$lib"; then
        check "$lib" "present"
    else
        check "$lib" "MISSING"
    fi
done

say ""
say "perf / JVM"
check "perf" "$(have perf && perf --version 2>/dev/null | head -1 || echo MISSING)"
java_bin=$(command -v java 2>/dev/null || true)
java_home=${JAVA_HOME:-}
if [ -z "$java_home" ] && [ -n "$java_bin" ]; then
    java_home=$(dirname "$(dirname "$(readlink -f "$java_bin")")")
fi
check "java" "$(have java && java -version 2>&1 | head -1 || echo MISSING)"
check "JAVA_HOME" "${java_home:-unset}"
check "javac" "$( [ -n "$java_home" ] && [ -x "$java_home/bin/javac" ] && "$java_home/bin/javac" -version 2>&1 | head -1 || echo MISSING)"
check "jcmd" "$( [ -n "$java_home" ] && [ -x "$java_home/bin/jcmd" ] && echo "$java_home/bin/jcmd" || echo MISSING)"
if [ -n "$java_home" ] && [ -f "$java_home/include/jvmti.h" ]; then
    check "jvmti headers" "present"
else
    check "jvmti headers" "MISSING (needed only to build the agent)"
fi
check "git" "$(have git && git --version 2>/dev/null || echo MISSING)"
check "cargo" "$(have cargo && cargo --version 2>/dev/null || echo MISSING)"
check "cmake" "$(have cmake && cmake --version 2>/dev/null | head -1 || echo MISSING)"

say ""
say "Notes:"
say "  - Live capture still needs CAP_BPF/CAP_PERFMON/CAP_SYS_PTRACE; the"
say "    installed systemd unit grants them as ambient capabilities."
say "  - Run 'jprof doctor' after install for the real PMU/c2c/io_uring probes."
say "  - If the bundle loader reports GLIBC_2.34 not found, rebuild on this host."
