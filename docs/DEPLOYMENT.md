# jprof deployment guide

This document covers a host installation of `jprof` with a privileged
`jprof-daemon` service and unprivileged MCP clients. It mirrors what
`scripts/install-systemd.sh` and `packaging/` actually install.

For a short user quickstart see [USAGE.md](USAGE.md); for setup and the feature overview see [README.md](../README.md); for the
full development reference see [REFERENCE.md](../REFERENCE.md).  To install on a separate benchmark
host and drive it from this workstation over SSH, see [REMOTE.md](REMOTE.md).

## What gets installed

| Path | Purpose |
|---|---|
| `/usr/local/bin/jprof` | CLI, daemon, and MCP stdio server |
| `/usr/local/lib/jprof/libjprof_agent.so` | JVMTI agent loaded by target JVMs |
| `/etc/systemd/system/jprof-daemon.service` | the daemon unit |
| `/usr/lib/sysusers.d/jprof.conf` | `jprof` system user/group |
| `/usr/lib/tmpfiles.d/jprof.conf` | `/run/jprof`, `/var/lib/jprof` |
| `/run/jprof/daemon.sock` | Unix socket, `jprof:jprof`, mode `0660` |
| `/var/lib/jprof/sessions.db` | SQLite session store (WAL) |

The `jprof` user is a system account with no login shell. The daemon does not
run as root: it keeps exactly `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_PTRACE`
through systemd `AmbientCapabilities`.

## 1. Prerequisites

- Linux kernel with BTF (`/sys/kernel/btf/vmlinux`) and tracefs.
- BPF support (`CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`) and
  `CAP_BPF`/`CAP_PERFMON` (kernel 5.8+; older kernels use `CAP_SYS_ADMIN`).
- A JDK (not a JRE) if you want to build the JVMTI agent or use JFR:
  `java`, `javac`, `jcmd`, and `$JAVA_HOME/include/jvmti.h`.
- `perf` only for the optional `perf c2c` cache-line path.
- A writable state directory; systemd creates `/var/lib/jprof`.

Run the built-in readiness check before changing anything:

```sh
jprof doctor
jprof doctor --json            # one-line machine output
jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db
jprof doctor --agent /usr/local/lib/jprof/libjprof_agent.so
```

`doctor` reports kernel/BTF/tracefs, required tracepoints, sysctls, effective
capabilities (from `/proc/self/status:CapEff`), root flag, CPU vendor and
virtualization, a real PMU probe, the existing `perf c2c` probe with its
reason, JVM/JVMTI/agent checks, a real `io_uring_setup`+`close` syscall probe,
and socket/database path writability. Exit code is `0` for PASS/WARN and `1`
for FAIL. `--json` is a single JSON object on stdout.

## 2. Capabilities vs root

`jprof` needs three capabilities for live capture:

| Capability | Used for |
|---|---|
| `CAP_BPF` | `BPF_PROG_LOAD`, maps, attaching BPF programs |
| `CAP_PERFMON` | `perf_event_open` CPU samples and hardware counters |
| `CAP_SYS_PTRACE` | reading target `/proc/<pid>` maps/stacks and JVMTI logs |

`CAP_SYS_ADMIN` is **not required** on kernels >= 5.8 when `CAP_BPF` and
`CAP_PERFMON` are present. `doctor` reports its absence as an optional note,
not a failure. On old kernels (or if `kernel.unprivileged_bpf_disabled` and
LSM policy force it), `CAP_SYS_ADMIN` may be needed; the unit's
`CapabilityBoundingSet` intentionally does not include it.

### systemd ambient capabilities (recommended)

The shipped unit starts as the unprivileged `jprof` user and keeps the three
capabilities across `execve`:

```ini
User=jprof
Group=jprof
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_PTRACE
NoNewPrivileges=yes
```

Verify the running process rather than trusting the unit file:

```sh
systemctl show jprof-daemon.service -p AmbientCapabilities -p CapabilityBoundingSet
pid=$(systemctl show -p MainPID --value jprof-daemon.service)
grep '^CapEff:' "/proc/$pid/status"
getpcaps "$pid" 2>/dev/null || true
```

### File capabilities (manual, non-systemd)

If you run the daemon from a terminal, you can grant the same capabilities to
the binary:

```sh
sudo setcap cap_bpf,cap_perfmon,cap_sys_ptrace+ep /usr/local/bin/jprof
getcap /usr/local/bin/jprof
```

Caveats:

- File capabilities are lost on every rebuild/copy; re-run `setcap` after an
  upgrade, or prefer the systemd unit.
- A process that has `NoNewPrivileges=1` cannot gain file capabilities.
- Do not use `sudo` as a permanent deployment strategy for an MCP-facing
  daemon: it runs the whole process as root and makes the socket/database
  root-owned.
- Root still works for a quick manual run, but then create the socket and DB
  in a directory owned by the client user or pass `--socket-group`.

## 3. Install with systemd

```sh
sudo scripts/install-systemd.sh
```

The script builds the release CLI and the JVMTI agent if needed, installs
files, creates the `jprof` user/group and directories, enables the service,
and starts it. Useful flags:

```sh
sudo scripts/install-systemd.sh --no-build       # use existing artifacts
sudo scripts/install-systemd.sh --no-start       # install only
sudo scripts/install-systemd.sh --add-user alice # also join alice to jprof
sudo scripts/install-systemd.sh --prefix /opt/jprof
```

The service uses the fixed runtime paths `/run/jprof` and `/var/lib/jprof`
regardless of the install prefix.

Check it:

```sh
systemctl status jprof-daemon.service
journalctl -u jprof-daemon.service -n 50 --no-pager
stat -c '%A %U:%G %n' /run/jprof/daemon.sock
```

Expected socket owner/mode: `jprof:jprof`, `srw-rw----` (`0660`).

## 4. Socket permissions and unprivileged MCP clients

The daemon creates `/run/jprof/daemon.sock` with `--socket-mode` (default
`0660`) and optionally `--socket-group`. The systemd unit passes both:

```ini
ExecStart=/usr/local/bin/jprof daemon \
    --socket /run/jprof/daemon.sock \
    --db /var/lib/jprof/sessions.db \
    --socket-group jprof \
    --socket-mode 0660
```

The MCP server needs **no capabilities**; it only needs read/write access to
the socket. Add the human user to the `jprof` group:

```sh
sudo usermod -aG jprof alice
# alice must log out/in, or use: newgrp jprof
id alice
```

Then test as that user:

```sh
jprof mcp --socket /run/jprof/daemon.sock
# stdin: {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
# stdin: {"jsonrpc":"2.0","id":2,"method":"tools/list"}
```

MCP client configuration:

```json
{
  "command": "/usr/local/bin/jprof",
  "args": ["mcp", "--socket", "/run/jprof/daemon.sock"]
}
```

Notes:

- Directory `/run/jprof` is `0750 jprof:jprof`; the group needs execute
  permission to reach the socket.
- `--socket-mode 0600` makes the daemon private to its own user.
- `--socket-group` performs a `chown(2)`; the daemon process needs
  `CAP_CHOWN` or root to change to a group it does not belong to. The systemd
  unit runs as `jprof:jprof`, so `--socket-group jprof` is a no-op chown and
  works without extra capabilities.
- The database `/var/lib/jprof/sessions.db` is written only by the daemon.
  MCP clients do **not** need direct database access; give them the socket,
  not the DB.
- `systemd-tmpfiles` and `RuntimeDirectory=` recreate `/run/jprof` after a
  reboot.

## 5. Hardening notes (BPF/JVMTI/JFR compatible)

The unit deliberately uses conservative hardening:

| Setting | Why |
|---|---|
| `ProtectSystem=full` | `/usr`, `/boot`, `/etc` read-only; **`/tmp` stays writable** |
| `PrivateTmp=no` | the JVMTI agent writes `/tmp/jprof-<pid>.jitbin`, which the daemon must read from the host `/tmp` |
| `ProtectHome=read-only` | read-only access if a target/agent lives under `/home`; do not set `yes` if you need to read home directories |
| `ProtectKernelTunables=yes` | `/proc/sys` and `/sys` read-only; tracepoint IDs are only read, not written |
| `PrivateDevices=no` | no device isolation assumptions around perf/BPF |
| no `SystemCallFilter` | `bpf(2)`, `perf_event_open(2)`, `io_uring_setup(2)` and JVM attach would otherwise need a large allowlist |
| no `MemoryDenyWriteExecute` | libbpf/JVM paths are easier to keep working without W^X enforcement |

Do not add `PrivateTmp=yes`, `ProtectHome=yes`, `MemoryDenyWriteExecute=yes`,
or a restrictive `SystemCallFilter` unless you have re-run the Phase 4 VM gate
and the bare-metal smoke test afterwards. In particular, `PrivateTmp=yes`
silently breaks JVMTI inline symbolization because the daemon cannot see the
target's `/tmp/jprof-<pid>.jitbin`.

`LimitMEMLOCK=infinity` covers BPF map memory accounting on older kernels;
`LimitNOFILE=65536` covers per-thread PMU/JFR descriptors.

## 6. SELinux and AppArmor

### SELinux (Fedora/RHEL)

Most systems run locally built daemons in `unconfined_service_t`, where BPF and
perf are allowed. If the host enforces a confined domain, collect the denial
and generate a local policy instead of disabling SELinux:

```sh
getenforce
sudo ausearch -m avc -ts recent
sudo audit2allow -a -M jprof-local
sudo semodule -i jprof-local.pp
```

Typical permissions needed by a confined domain are `bpf` (map/prog/attach),
`perf_event` (open/read/write/ioctl), `ptrace` (read), `process:signal` (jcmd),
`unix_stream_socket` connect/bind, and `dir`/`file` access to `/run/jprof`,
`/var/lib/jprof`, `/tmp/jprof-*.jitbin`, `/proc/<pid>`, and
`/sys/kernel/tracing`. Audit the exact denials on your policy version; do not
copy a policy from another distribution blindly. `setenforce 0` is a
diagnostic, not a deployment.

### AppArmor (Ubuntu/Debian/SUSE)

If `jprof` runs unconfined, no profile is required. For a confined profile,
the minimum capabilities and paths are:

```text
/usr/local/bin/jprof {
  capability bpf,
  capability perfmon,
  capability sys_ptrace,
  capability sys_admin,          # only for pre-5.8 kernels
  capability dac_read_search,
  network unix stream,
  ptrace (read) peer=unconfined,
  /proc/[0-9]*/** r,
  /sys/kernel/tracing/** r,
  /sys/kernel/btf/vmlinux r,
  /tmp/jprof-*.jitbin r,
  /tmp/jprof-jfr-*/** rw,
  /run/jprof/** rw,
  /var/lib/jprof/** rwk,
  /usr/local/lib/jprof/** rm,
}
```

`ptrace (read)` must be allowed for the target domain (or the target must be
unconfined); otherwise `/proc/<pid>/maps` and stack reads fail with `EACCES`.
Reload with `sudo apparmor_parser -r /etc/apparmor.d/usr.local.bin.jprof` and
check `dmesg | grep -i apparmor`.

## 7. Upgrade

```sh
cd /path/to/ProfilerMcp
git pull
sudo scripts/install-systemd.sh          # rebuilds, reinstalls, restarts
sudo scripts/install-systemd.sh --add-user "$USER"
```

The SQLite schema is additive (`CREATE TABLE IF NOT EXISTS` plus column
upgrades on open), so an existing `/var/lib/jprof/sessions.db` is upgraded in
place. Back up the database and its WAL files first if the data matters:

```sh
sudo systemctl stop jprof-daemon.service
sudo cp -a /var/lib/jprof/sessions.db* /var/backups/jprof-$(date +%F)/
sudo systemctl start jprof-daemon.service
```

After upgrading, re-run:

```sh
jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db
bash scripts/baremetal-check.sh
```

## 8. Uninstall

```sh
sudo scripts/install-systemd.sh --uninstall          # keeps /var/lib/jprof
sudo scripts/install-systemd.sh --uninstall --purge  # deletes sessions + user
```

Manual equivalent:

```sh
sudo systemctl disable --now jprof-daemon.service
sudo rm -f /etc/systemd/system/jprof-daemon.service \
           /usr/lib/sysusers.d/jprof.conf \
           /usr/lib/tmpfiles.d/jprof.conf \
           /usr/local/bin/jprof \
           /usr/local/lib/jprof/libjprof_agent.so
sudo systemctl daemon-reload
sudo rm -rf /run/jprof
# only when you really want to delete the sessions:
# sudo rm -rf /var/lib/jprof
# sudo userdel jprof; sudo groupdel jprof
```

## 9. Bare-metal checklist

Run these in order on the target host and keep the outputs with the validation
report.

1. **Kernel and BTF**
   ```sh
   uname -r
   test -r /sys/kernel/btf/vmlinux && echo BTF-ok
   grep ' /sys/kernel/tracing ' /proc/mounts || mount -t tracefs tracefs /sys/kernel/tracing
   ```
   Expected: kernel 5.8+ (6.x recommended), BTF present, tracefs mounted.

2. **Sysctls**
   ```sh
   sysctl kernel.io_uring_disabled kernel.unprivileged_bpf_disabled kernel.perf_event_paranoid
   ```
   Expected: `io_uring_disabled=0`, `unprivileged_bpf_disabled=2` is fine for a
   daemon with `CAP_BPF`, `perf_event_paranoid=-1` (or `CAP_PERFMON`).

3. **Capabilities of the service**
   ```sh
   sudo systemctl show jprof-daemon.service -p AmbientCapabilities -p CapabilityBoundingSet
   pid=$(systemctl show -p MainPID --value jprof-daemon.service)
   grep '^CapEff:' "/proc/$pid/status"
   ```
   Expected: `CAP_BPF CAP_PERFMON CAP_SYS_PTRACE`; `CapEff` non-zero.

4. **Doctor**
   ```sh
   jprof doctor --socket /run/jprof/daemon.sock --db /var/lib/jprof/sessions.db \
       --agent /usr/local/lib/jprof/libjprof_agent.so
   jprof doctor --json ... > doctor.json
   ```
   Expected: no FAIL. WARN for PMU/c2c on hosts without those mechanisms is
   acceptable and carried into the smoke report.

5. **Socket and MCP as a non-root user**
   ```sh
   stat -c '%A %U:%G %n' /run/jprof/daemon.sock
   id
   printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
                 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
     | jprof mcp --socket /run/jprof/daemon.sock | head
   ```
   Expected: `srw-rw---- jprof:jprof`, user is in the `jprof` group, and the
   response lists 23 tools.

6. **Target JVM flags**
   ```sh
   java -XX:+PreserveFramePointer -XX:+UnlockDiagnosticVMOptions \
        -XX:+DebugNonSafepoints \
        -agentpath:/usr/local/lib/jprof/libjprof_agent.so \
        -cp ... YourMain
   ```
   The agent writes `/tmp/jprof-<pid>.jitbin`; the daemon must be able to read
   it (do not enable `PrivateTmp`).

7. **PMU / c2c expectations**
   - PMU available: record prints real `cycles`/`instructions`/IPC.  A
     partially supported PMU keeps the working counters and stores `NULL` only
     for the missing one (for example AMD exposes no per-thread
     `LLC-load-misses`; `l3_misses` is CCX-wide).  If the essential counters
     fail, the report must say `available=false` with a concrete reason and
     `ipc=null`.
   - c2c available: a bounded `jprof c2c` produces real HITM rows; otherwise
     `available=false` with the exact `perf c2c` reason. Never interpret null
     as zero.

8. **End-to-end smoke**
   ```sh
   bash scripts/baremetal-check.sh
   cat baremetal-report/baremetal-summary.txt
   ```
   Send back `baremetal-report/` (at minimum `baremetal-summary.json`,
   `baremetal-summary.txt`, `doctor.json`, `capture.log`, `capture.err`,
   `c2c.json`). The last line is `BAREMETAL: PASS|WARN|FAIL`.

   Verified host result (Fedora 45, kernel 7.3.6, AMD Ryzen 3 4300U, file
   capabilities instead of root): `BAREMETAL: PASS`, doctor 21 pass/1 warn,
   23 MCP tools, real `ipc=1.789`, `ibs_op//` c2c with 2 hotspots, JFR 167
   execution samples, `dropped_events=0`.  The only warning is `llc_misses`
   being NULL because AMD does not expose per-thread `LLC-load-misses`;
   `l3_misses` is CCX-wide and cannot be attributed to one PID.

9. **Optional cache-line run**
   ```sh
   JPROF_C2C_REQUIRE_HITM=1 bash scripts/c2c-vm-gate.sh
   ```

10. **Keep evidence**
    Preserve the report directory from step 8. It contains the real session id,
    PMU/c2c reasons, dropped event count, top stacks, and the exact failure text
    if any stage failed.

## 10. Troubleshooting

| Symptom | Check |
|---|---|
| `BPF_PROG_LOAD: EPERM` | `CapEff` of the daemon, `kernel.unprivileged_bpf_disabled`, SELinux/AppArmor |
| `perf_event_open: ...` | `perf_event_paranoid`, `CAP_PERFMON`, PMU availability in `doctor` |
| `no PMU supports the memory events` | `perf c2c` unsupported on this CPU/VM; use `doctor` reason |
| `Permission denied` on the socket | client not in `jprof`, directory mode `0750`, socket mode `0660` |
| daemon cannot find `jitbin` | target not launched with `-agentpath`, or `PrivateTmp=yes` |
| `jcmd` not found | install a JDK, set `JAVA_HOME`/`JPROF_JCMD` |
| JFR unavailable | `jcmd`/`jfr` missing or target JVM attach blocked |
| `jprof doctor` FAIL for `/var/lib/jprof` | run as root or grant the doctor user write access; it checks the caller's euid |
