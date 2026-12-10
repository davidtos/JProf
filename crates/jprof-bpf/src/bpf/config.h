/* Shared BPF runtime configuration map value (key 0 of `jprof_config`).
 *
 * This struct is the contract between the Rust daemon and the eBPF programs:
 * the daemon writes it with a single BPF_MAP_UPDATE_ELEM on the config array,
 * programs read it with bpf_map_lookup_elem() before filtering events.
 *
 * The target process set itself lives in the `target_tgids` hash map (u32 tgid
 * -> u8, at most JPROF_MAX_TARGET_TGIDS entries); `target_count` is the number
 * of live entries so a program can reject everything cheaply when no target
 * has been configured.  There is deliberately no single `target_tgid` field
 * anymore: one capture window can record both sides of an IPC channel.
 *
 * Keep the field order in sync with `ProbeConfig::bpf_config_value()` in
 * `collector.rs`.  All fields are 32-bit so the struct has no implicit
 * padding.
 */
#ifndef JPROF_BPF_CONFIG_H
#define JPROF_BPF_CONFIG_H

#define JPROF_MAX_TARGET_TGIDS 16

struct jprof_config {
    /* Number of entries currently present in `target_tgids` (0 = none). */
    __u32 target_count;
    /* 1 = only sample threads whose tid is present in the tid filter map. */
    __u32 tid_filter_enabled;
    /* 0 = sched_switch off-CPU tracking and handoff measurement are idle. */
    __u32 enable_offcpu;
    /* 0 = io_uring tracepoints are attached but every uring program is idle. */
    __u32 enable_uring;
    /* 0 = block tracepoints are attached but every block program is idle. */
    __u32 enable_block_io;
    /* Ring-buffer outlier threshold for io_uring completions (microseconds). */
    __u32 uring_min_latency_us;
    /* 1 = futex wait entry/exit tracepoints are attached and active. */
    __u32 enable_futex;
};

_Static_assert(sizeof(struct jprof_config) == 28, "jprof_config ABI is 28 bytes");

#endif /* JPROF_BPF_CONFIG_H */
