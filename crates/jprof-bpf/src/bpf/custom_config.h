/* Wire contract for declarative custom probes.
 *
 * The Rust side (`crates/jprof-bpf/src/custom.rs` and
 * `crates/jprof-common/src/custom_probe.rs`) encodes exactly this layout.
 * Keep field order, sizes and array bounds in sync.
 */
#ifndef JPROF_CUSTOM_CONFIG_H
#define JPROF_CUSTOM_CONFIG_H

#include "config.h"

#define JPROF_CUSTOM_MAX_PROBES 32
#define JPROF_CUSTOM_MAX_ARGS 8
#define JPROF_CUSTOM_MAX_FILTERS 4
#define JPROF_CUSTOM_MAX_PAIRS 16
#define JPROF_CUSTOM_HIST_BUCKETS 32
#define JPROF_CUSTOM_NO_SLOT 0xffu

enum jprof_custom_role {
    JPROF_ROLE_EVENT = 0,
    JPROF_ROLE_PAIR_START = 1,
    JPROF_ROLE_PAIR_END = 2,
};

enum jprof_custom_arg_source {
    JPROF_ARG_SOURCE_ARG = 0,
    JPROF_ARG_SOURCE_RET = 1,
};

enum jprof_custom_arg_kind {
    JPROF_ARG_U64 = 0,
    JPROF_ARG_U32 = 1,
    JPROF_ARG_U16 = 2,
    JPROF_ARG_U8 = 3,
    JPROF_ARG_I64 = 4,
    JPROF_ARG_I32 = 5,
    JPROF_ARG_I16 = 6,
    JPROF_ARG_I8 = 7,
    JPROF_ARG_PTR = 8,
    JPROF_ARG_BOOL = 9,
};

enum jprof_custom_filter_op {
    JPROF_FILTER_EQ = 0,
    JPROF_FILTER_NE = 1,
    JPROF_FILTER_LT = 2,
    JPROF_FILTER_LE = 3,
    JPROF_FILTER_GT = 4,
    JPROF_FILTER_GE = 5,
    JPROF_FILTER_MASK_EQ = 6,
    JPROF_FILTER_MASK_NE = 7,
};

enum jprof_custom_pair_scope {
    JPROF_PAIR_SCOPE_THREAD = 0,
    JPROF_PAIR_SCOPE_GLOBAL = 1,
};

struct jprof_custom_runtime {
    __u32 tid_filter_enabled;
    __u32 default_probe_id;
    __u32 default_valid;
    __u32 pad;
};

struct jprof_custom_arg {
    __u32 source;
    __u32 index;
    __u32 kind;
    __u32 tp_offset;
    __u32 tp_size;
    __u32 tp_signed;
    __u32 tp_valid;
    __u32 pad;
};

struct jprof_custom_filter {
    __u32 slot;
    __u32 op;
    __u64 value;
    __u64 mask;
};

struct jprof_custom_probe_cfg {
    __u32 active;
    __u32 role;
    __u32 pair_id;
    __u32 pair_scope;
    __u32 arg_count;
    __u32 hist_slot;
    __u32 filter_count;
    __u32 sample_period;
    __u32 capture_user_stack;
    __u32 capture_kernel_stack;
    struct jprof_custom_arg args[JPROF_CUSTOM_MAX_ARGS];
    struct jprof_custom_filter filters[JPROF_CUSTOM_MAX_FILTERS];
    __u32 pair_key_slot;
    __u32 pad2[1];
};

struct jprof_custom_probe_stats {
    __u64 seen;
    __u64 recorded;
    __u64 filtered;
    __u64 dropped;
};

struct jprof_custom_stack_key {
    __u32 probe_id;
    __u32 tgid;
    __u32 tid;
    __u32 user_stack_id;
    __u32 kernel_stack_id;
    __u32 pad;
};

struct jprof_custom_stack_val {
    __u64 count;
    __u64 last_ts_ns;
};

struct jprof_custom_hist_key {
    __u32 probe_id;
    __u32 arg_slot;
    __u32 bucket;
    __u32 pad;
};

struct jprof_custom_hist_stats {
    __u64 count;
    __u64 sum;
};

struct jprof_custom_pair_cfg {
    __u64 threshold_ns;
    __u32 scope;
    __u32 pad;
};

struct jprof_custom_pair_key {
    __u32 pair_id;
    __u32 scope_tid;
    __u64 key;
};

struct jprof_custom_pair_start {
    __u64 start_ts_ns;
    __u32 start_tid;
    __u32 start_tgid;
    __u32 start_user_stack;
    __u32 start_kern_stack;
    __u32 pad;
    __u32 pad2;
};

struct jprof_custom_pair_hist_key {
    __u32 pair_id;
    __u32 bucket;
};

struct jprof_custom_pair_stats {
    __u64 starts;
    __u64 ends;
    __u64 matched;
    __u64 orphan_ends;
    __u64 overwrites;
    __u64 dropped;
    __u64 total_ns;
    __u64 max_ns;
};

/* Per-thread slice of one latency pair.  A pair end is charged to the thread
 * that completes it; keyed scope pairs can therefore attribute work to the
 * completing thread rather than the starter. */
struct jprof_custom_pair_thread_key {
    __u32 pair_id;
    __u32 tid;
};

struct jprof_custom_pair_thread_stats {
    __u64 matched;
    __u64 total_ns;
    __u64 max_ns;
};

struct jprof_custom_outlier {
    __u64 start_ts_ns;
    __u64 end_ts_ns;
    __u64 latency_ns;
    __u64 key;
    __u32 pair_id;
    __u32 start_tid;
    __u32 start_tgid;
    __u32 end_tid;
    __u32 end_tgid;
    __u32 start_user_stack;
    __u32 start_kern_stack;
    __u32 end_user_stack;
    __u32 end_kern_stack;
    __u32 pad;
};

_Static_assert(sizeof(struct jprof_custom_probe_cfg) == 400,
               "jprof_custom_probe_cfg ABI is 400 bytes");
_Static_assert(sizeof(struct jprof_custom_outlier) == 72,
               "jprof_custom_outlier ABI is 72 bytes");
_Static_assert(sizeof(struct jprof_custom_pair_start) == 32,
               "jprof_custom_pair_start ABI is 32 bytes");
_Static_assert(sizeof(struct jprof_custom_pair_thread_key) == 8,
               "jprof_custom_pair_thread_key ABI is 8 bytes");
_Static_assert(sizeof(struct jprof_custom_pair_thread_stats) == 24,
               "jprof_custom_pair_thread_stats ABI is 24 bytes");

#endif /* JPROF_CUSTOM_CONFIG_H */
