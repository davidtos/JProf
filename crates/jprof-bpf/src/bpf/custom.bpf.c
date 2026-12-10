/* Generic declarative probes.
 *
 * One fixed program per attachment kind is attached to every configured
 * symbol/tracepoint.  The BPF cookie carries the probe id, so the program reads
 * a per-probe configuration from `custom_probe_configs` instead of compiling
 * new code at runtime.
 *
 * Supported kinds:
 *   - uprobe / uretprobe        SEC("uprobe")        pt_regs context
 *   - kprobe / kretprobe        SEC("kprobe")        pt_regs context
 *   - tracepoint                SEC("tracepoint")    typed format offsets
 *   - raw_tracepoint            SEC("raw_tracepoint") args[] context
 *   - usdt                      SEC("usdt")          libbpf USDT specs
 *
 * Aggregation is in-kernel: count/stack rows, one log2 argument histogram per
 * probe, and per-pair latency histogram/counters.  Individual records cross the
 * ring buffer only for latency-gated pair outliers.  Every map-full or
 * ring-buffer failure increments `custom_dropped_events`.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/usdt.bpf.h>

#include "custom_config.h"

#define JPROF_CUSTOM_NO_STACK 0xffffffffu
#define JPROF_CUSTOM_NO_SLOT 0xffu

enum jprof_custom_program_kind {
    JPROF_PK_KPROBE = 0,
    JPROF_PK_UPROBE = 1,
    JPROF_PK_TRACEPOINT = 2,
    JPROF_PK_RAW_TRACEPOINT = 3,
    JPROF_PK_USDT = 4,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct jprof_custom_runtime);
} custom_runtime SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, JPROF_MAX_TARGET_TGIDS);
    __type(key, __u32);
    __type(value, __u8);
} target_tgids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
} tid_filter SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_CUSTOM_MAX_PROBES);
    __type(key, __u32);
    __type(value, struct jprof_custom_probe_cfg);
} custom_probe_configs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_CUSTOM_MAX_PROBES);
    __type(key, __u32);
    __type(value, struct jprof_custom_probe_stats);
} custom_probe_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 32768);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, 127 * sizeof(__u64));
} custom_stacks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct jprof_custom_stack_key);
    __type(value, struct jprof_custom_stack_val);
} custom_probe_stacks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct jprof_custom_hist_key);
    __type(value, __u64);
} custom_probe_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_CUSTOM_MAX_PROBES);
    __type(key, __u32);
    __type(value, struct jprof_custom_hist_stats);
} custom_probe_hist_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_CUSTOM_MAX_PAIRS);
    __type(key, __u32);
    __type(value, struct jprof_custom_pair_cfg);
} custom_pair_configs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct jprof_custom_pair_key);
    __type(value, struct jprof_custom_pair_start);
} custom_pair_starts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct jprof_custom_pair_hist_key);
    __type(value, __u64);
} custom_pair_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_CUSTOM_MAX_PAIRS);
    __type(key, __u32);
    __type(value, struct jprof_custom_pair_stats);
} custom_pair_stats SEC(".maps");

/* Bounded per-(pair, thread) slice used for producer/consumer attribution.
 * 8192 entries cover 16 syscall presets across ~500 threads; a full map drops
 * new (pair, tid) combinations and bumps custom_pair_thread_dropped instead of
 * silently reusing another thread's counters. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct jprof_custom_pair_thread_key);
    __type(value, struct jprof_custom_pair_thread_stats);
} custom_pair_thread_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} custom_pair_thread_dropped SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} custom_dropped_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} custom_stack_failures SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 23); /* 8 MiB */
} custom_outliers SEC(".maps");

static __always_inline void custom_bump_dropped(void)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&custom_dropped_events, &key);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline void custom_bump_stack_failure(__u32 which)
{
    __u64 *value = bpf_map_lookup_elem(&custom_stack_failures, &which);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline int custom_current_is_target(void)
{
    struct jprof_custom_runtime *rt;
    __u32 zero = 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    if (!bpf_map_lookup_elem(&target_tgids, &tgid))
        return 0;
    rt = bpf_map_lookup_elem(&custom_runtime, &zero);
    if (rt && rt->tid_filter_enabled && !bpf_map_lookup_elem(&tid_filter, &tid))
        return 0;
    return 1;
}

static __always_inline __u32 custom_bucket(__u64 value)
{
    __u32 bucket = 0;

    if (value <= 1)
        return 0;
#pragma unroll
    for (int i = 0; i < JPROF_CUSTOM_HIST_BUCKETS; i++) {
        if (value > 1) {
            value >>= 1;
            bucket++;
        }
    }
    return bucket >= JPROF_CUSTOM_HIST_BUCKETS ? JPROF_CUSTOM_HIST_BUCKETS - 1
                                               : bucket;
}

static __always_inline __u64 custom_apply_kind(__u64 value, __u32 kind)
{
    __u32 width;
    int signed_value = 0;
    __u64 mask;
    __u64 sign;

    switch (kind) {
    case JPROF_ARG_U32:
        width = 4;
        break;
    case JPROF_ARG_U16:
        width = 2;
        break;
    case JPROF_ARG_U8:
    case JPROF_ARG_BOOL:
        width = 1;
        break;
    case JPROF_ARG_I64:
        width = 8;
        signed_value = 1;
        break;
    case JPROF_ARG_I32:
        width = 4;
        signed_value = 1;
        break;
    case JPROF_ARG_I16:
        width = 2;
        signed_value = 1;
        break;
    case JPROF_ARG_I8:
        width = 1;
        signed_value = 1;
        break;
    case JPROF_ARG_PTR:
    case JPROF_ARG_U64:
    default:
        width = 8;
        break;
    }
    if (width == 8)
        return value;
    mask = (1ULL << (width * 8)) - 1;
    value &= mask;
    sign = 1ULL << (width * 8 - 1);
    if (signed_value && (value & sign))
        value |= ~mask;
    return value;
}

static __always_inline __u64 custom_read_reg(struct pt_regs *ctx,
                                             struct jprof_custom_arg *arg)
{
    __u64 value = 0;

    if (arg->source == JPROF_ARG_SOURCE_RET)
        return custom_apply_kind((__u64)PT_REGS_RC(ctx), arg->kind);
    switch (arg->index) {
    case 0:
        value = PT_REGS_PARM1(ctx);
        break;
    case 1:
        value = PT_REGS_PARM2(ctx);
        break;
    case 2:
        value = PT_REGS_PARM3(ctx);
        break;
    case 3:
        value = PT_REGS_PARM4(ctx);
        break;
    case 4:
        value = PT_REGS_PARM5(ctx);
        break;
    case 5:
        value = PT_REGS_PARM6(ctx);
        break;
    default:
        return 0;
    }
    return custom_apply_kind(value, arg->kind);
}

static __always_inline __u64 custom_read_tracepoint(void *ctx,
                                                    struct jprof_custom_arg *arg)
{
    __u64 value = 0;
    void *ptr;

    if (!arg->tp_valid || !arg->tp_size)
        return 0;
    ptr = (void *)((char *)ctx + arg->tp_offset);
    if (arg->tp_size == 1) {
        __u8 v = 0;
        bpf_probe_read_kernel(&v, sizeof(v), ptr);
        value = v;
    } else if (arg->tp_size == 2) {
        __u16 v = 0;
        bpf_probe_read_kernel(&v, sizeof(v), ptr);
        value = v;
    } else if (arg->tp_size == 4) {
        __u32 v = 0;
        bpf_probe_read_kernel(&v, sizeof(v), ptr);
        value = v;
    } else {
        __u64 v = 0;
        bpf_probe_read_kernel(&v, sizeof(v), ptr);
        value = v;
    }
    return custom_apply_kind(value, arg->kind);
}

static __always_inline __u64 custom_read_raw_tracepoint(void *ctx,
                                                        struct jprof_custom_arg *arg)
{
    struct bpf_raw_tracepoint_args *args = ctx;
    __u64 value = 0;

    switch (arg->index) {
    case 0:
        value = args->args[0];
        break;
    case 1:
        value = args->args[1];
        break;
    case 2:
        value = args->args[2];
        break;
    case 3:
        value = args->args[3];
        break;
    case 4:
        value = args->args[4];
        break;
    case 5:
        value = args->args[5];
        break;
    case 6:
        value = args->args[6];
        break;
    case 7:
        value = args->args[7];
        break;
    default:
        return 0;
    }
    return custom_apply_kind(value, arg->kind);
}

static __always_inline __u64 custom_read_usdt(void *ctx,
                                              struct jprof_custom_arg *arg)
{
    long value = 0;

    if (bpf_usdt_arg((struct pt_regs *)ctx, arg->index, &value) != 0)
        return 0;
    return custom_apply_kind((__u64)value, arg->kind);
}

static __always_inline __u64 custom_read_arg(void *ctx, __u32 program_kind,
                                             struct jprof_custom_arg *arg)
{
    switch (program_kind) {
    case JPROF_PK_TRACEPOINT:
        return custom_read_tracepoint(ctx, arg);
    case JPROF_PK_RAW_TRACEPOINT:
        return custom_read_raw_tracepoint(ctx, arg);
    case JPROF_PK_USDT:
        return custom_read_usdt(ctx, arg);
    case JPROF_PK_UPROBE:
    case JPROF_PK_KPROBE:
    default:
        return custom_read_reg((struct pt_regs *)ctx, arg);
    }
}

static __always_inline int custom_filter_match(struct jprof_custom_filter *filter,
                                               __u64 left)
{
    __u64 right = filter->value;

    switch (filter->op) {
    case JPROF_FILTER_EQ:
        return left == right;
    case JPROF_FILTER_NE:
        return left != right;
    case JPROF_FILTER_LT:
        return left < right;
    case JPROF_FILTER_LE:
        return left <= right;
    case JPROF_FILTER_GT:
        return left > right;
    case JPROF_FILTER_GE:
        return left >= right;
    case JPROF_FILTER_MASK_EQ:
        return (left & filter->mask) == (right & filter->mask);
    case JPROF_FILTER_MASK_NE:
        return (left & filter->mask) != (right & filter->mask);
    default:
        return 0;
    }
}

static __always_inline void custom_capture_stacks(void *ctx,
                                                  struct jprof_custom_probe_cfg *cfg,
                                                  __u32 *user_stack,
                                                  __u32 *kern_stack)
{
    *user_stack = JPROF_CUSTOM_NO_STACK;
    *kern_stack = JPROF_CUSTOM_NO_STACK;
    if (cfg->capture_user_stack) {
        long id = bpf_get_stackid(ctx, &custom_stacks, BPF_F_USER_STACK);
        if (id < 0)
            custom_bump_stack_failure(0);
        else
            *user_stack = (__u32)id;
    }
    if (cfg->capture_kernel_stack) {
        long id = bpf_get_stackid(ctx, &custom_stacks, 0);
        if (id < 0)
            custom_bump_stack_failure(1);
        else
            *kern_stack = (__u32)id;
    }
}

static __always_inline void custom_record_stack(__u32 probe_id, __u32 tgid,
                                                __u32 tid, __u32 user_stack,
                                                __u32 kern_stack, __u64 now)
{
    struct jprof_custom_stack_key key = {
        .probe_id = probe_id,
        .tgid = tgid,
        .tid = tid,
        .user_stack_id = user_stack,
        .kernel_stack_id = kern_stack,
    };
    struct jprof_custom_stack_val *value =
        bpf_map_lookup_elem(&custom_probe_stacks, &key);

    if (value) {
        __sync_fetch_and_add(&value->count, 1);
        value->last_ts_ns = now;
        return;
    }
    struct jprof_custom_stack_val initial = {
        .count = 1,
        .last_ts_ns = now,
    };
    if (bpf_map_update_elem(&custom_probe_stacks, &key, &initial,
                            BPF_NOEXIST) < 0) {
        value = bpf_map_lookup_elem(&custom_probe_stacks, &key);
        if (value) {
            __sync_fetch_and_add(&value->count, 1);
            value->last_ts_ns = now;
        } else {
            custom_bump_dropped();
        }
    }
}

static __always_inline void custom_record_hist(__u32 probe_id,
                                               struct jprof_custom_probe_cfg *cfg,
                                               __u64 *args)
{
    struct jprof_custom_hist_key key = {
        .probe_id = probe_id,
        .arg_slot = cfg->hist_slot,
    };
    __u32 zero = 0;
    struct jprof_custom_hist_stats *stats;
    __u64 value;

    if (cfg->hist_slot == JPROF_CUSTOM_NO_SLOT ||
        cfg->hist_slot >= JPROF_CUSTOM_MAX_ARGS ||
        cfg->hist_slot >= cfg->arg_count)
        return;
    value = args[cfg->hist_slot];
    key.bucket = custom_bucket(value);
    __u64 *count = bpf_map_lookup_elem(&custom_probe_hist, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 one = 1;
        if (bpf_map_update_elem(&custom_probe_hist, &key, &one,
                                BPF_NOEXIST) < 0)
            custom_bump_dropped();
    }
    stats = bpf_map_lookup_elem(&custom_probe_hist_stats, &probe_id);
    if (stats) {
        __sync_fetch_and_add(&stats->count, 1);
        __sync_fetch_and_add(&stats->sum, value);
    }
    (void)zero;
}

static __always_inline void custom_pair_key(struct jprof_custom_probe_cfg *cfg,
                                            __u64 *args, __u32 tid,
                                            struct jprof_custom_pair_key *key)
{
    key->pair_id = cfg->pair_id;
    key->scope_tid = 0;
    key->key = 0;
    if (cfg->pair_scope == JPROF_PAIR_SCOPE_THREAD) {
        key->scope_tid = tid;
        return;
    }
    if (cfg->pair_key_slot < JPROF_CUSTOM_MAX_ARGS)
        key->key = args[cfg->pair_key_slot];
}

static __always_inline void custom_record_pair_start(
    struct jprof_custom_probe_cfg *cfg, struct jprof_custom_pair_key *key,
    __u32 tid, __u32 tgid, __u32 user_stack, __u32 kern_stack, __u64 now)
{
    __u32 index = cfg->pair_id;
    struct jprof_custom_pair_stats *pstats =
        bpf_map_lookup_elem(&custom_pair_stats, &index);
    struct jprof_custom_pair_start start = {
        .start_ts_ns = now,
        .start_tid = tid,
        .start_tgid = tgid,
        .start_user_stack = user_stack,
        .start_kern_stack = kern_stack,
    };

    if (pstats)
        __sync_fetch_and_add(&pstats->starts, 1);
    if (bpf_map_update_elem(&custom_pair_starts, key, &start, BPF_NOEXIST) < 0) {
        if (pstats)
            __sync_fetch_and_add(&pstats->overwrites, 1);
        if (bpf_map_update_elem(&custom_pair_starts, key, &start, BPF_ANY) < 0) {
            if (pstats)
                __sync_fetch_and_add(&pstats->dropped, 1);
            custom_bump_dropped();
        }
    }
}

static __always_inline void custom_record_pair_thread(__u32 pair_id, __u32 tid,
                                                      __u64 latency)
{
    struct jprof_custom_pair_thread_key key = {};
    key.pair_id = pair_id;
    key.tid = tid;
    struct jprof_custom_pair_thread_stats *stats =
        bpf_map_lookup_elem(&custom_pair_thread_stats, &key);
    if (stats) {
        __sync_fetch_and_add(&stats->matched, 1);
        __sync_fetch_and_add(&stats->total_ns, latency);
        if (latency > stats->max_ns)
            stats->max_ns = latency;
        return;
    }
    struct jprof_custom_pair_thread_stats init = {};
    init.matched = 1;
    init.total_ns = latency;
    init.max_ns = latency;
    if (bpf_map_update_elem(&custom_pair_thread_stats, &key, &init,
                            BPF_NOEXIST) < 0) {
        /* Another CPU may have inserted the first sample between the lookup
         * and the update; retry the accumulation before calling it dropped. */
        stats = bpf_map_lookup_elem(&custom_pair_thread_stats, &key);
        if (stats) {
            __sync_fetch_and_add(&stats->matched, 1);
            __sync_fetch_and_add(&stats->total_ns, latency);
            if (latency > stats->max_ns)
                stats->max_ns = latency;
            return;
        }
        __u32 zero = 0;
        __u64 *dropped =
            bpf_map_lookup_elem(&custom_pair_thread_dropped, &zero);
        if (dropped)
            __sync_fetch_and_add(dropped, 1);
    }
}

static __always_inline void custom_record_pair_end(
    void *ctx, struct jprof_custom_probe_cfg *cfg,
    struct jprof_custom_pair_key *key, __u32 tid, __u32 tgid,
    __u32 user_stack, __u32 kern_stack, __u64 now)
{
    __u32 index = cfg->pair_id;
    struct jprof_custom_pair_stats *pstats =
        bpf_map_lookup_elem(&custom_pair_stats, &index);
    struct jprof_custom_pair_start *start =
        bpf_map_lookup_elem(&custom_pair_starts, key);
    __u64 latency;
    struct jprof_custom_pair_cfg *pcfg;
    __u32 pair_zero = index;

    if (pstats)
        __sync_fetch_and_add(&pstats->ends, 1);
    if (!start) {
        if (pstats)
            __sync_fetch_and_add(&pstats->orphan_ends, 1);
        return;
    }
    /* Copy through the helper rather than dereferencing a map value directly:
     * map values are valid, but this keeps a verifier/JIT register bug from
     * turning a bad pointer into a kernel page fault. */
    struct jprof_custom_pair_start start_copy = {};
    if (bpf_probe_read_kernel(&start_copy, sizeof(start_copy), start) != 0) {
        bpf_map_delete_elem(&custom_pair_starts, key);
        if (pstats)
            __sync_fetch_and_add(&pstats->orphan_ends, 1);
        return;
    }
    latency = now > start_copy.start_ts_ns ? now - start_copy.start_ts_ns : 0;
    bpf_map_delete_elem(&custom_pair_starts, key);

    if (pstats) {
        __sync_fetch_and_add(&pstats->matched, 1);
        __sync_fetch_and_add(&pstats->total_ns, latency);
        if (latency > pstats->max_ns)
            pstats->max_ns = latency;
    }
    custom_record_pair_thread(cfg->pair_id, tid, latency);

    struct jprof_custom_pair_hist_key hkey = {
        .pair_id = cfg->pair_id,
        .bucket = custom_bucket(latency),
    };
    __u64 *hcount = bpf_map_lookup_elem(&custom_pair_hist, &hkey);
    if (hcount) {
        __sync_fetch_and_add(hcount, 1);
    } else {
        __u64 one = 1;
        if (bpf_map_update_elem(&custom_pair_hist, &hkey, &one, BPF_NOEXIST) < 0)
            custom_bump_dropped();
    }

    pcfg = bpf_map_lookup_elem(&custom_pair_configs, &pair_zero);
    if (!pcfg || pcfg->threshold_ns == 0 || latency < pcfg->threshold_ns)
        return;

    struct jprof_custom_outlier *record =
        bpf_ringbuf_reserve(&custom_outliers, sizeof(*record), 0);
    if (!record) {
        if (pstats)
            __sync_fetch_and_add(&pstats->dropped, 1);
        custom_bump_dropped();
        return;
    }
    record->start_ts_ns = start_copy.start_ts_ns;
    record->end_ts_ns = now;
    record->latency_ns = latency;
    record->key = key->key;
    record->pair_id = cfg->pair_id;
    record->start_tid = start_copy.start_tid;
    record->start_tgid = start_copy.start_tgid;
    record->end_tid = tid;
    record->end_tgid = tgid;
    record->start_user_stack = start_copy.start_user_stack;
    record->start_kern_stack = start_copy.start_kern_stack;
    record->end_user_stack = user_stack;
    record->end_kern_stack = kern_stack;
    bpf_ringbuf_submit(record, 0);
    (void)ctx;
}

static __always_inline int custom_handle(void *ctx, __u32 program_kind)
{
    __u32 probe_id;
    __u64 cookie = 0;
    __u32 zero = 0;
    struct jprof_custom_probe_cfg *cfg;
    struct jprof_custom_probe_stats *stats;
    u64 args[JPROF_CUSTOM_MAX_ARGS] = {};
    __u64 ret = 0;
    __u64 now;
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;
    __u32 user_stack;
    __u32 kern_stack;

    if (program_kind == JPROF_PK_RAW_TRACEPOINT) {
        /* Raw tracepoint links do not carry a BPF cookie on all kernels.
         * `custom_runtime.default_probe_id` selects the single configured raw
         * tracepoint; the plan rejects more than one per capture. */
        struct jprof_custom_runtime *rt =
            bpf_map_lookup_elem(&custom_runtime, &zero);
        if (!rt || !rt->default_valid)
            return 0;
        probe_id = rt->default_probe_id;
    } else {
        if (program_kind == JPROF_PK_USDT)
            cookie = bpf_usdt_cookie((struct pt_regs *)ctx);
        else
            cookie = bpf_get_attach_cookie(ctx);
        if (!cookie)
            return 0;
        probe_id = (__u32)(cookie - 1);
    }
    if (probe_id >= JPROF_CUSTOM_MAX_PROBES)
        return 0;
    cfg = bpf_map_lookup_elem(&custom_probe_configs, &probe_id);
    if (!cfg || !cfg->active)
        return 0;
    if (!custom_current_is_target())
        return 0;

    stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
    if (!stats)
        return 0;
    __u64 seq = __sync_fetch_and_add(&stats->seen, 1) + 1;
    now = bpf_ktime_get_ns();
    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;

    if (!cfg->arg_count) {
        /* Nothing to read. */
    } else {
#pragma unroll
        for (int i = 0; i < JPROF_CUSTOM_MAX_ARGS; i++) {
            if (i < cfg->arg_count) {
                struct jprof_custom_arg *arg = &cfg->args[i];
                args[i] = custom_read_arg(ctx, program_kind, arg);
                if (arg->source == JPROF_ARG_SOURCE_RET)
                    ret = args[i];
            }
        }
    }

#pragma unroll
    for (int i = 0; i < JPROF_CUSTOM_MAX_FILTERS; i++) {
        if (i < cfg->filter_count) {
            struct jprof_custom_filter *filter = &cfg->filters[i];
            __u64 left;
            if (filter->slot < JPROF_CUSTOM_MAX_ARGS)
                left = args[filter->slot];
            else
                left = ret;
            if (!custom_filter_match(filter, left)) {
                stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
                if (stats)
                    __sync_fetch_and_add(&stats->filtered, 1);
                return 0;
            }
        }
    }

    if (cfg->sample_period > 1 && (seq % cfg->sample_period) != 0)
        return 0;
    stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
    if (!stats)
        return 0;
    __sync_fetch_and_add(&stats->recorded, 1);

    custom_capture_stacks(ctx, cfg, &user_stack, &kern_stack);
    custom_record_stack(probe_id, tgid, tid, user_stack, kern_stack, now);
    custom_record_hist(probe_id, cfg, args);

    if (cfg->role == JPROF_ROLE_EVENT)
        return 0;

    struct jprof_custom_pair_key pkey;
    custom_pair_key(cfg, args, tid, &pkey);
    if (cfg->role == JPROF_ROLE_PAIR_START) {
        custom_record_pair_start(cfg, &pkey, tid, tgid, user_stack, kern_stack,
                                 now);
    } else if (cfg->role == JPROF_ROLE_PAIR_END) {
        custom_record_pair_end(ctx, cfg, &pkey, tid, tgid, user_stack,
                               kern_stack, now);
    }
    (void)zero;
    return 0;
}


/* Raw tracepoints do not carry a BPF cookie reliably and their context is
 * `bpf_raw_tracepoint_args`, not `pt_regs`.  Keep this handler separate from
 * the shared kprobe/uprobe/tracepoint path so the verifier only sees helpers
 * and context accesses valid for BPF_PROG_TYPE_RAW_TRACEPOINT. */
static __always_inline int custom_handle_raw(struct bpf_raw_tracepoint_args *ctx)
{
    struct jprof_custom_runtime *rt;
    struct jprof_custom_probe_cfg *cfg;
    struct jprof_custom_probe_stats *stats;
    __u32 zero = 0;
    __u32 probe_id;
    __u64 args[JPROF_CUSTOM_MAX_ARGS] = {};
    __u64 ret = 0;
    __u64 now;
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;
    __u32 user_stack;
    __u32 kern_stack;

    rt = bpf_map_lookup_elem(&custom_runtime, &zero);
    if (!rt || !rt->default_valid)
        return 0;
    probe_id = rt->default_probe_id;
    if (probe_id >= JPROF_CUSTOM_MAX_PROBES)
        return 0;
    cfg = bpf_map_lookup_elem(&custom_probe_configs, &probe_id);
    if (!cfg || !cfg->active)
        return 0;
    if (!custom_current_is_target())
        return 0;

    stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
    if (!stats)
        return 0;
    __u64 seq = __sync_fetch_and_add(&stats->seen, 1) + 1;
    now = bpf_ktime_get_ns();
    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;

#pragma unroll
    for (int i = 0; i < JPROF_CUSTOM_MAX_ARGS; i++) {
        if (i < cfg->arg_count) {
            struct jprof_custom_arg *arg = &cfg->args[i];
            __u64 value = 0;
            if (arg->index < 8) {
                void *ptr = (void *)((char *)ctx + arg->index * sizeof(__u64));
                bpf_probe_read_kernel(&value, sizeof(value), ptr);
            }
            args[i] = custom_apply_kind(value, arg->kind);
            if (arg->source == JPROF_ARG_SOURCE_RET)
                ret = args[i];
        }
    }

#pragma unroll
    for (int i = 0; i < JPROF_CUSTOM_MAX_FILTERS; i++) {
        if (i < cfg->filter_count) {
            struct jprof_custom_filter *filter = &cfg->filters[i];
            __u64 left;
            if (filter->slot < JPROF_CUSTOM_MAX_ARGS)
                left = args[filter->slot];
            else
                left = ret;
            if (!custom_filter_match(filter, left)) {
                stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
                if (stats)
                    __sync_fetch_and_add(&stats->filtered, 1);
                return 0;
            }
        }
    }

    if (cfg->sample_period > 1 && (seq % cfg->sample_period) != 0)
        return 0;
    stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
    if (!stats)
        return 0;
    __sync_fetch_and_add(&stats->recorded, 1);

    custom_capture_stacks(ctx, cfg, &user_stack, &kern_stack);
    custom_record_stack(probe_id, tgid, tid, user_stack, kern_stack, now);
    custom_record_hist(probe_id, cfg, args);

    if (cfg->role == JPROF_ROLE_EVENT)
        return 0;
    struct jprof_custom_pair_key pkey;
    custom_pair_key(cfg, args, tid, &pkey);
    if (cfg->role == JPROF_ROLE_PAIR_START)
        custom_record_pair_start(cfg, &pkey, tid, tgid, user_stack, kern_stack,
                                 now);
    else if (cfg->role == JPROF_ROLE_PAIR_END)
        custom_record_pair_end(ctx, cfg, &pkey, tid, tgid, user_stack,
                               kern_stack, now);
    return 0;
}


/* Dedicated kprobe/uprobe handler.  Keeping the register reader out of the
 * shared tracepoint/raw/USDT dispatch avoids compiling unrelated context
 * accesses into this program. */
static __always_inline int custom_handle_regs(struct pt_regs *ctx)
{
    __u64 cookie;
    __u32 probe_id;
    struct jprof_custom_probe_cfg *cfg;
    struct jprof_custom_probe_stats *stats;
    __u64 args[JPROF_CUSTOM_MAX_ARGS] = {};
    __u64 ret = 0;
    __u64 now;
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;
    __u32 user_stack;
    __u32 kern_stack;

    cookie = bpf_get_attach_cookie(ctx);
    if (!cookie)
        return 0;
    probe_id = (__u32)(cookie - 1);
    if (probe_id >= JPROF_CUSTOM_MAX_PROBES)
        return 0;
    cfg = bpf_map_lookup_elem(&custom_probe_configs, &probe_id);
    if (!cfg || !cfg->active)
        return 0;
    if (!custom_current_is_target())
        return 0;
    stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
    if (!stats)
        return 0;
    __u64 seq = __sync_fetch_and_add(&stats->seen, 1) + 1;
    now = bpf_ktime_get_ns();
    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;

#pragma unroll
    for (int i = 0; i < JPROF_CUSTOM_MAX_ARGS; i++) {
        if (i < cfg->arg_count) {
            struct jprof_custom_arg *arg = &cfg->args[i];
            args[i] = custom_read_reg(ctx, arg);
            if (arg->source == JPROF_ARG_SOURCE_RET)
                ret = args[i];
        }
    }

#pragma unroll
    for (int i = 0; i < JPROF_CUSTOM_MAX_FILTERS; i++) {
        if (i < cfg->filter_count) {
            struct jprof_custom_filter *filter = &cfg->filters[i];
            __u64 left;
            if (filter->slot < JPROF_CUSTOM_MAX_ARGS)
                left = args[filter->slot];
            else
                left = ret;
            if (!custom_filter_match(filter, left)) {
                stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
                if (stats)
                    __sync_fetch_and_add(&stats->filtered, 1);
                return 0;
            }
        }
    }

    if (cfg->sample_period > 1 && (seq % cfg->sample_period) != 0)
        return 0;
    stats = bpf_map_lookup_elem(&custom_probe_stats, &probe_id);
    if (!stats)
        return 0;
    __sync_fetch_and_add(&stats->recorded, 1);

    custom_capture_stacks(ctx, cfg, &user_stack, &kern_stack);
    custom_record_stack(probe_id, tgid, tid, user_stack, kern_stack, now);
    custom_record_hist(probe_id, cfg, args);

    if (cfg->role == JPROF_ROLE_EVENT)
        return 0;
    struct jprof_custom_pair_key pkey;
    custom_pair_key(cfg, args, tid, &pkey);
    if (cfg->role == JPROF_ROLE_PAIR_START)
        custom_record_pair_start(cfg, &pkey, tid, tgid, user_stack, kern_stack,
                                 now);
    else if (cfg->role == JPROF_ROLE_PAIR_END)
        custom_record_pair_end(ctx, cfg, &pkey, tid, tgid, user_stack,
                               kern_stack, now);
    return 0;
}

SEC("uprobe")
int custom_uprobe(struct pt_regs *ctx)
{
    return custom_handle_regs(ctx);
}

SEC("kprobe")
int custom_kprobe(struct pt_regs *ctx)
{
    return custom_handle_regs(ctx);
}

SEC("tracepoint")
int custom_tracepoint(void *ctx)
{
    return custom_handle(ctx, JPROF_PK_TRACEPOINT);
}

SEC("raw_tracepoint")
int custom_raw_tracepoint(struct bpf_raw_tracepoint_args *ctx)
{
    return custom_handle_raw(ctx);
}

SEC("usdt")
int custom_usdt(struct pt_regs *ctx)
{
    return custom_handle(ctx, JPROF_PK_USDT);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
