// Futex contention tracking (Phase 4).
//
// `sys_enter_futex` / `sys_exit_futex` tracepoints are used because the futex
// wait path is a syscall, not a scheduler event.  The tracepoint formats on the
// target kernel (checked on disk before writing this program) are:
//
//   sys_enter_futex: uaddr, op, val, utime, uaddr2, val3  (ctx->args[0..5])
//   sys_exit_futex:  ret                                   (ctx->ret)
//
// Only FUTEX_WAIT (op base 0) and FUTEX_WAIT_BITSET (op base 9) can block.  The
// low 7 bits are the operation; the high bit is FUTEX_PRIVATE_FLAG /
// FUTEX_CLOCK_REALTIME, neither of which changes the wait operation.  On exit a
// measurement is recorded only when the syscall actually waited: return 0
// (woken) or -ETIMEDOUT (a timed wait expired).  Immediate failures such as
// -EAGAIN / -EINTR are diagnostics, not contention samples.
//
// The same target-tgid and optional tid filters as the CPU/off-CPU sampler are
// applied.  The start timestamp and both stack ids are captured at syscall
// entry, so the user stack is the lock-acquisition call site and the duration
// is the blocked wait time.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "config.h"

#define JPROF_NO_STACK 0xffffffffu
#define JPROF_FUTEX_WAIT 0
#define JPROF_FUTEX_WAIT_BITSET 9
#define JPROF_FUTEX_OP_MASK 0x7f
#define JPROF_ETIMEDOUT 110

/* Aggregation identity: thread, owning process and the two stack ids.  16 bytes
 * (same layout as the CPU/off-CPU sampler key). */
struct jprof_futex_key {
    __u32 tid;
    __u32 tgid;
    __u32 user_stack_id;
    __u32 kern_stack_id;
};

struct jprof_futex_val {
    __u64 count;
    __u64 total_ns;
    __u64 max_ns;
    /* Earliest wait start, used for timestamped JVMTI code-region lookup. */
    __u64 first_ts_ns;
    /* Waits that ended with -ETIMEDOUT rather than a wakeup. */
    __u64 timeouts;
    /* Most recent wait start.  Symbolization uses this timestamp so JIT code
     * loaded after the first wait still resolves. */
    __u64 last_ts_ns;
};

/* In-flight wait keyed by the waiting tid. */
struct jprof_futex_start {
    __u64 ts_ns;
    __u64 uaddr;
    __u32 op;
    __u32 tgid;
    __u32 user_stack_id;
    __u32 kern_stack_id;
};

enum jprof_futex_counter {
    JPROF_FUTEX_ENTRIES = 0,
    JPROF_FUTEX_COMPLETIONS = 1,
    JPROF_FUTEX_SKIPPED_RETURN = 2,
    JPROF_FUTEX_MISSING_START = 3,
    JPROF_FUTEX_CNT_COUNT = 4,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct jprof_config);
} jprof_config SEC(".maps");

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
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 32768);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, 127 * sizeof(__u64));
} stacks SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, struct jprof_futex_start);
} futex_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct jprof_futex_key);
    __type(value, struct jprof_futex_val);
} futex_samples SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_FUTEX_CNT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} futex_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

/* 0 = user stack unavailable, 1 = kernel stack unavailable.  These are
 * diagnostics, not lost events (the wait is still counted). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} stack_failures SEC(".maps");

static __always_inline void bump_dropped(void)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&dropped_events, &key);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline void bump_counter(__u32 index)
{
    __u64 *value = bpf_map_lookup_elem(&futex_counters, &index);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline void bump_stack_failure(__u32 which)
{
    __u64 *value = bpf_map_lookup_elem(&stack_failures, &which);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline struct jprof_config *get_config(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&jprof_config, &key);
}

static __always_inline int tgid_is_target(struct jprof_config *cfg, __u32 tgid)
{
    if (!cfg || cfg->target_count == 0)
        return 0;
    return bpf_map_lookup_elem(&target_tgids, &tgid) != 0;
}

static __always_inline int tid_is_target(struct jprof_config *cfg, __u32 tid,
                                         __u32 tgid)
{
    if (!tgid_is_target(cfg, tgid))
        return 0;
    if (!cfg->tid_filter_enabled)
        return 1;
    return bpf_map_lookup_elem(&tid_filter, &tid) != 0;
}

SEC("tp/syscalls/sys_enter_futex")
int jprof_on_futex_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;
    long op;
    __u32 base;

    if (!cfg || !cfg->enable_futex)
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;
    if (!tid_is_target(cfg, tid, tgid))
        return 0;

    /* Only blocking wait operations are contention samples. */
    op = (long)ctx->args[1];
    base = ((__u32)op) & JPROF_FUTEX_OP_MASK;
    if (base != JPROF_FUTEX_WAIT && base != JPROF_FUTEX_WAIT_BITSET)
        return 0;

    struct jprof_futex_start start = {
        .ts_ns = bpf_ktime_get_ns(),
        .uaddr = (__u64)ctx->args[0],
        .op = (__u32)op,
        .tgid = tgid,
    };
    long user_stack = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
    long kern_stack = bpf_get_stackid(ctx, &stacks, 0);

    if (user_stack < 0)
        bump_stack_failure(0);
    if (kern_stack < 0)
        bump_stack_failure(1);

    start.user_stack_id =
        user_stack < 0 ? JPROF_NO_STACK : (__u32)user_stack;
    start.kern_stack_id =
        kern_stack < 0 ? JPROF_NO_STACK : (__u32)kern_stack;

    if (bpf_map_update_elem(&futex_start, &tid, &start, BPF_ANY) < 0) {
        bump_dropped();
        return 0;
    }
    bump_counter(JPROF_FUTEX_ENTRIES);
    return 0;
}

SEC("tp/syscalls/sys_exit_futex")
int jprof_on_futex_exit(struct trace_event_raw_sys_exit *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;
    long ret;

    if (!cfg || !cfg->enable_futex)
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;
    if (!tid_is_target(cfg, tid, tgid))
        return 0;

    struct jprof_futex_start *start =
        bpf_map_lookup_elem(&futex_start, &tid);
    if (!start) {
        bump_counter(JPROF_FUTEX_MISSING_START);
        return 0;
    }

    struct jprof_futex_key key = {
        .tid = tid,
        .tgid = start->tgid,
        .user_stack_id = start->user_stack_id,
        .kern_stack_id = start->kern_stack_id,
    };
    __u64 started_ns = start->ts_ns;
    __u64 now = bpf_ktime_get_ns();
    __u64 delta = now > started_ns ? now - started_ns : 0;
    __u64 timeout = ctx->ret == -JPROF_ETIMEDOUT ? 1 : 0;
    /* 0 = woken normally, -ETIMEDOUT = timed wait expired.  Anything else
     * (EAGAIN, EINTR, EFAULT, ...) did not complete a contention wait. */
    ret = ctx->ret;

    bpf_map_delete_elem(&futex_start, &tid);

    if (ret != 0 && ret != -JPROF_ETIMEDOUT) {
        bump_counter(JPROF_FUTEX_SKIPPED_RETURN);
        return 0;
    }

    struct jprof_futex_val *value =
        bpf_map_lookup_elem(&futex_samples, &key);
    if (value) {
        __sync_fetch_and_add(&value->count, 1);
        __sync_fetch_and_add(&value->total_ns, delta);
        if (delta > value->max_ns)
            value->max_ns = delta;
        if (started_ns < value->first_ts_ns)
            value->first_ts_ns = started_ns;
        if (started_ns > value->last_ts_ns)
            value->last_ts_ns = started_ns;
        if (timeout)
            __sync_fetch_and_add(&value->timeouts, 1);
    } else {
        struct jprof_futex_val initial = {
            .count = 1,
            .total_ns = delta,
            .max_ns = delta,
            .first_ts_ns = started_ns,
            .timeouts = timeout,
            .last_ts_ns = started_ns,
        };
        if (bpf_map_update_elem(&futex_samples, &key, &initial, BPF_NOEXIST) < 0) {
            /* Another CPU may have inserted the same key concurrently. */
            value = bpf_map_lookup_elem(&futex_samples, &key);
            if (value) {
                __sync_fetch_and_add(&value->count, 1);
                __sync_fetch_and_add(&value->total_ns, delta);
                if (delta > value->max_ns)
                    value->max_ns = delta;
                if (started_ns < value->first_ts_ns)
                    value->first_ts_ns = started_ns;
                if (started_ns > value->last_ts_ns)
                    value->last_ts_ns = started_ns;
                if (timeout)
                    __sync_fetch_and_add(&value->timeouts, 1);
            } else {
                bump_dropped();
                return 0;
            }
        }
    }
    bump_counter(JPROF_FUTEX_COMPLETIONS);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
