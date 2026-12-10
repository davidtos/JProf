// CPU sampling + off-CPU (blocked time) tracking + producer->consumer handoff
// latency measurement.
//
// Design constraints from SPEC.md:
//  * high-frequency samples are aggregated in BPF hash maps; userspace reads
//    them once at window end (never row-by-row into SQLite),
//  * user and kernel stacks are collected with separate bpf_get_stackid flags,
//  * every map-full/stack-failure increments dropped_events,
//  * timestamps come from bpf_ktime_get_ns() (CLOCK_MONOTONIC),
//  * a sample is attributed to the owning process (`tgid`) as well as the
//    thread (`tid`), because address spaces (and therefore JVMTI logs) are
//    per process.
//
// Multi-PID targeting: the target process set is `target_tgids`, a hash map of
// at most JPROF_MAX_TARGET_TGIDS tgids.  CPU/off-CPU events are accepted only
// when the current task's tgid is present.  The bounded size is enforced by
// userspace (`ProbeConfig::validate`).
//
// Handoff latency: on sched_wakeup we remember (waker tgid, waker tid,
// bpf_ktime_get_ns()) keyed by the wakee tid, but only when the waker tgid is a
// target and the wakee tid is a target (a target's main tid == its tgid) or is
// in the configured TID filter.  On sched_switch to that wakee we compute
// `now - wakeup_ts`, delete the in-flight entry, and aggregate count/total/max
// plus a log2(ns) histogram keyed by (producer_tgid, consumer_tid).  Consumer
// tid -> tgid resolution happens in userspace before the tid can disappear.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "config.h"

#define JPROF_TASK_REPORT_MASK 0x7fULL
#define JPROF_NO_STACK 0xffffffffu
#define JPROF_HANDOFF_BUCKETS 32
#define JPROF_HANDOFF_MAX_BUCKET 31

/* Per-thread sample identity: the process (tgid) that owns the thread, the
 * thread itself, and the two separately-collected stack ids.  16 bytes. */
struct jprof_sample_key {
    __u32 tid;
    __u32 tgid;
    __u32 user_stack_id;
    __u32 kern_stack_id;
};

struct jprof_sample_val {
    __u64 count;
    __u64 last_ts_ns;
};

struct jprof_offcpu_val {
    __u64 count;
    __u64 total_ns;
    __u64 first_ts_ns;
};

/* Captured at switch-out.  The owning tgid is recorded here so the wakeup
 * handler can build a per-process sample key without another task lookup. */
struct jprof_offcpu_start {
    __u64 ts;
    __u32 user_stack_id;
    __u32 kern_stack_id;
    __u32 tgid;
    __u32 pad;
};

/* In-flight producer -> consumer wakeup, keyed by wakee tid. */
struct jprof_wakeup_info {
    __u64 wakeup_ts_ns;
    __u32 producer_tgid;
    __u32 producer_tid;
};

/* Handoff aggregate keyed by (producer_tgid, consumer_tid).  Consumer tid is
 * resolved to a tgid in userspace while the task still exists. */
struct jprof_handoff_key {
    __u32 producer_tgid;
    __u32 consumer_tid;
};

struct jprof_handoff_val {
    __u64 count;
    __u64 total_ns;
    __u64 max_ns;
    /* Most recent producer thread (a process may wake with several threads). */
    __u32 producer_tid;
    __u32 pad;
    /* log2(nanoseconds) bucket counts; bucket i covers [2^i, 2^(i+1)). */
    __u32 hist[JPROF_HANDOFF_BUCKETS];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct jprof_config);
} jprof_config SEC(".maps");

/* Target process set.  Kept separate from the config value so the daemon can
 * update it member by member without rewriting the whole config. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, JPROF_MAX_TARGET_TGIDS);
    __type(key, __u32);
    __type(value, __u8);
} target_tgids SEC(".maps");

/* tid -> owning tgid for target tasks.  Userspace pre-populates every thread
 * of every target at configure time; the programs refresh it on observed
 * samples.  This is what lets sched_wakeup classify a wakee worker thread (the
 * JVM's Java main is often not the process leader) without guessing. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u32);
} tid_to_tgid SEC(".maps");

enum jprof_handoff_counter {
    JPROF_HANDOFF_CANDIDATES = 0,
    JPROF_HANDOFF_SWITCH_MATCHES = 1,
    JPROF_HANDOFF_DROPPED = 2,
    JPROF_HANDOFF_CNT_COUNT = 3,
};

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
    __uint(max_entries, 16384);
    __type(key, struct jprof_sample_key);
    __type(value, struct jprof_sample_val);
} cpu_samples SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct jprof_offcpu_start);
} offcpu_start SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct jprof_sample_key);
    __type(value, struct jprof_offcpu_val);
} offcpu_samples SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, struct jprof_wakeup_info);
} handoff_wakeups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct jprof_handoff_key);
    __type(value, struct jprof_handoff_val);
} handoff_latency SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

/* Explicit handoff diagnostics: candidate wakeups, completed wakeup->switch
 * pairs, and dropped measurements (map full / lost wakeup / update failure). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_HANDOFF_CNT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} handoff_counters SEC(".maps");

/* 0 = user stack unavailable, 1 = kernel stack unavailable. Missing stack
 * dimensions are diagnostics, not lost events: the sample is still counted. */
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

static __always_inline void bump_handoff_counter(__u32 index)
{
    __u64 *value = bpf_map_lookup_elem(&handoff_counters, &index);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline void bump_handoff_dropped(void)
{
    bump_handoff_counter(JPROF_HANDOFF_DROPPED);
    bump_dropped();
}

static __always_inline void remember_tid_tgid(__u32 tid, __u32 tgid)
{
    if (bpf_map_update_elem(&tid_to_tgid, &tid, &tgid, BPF_ANY) < 0)
        bump_handoff_dropped();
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

static __always_inline int tid_allowed(struct jprof_config *cfg, __u32 tid)
{
    if (!cfg->tid_filter_enabled)
        return 1;
    return bpf_map_lookup_elem(&tid_filter, &tid) != 0;
}

static __always_inline int tid_is_target(struct jprof_config *cfg, __u32 tid,
                                         __u32 tgid)
{
    if (!tgid_is_target(cfg, tgid))
        return 0;
    return tid_allowed(cfg, tid);
}

/* Resolve the wakee's owning process from tid_to_tgid (pre-populated from
 * /proc/<tgid>/task at configure time and refreshed on observed samples).
 * The old "main tid == tgid" check remains as a fallback.  When a TID filter
 * is configured, the wakee must also be in it. */
static __always_inline int wakee_is_target(struct jprof_config *cfg, __u32 tid)
{
    __u32 *wakee_tgid = bpf_map_lookup_elem(&tid_to_tgid, &tid);
    int is_target = 0;

    if (wakee_tgid && tgid_is_target(cfg, *wakee_tgid))
        is_target = 1;
    else if (bpf_map_lookup_elem(&target_tgids, &tid) != 0)
        is_target = 1;
    if (!is_target)
        return 0;
    return tid_allowed(cfg, tid);
}

static __always_inline void count_cpu_sample(struct jprof_sample_key *key,
                                             __u64 now)
{
    struct jprof_sample_val *value =
        bpf_map_lookup_elem(&cpu_samples, key);

    if (value) {
        __sync_fetch_and_add(&value->count, 1);
        value->last_ts_ns = now;
        return;
    }

    struct jprof_sample_val initial = {
        .count = 1,
        .last_ts_ns = now,
    };

    if (bpf_map_update_elem(&cpu_samples, key, &initial, BPF_NOEXIST) < 0) {
        /* Another CPU may have inserted the same key concurrently. */
        value = bpf_map_lookup_elem(&cpu_samples, key);
        if (value) {
            __sync_fetch_and_add(&value->count, 1);
            value->last_ts_ns = now;
        } else {
            bump_dropped();
        }
    }
}

/* Floor(log2(ns)), clamped to JPROF_HANDOFF_MAX_BUCKET.  Bucket i covers
 * [2^i, 2^(i+1)) nanoseconds; bucket 0 also holds 0 and 1 ns. */
static __always_inline __u32 handoff_bucket(__u64 ns)
{
    __u32 bucket = 0;
    __u64 value = ns;

    if (value <= 1)
        return 0;
#pragma unroll
    for (int i = 0; i < JPROF_HANDOFF_BUCKETS; i++) {
        if (value > 1) {
            value >>= 1;
            bucket++;
        }
    }
    return bucket > JPROF_HANDOFF_MAX_BUCKET ? JPROF_HANDOFF_MAX_BUCKET
                                             : bucket;
}

static __always_inline void record_handoff(__u32 producer_tgid,
                                           __u32 producer_tid,
                                           __u32 consumer_tid, __u64 delta_ns)
{
    struct jprof_handoff_key key = {
        .producer_tgid = producer_tgid,
        .consumer_tid = consumer_tid,
    };
    __u32 bucket = handoff_bucket(delta_ns) & JPROF_HANDOFF_MAX_BUCKET;
    struct jprof_handoff_val *value =
        bpf_map_lookup_elem(&handoff_latency, &key);

    if (value) {
        __sync_fetch_and_add(&value->count, 1);
        __sync_fetch_and_add(&value->total_ns, delta_ns);
        if (delta_ns > value->max_ns)
            value->max_ns = delta_ns;
        value->producer_tid = producer_tid;
        __sync_fetch_and_add(&value->hist[bucket], 1);
        return;
    }

    struct jprof_handoff_val initial = {
        .count = 1,
        .total_ns = delta_ns,
        .max_ns = delta_ns,
        .producer_tid = producer_tid,
    };
    initial.hist[bucket] = 1;

    if (bpf_map_update_elem(&handoff_latency, &key, &initial, BPF_NOEXIST) < 0) {
        /* Another CPU may have inserted the same key concurrently. */
        value = bpf_map_lookup_elem(&handoff_latency, &key);
        if (value) {
            __sync_fetch_and_add(&value->count, 1);
            __sync_fetch_and_add(&value->total_ns, delta_ns);
            if (delta_ns > value->max_ns)
                value->max_ns = delta_ns;
            value->producer_tid = producer_tid;
            __sync_fetch_and_add(&value->hist[bucket], 1);
        } else {
            bump_handoff_dropped();
        }
    }
}

SEC("perf_event")
int jprof_on_cpu_sample(void *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;

    if (!tid_is_target(cfg, tid, tgid))
        return 0;
    remember_tid_tgid(tid, tgid);

    struct jprof_sample_key key = {
        .tid = tid,
        .tgid = tgid,
    };
    long user_stack = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
    long kern_stack = bpf_get_stackid(ctx, &stacks, 0);

    if (user_stack < 0)
        bump_stack_failure(0);
    if (kern_stack < 0)
        bump_stack_failure(1);

    key.user_stack_id = user_stack < 0 ? JPROF_NO_STACK : (__u32)user_stack;
    key.kern_stack_id = kern_stack < 0 ? JPROF_NO_STACK : (__u32)kern_stack;
    count_cpu_sample(&key, bpf_ktime_get_ns());
    return 0;
}

SEC("tp/sched/sched_switch")
int jprof_on_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
    struct jprof_config *cfg = get_config();
    __u32 prev_tid = (__u32)ctx->prev_pid;
    __u32 next_tid = (__u32)ctx->next_pid;
    __u64 pid_tgid;
    __u32 tgid;

    if (!cfg || !cfg->enable_offcpu)
        return 0;

    /* Handoff completion: the consumer is being scheduled after its producer
     * woke it.  This is evaluated for every switch, independent of whether the
     * previous task is a target. */
    struct jprof_wakeup_info *wakeup =
        bpf_map_lookup_elem(&handoff_wakeups, &next_tid);
    if (wakeup) {
        __u64 now = bpf_ktime_get_ns();
        __u64 delta_ns = now > wakeup->wakeup_ts_ns
                             ? now - wakeup->wakeup_ts_ns
                             : 0;

        bump_handoff_counter(JPROF_HANDOFF_SWITCH_MATCHES);
        record_handoff(wakeup->producer_tgid, wakeup->producer_tid, next_tid,
                       delta_ns);
        bpf_map_delete_elem(&handoff_wakeups, &next_tid);
    }

    if (prev_tid == 0)
        return 0;

    /* prev_state == 0 means still runnable (preemption), not blocked. */
    if (((__u64)ctx->prev_state & JPROF_TASK_REPORT_MASK) == 0)
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    if (!tid_is_target(cfg, prev_tid, tgid))
        return 0;
    remember_tid_tgid(prev_tid, tgid);

    struct jprof_offcpu_start start = {
        .ts = bpf_ktime_get_ns(),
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

    if (bpf_map_update_elem(&offcpu_start, &prev_tid, &start, BPF_ANY) < 0)
        bump_dropped();
    return 0;
}

SEC("tp/sched/sched_wakeup")
int jprof_on_sched_wakeup(struct trace_event_raw_sched_wakeup_template *ctx)
{
    struct jprof_config *cfg = get_config();
    __u32 tid = (__u32)ctx->pid;
    __u32 producer_tgid;
    __u32 producer_tid;
    __u64 pid_tgid;

    if (!cfg || !cfg->enable_offcpu)
        return 0;

    /* ---- producer -> consumer handoff start ---- */
    pid_tgid = bpf_get_current_pid_tgid();
    producer_tgid = pid_tgid >> 32;
    producer_tid = (__u32)pid_tgid;

    if (tgid_is_target(cfg, producer_tgid)) {
        remember_tid_tgid(producer_tid, producer_tgid);
        if (wakee_is_target(cfg, tid)) {
            bump_handoff_counter(JPROF_HANDOFF_CANDIDATES);

            /* A previous wakeup for the same wakee that never reached
             * sched_switch is a lost measurement.  It is counted in the
             * handoff diagnostics, but not in dropped_events: maps did not
             * fail, so the Phase 1 "dropped_events == 0" contract is kept. */
            if (bpf_map_lookup_elem(&handoff_wakeups, &tid) != 0)
                bump_handoff_counter(JPROF_HANDOFF_DROPPED);

            struct jprof_wakeup_info info = {
                .wakeup_ts_ns = bpf_ktime_get_ns(),
                .producer_tgid = producer_tgid,
                .producer_tid = producer_tid,
            };
            if (bpf_map_update_elem(&handoff_wakeups, &tid, &info, BPF_ANY) < 0)
                bump_handoff_dropped();
        }
    }

    /* ---- off-CPU completion (existing Phase 1 behaviour) ---- */
    struct jprof_offcpu_start *start =
        bpf_map_lookup_elem(&offcpu_start, &tid);

    if (!start)
        return 0;

    struct jprof_sample_key key = {
        .tid = tid,
        .tgid = start->tgid,
        .user_stack_id = start->user_stack_id,
        .kern_stack_id = start->kern_stack_id,
    };
    __u64 now = bpf_ktime_get_ns();
    __u64 delta = now > start->ts ? now - start->ts : 0;

    struct jprof_offcpu_val *value =
        bpf_map_lookup_elem(&offcpu_samples, &key);
    if (value) {
        __sync_fetch_and_add(&value->count, 1);
        __sync_fetch_and_add(&value->total_ns, delta);
        if (start->ts < value->first_ts_ns)
            value->first_ts_ns = start->ts;
    } else {
        struct jprof_offcpu_val initial = {
            .count = 1,
            .total_ns = delta,
            .first_ts_ns = start->ts,
        };
        if (bpf_map_update_elem(&offcpu_samples, &key, &initial, BPF_NOEXIST) < 0) {
            value = bpf_map_lookup_elem(&offcpu_samples, &key);
            if (value) {
                __sync_fetch_and_add(&value->count, 1);
                __sync_fetch_and_add(&value->total_ns, delta);
                if (start->ts < value->first_ts_ns)
                    value->first_ts_ns = start->ts;
            } else {
                bump_dropped();
            }
        }
    }

    bpf_map_delete_elem(&offcpu_start, &tid);
    return 0;
}

/* Prevent stale in-flight entries from leaking when a thread exits. */
SEC("tp/sched/sched_process_exit")
int jprof_on_sched_process_exit(struct trace_event_raw_sched_process_exit *ctx)
{
    __u32 tid = (__u32)ctx->pid;

    bpf_map_delete_elem(&offcpu_start, &tid);
    bpf_map_delete_elem(&handoff_wakeups, &tid);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
