// io_uring + block I/O latency stitching (Phase 3).
//
// Design constraints from SPEC.md:
//  * high-frequency completions are aggregated in an in-kernel log2 latency
//    histogram keyed by (opcode, bucket_us, async_worker_count);
//  * a full outlier record is emitted on the ring buffer only when
//    latency_ns >= config.uring_min_latency_us * 1000;
//  * in-flight requests are keyed by `struct io_kiocb *` and removed on
//    completion so the map cannot leak;
//  * every map-full/ringbuf-reserve failure increments dropped_events;
//  * a missing submission stack is a separate diagnostic, not a lost event;
//  * timestamps come from bpf_ktime_get_ns() (CLOCK_MONOTONIC).
//
// Tracepoint fields verified against:
//   /sys/kernel/tracing/events/io_uring/io_uring_submit_req/format
//   /sys/kernel/tracing/events/io_uring/io_uring_queue_async_work/format
//   /sys/kernel/tracing/events/io_uring/io_uring_complete/format
//   /sys/kernel/tracing/events/block/block_rq_issue/format
//   /sys/kernel/tracing/events/block/block_rq_complete/format
//
// `block_rq_issue/complete` expose (dev, sector, nr_sector, ...) but no request
// pointer.  The block stitcher therefore correlates in-flight block ranges by
// (dev, sector) and associates them with the io_uring request currently being
// executed by the *issuing task* (`current_req[tid]`).  That covers inline
// submission (direct I/O issued from the submitter).  When the block request
// is issued from an io-wq worker there is no tracepoint field linking the worker
// to a specific `io_kiocb`; the block latency is still aggregated globally but
// is not attributed to a particular request (block_latency_ns stays 0 on the
// uring outlier).  This limitation is deliberate and documented rather than
// guessed around.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "config.h"

#define JPROF_NO_STACK 0xffffffffu
#define JPROF_MAX_BUCKET_US (1u << 30)

/* io_uring opcode values from <linux/io_uring.h> (enum io_uring_op). */
#define JPROF_OP_READV 1
#define JPROF_OP_WRITEV 2
#define JPROF_OP_READ_FIXED 4
#define JPROF_OP_WRITE_FIXED 5
#define JPROF_OP_READ 22
#define JPROF_OP_WRITE 23

enum jprof_uring_counter {
    JPROF_CNT_SUBMITS = 0,
    JPROF_CNT_PAGE_CACHE_COMPLETIONS = 1,
    JPROF_CNT_BLOCK_IO_COMPLETIONS = 2,
    JPROF_CNT_ASYNC_WQ_COMPLETIONS = 3,
    JPROF_CNT_BLOCK_ISSUES = 4,
    JPROF_CNT_BLOCK_COMPLETIONS = 5,
    JPROF_CNT_BLOCK_TOTAL_LATENCY_NS = 6,
    JPROF_CNT_UNMATCHED_COMPLETIONS = 7,
    JPROF_CNT_UNMATCHED_BLOCK_COMPLETIONS = 8,
    JPROF_CNT_COUNT = 9,
};

/* In-flight io_uring request, keyed by the kernel `struct io_kiocb *`. */
struct jprof_uring_inflight {
    __u64 submit_ts_ns;
    __u64 user_data;
    /* Accumulated block issue->complete latency attributed to this request. */
    __u64 block_latency_ns;
    __u32 opcode;
    __u32 submit_tid;
    __u32 submit_tgid;
    __s32 submit_stack_id;
    __u8 went_async_wq;
    __u8 pad[7];
};

/* Histogram key: SPEC.md §4.3 (opcode, bucket_us, async_worker_count). */
struct jprof_uring_hist_key {
    __u32 opcode;
    __u32 bucket_us;
    __u32 async_worker_count;
    __u32 pad;
};

/* Block issue->complete correlation key.  dev_t is 32-bit on Linux. */
struct jprof_block_key {
    __u32 dev;
    __u32 pad;
    __u64 sector;
};

struct jprof_block_issue {
    __u64 issue_ts_ns;
    __u64 req;
    __u64 nr_sector;
};

/* Ring-buffer record; keep in sync with decode_uring_outlier()/SPEC.md. */
struct jprof_uring_outlier {
    __u64 submit_ts_ns;
    __u64 complete_ts_ns;
    __u64 latency_ns;
    __u64 user_data;
    __u64 block_latency_ns;
    __u32 opcode;
    __u32 submit_tid;
    __u32 went_async_wq;
    __s32 res;
    __s32 submit_stack_id;
    __u32 submit_tgid;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct jprof_config);
} jprof_config SEC(".maps");

/* Target process set; mirrors the sampler object. */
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
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct jprof_uring_inflight);
} inflight SEC(".maps");

/* tid -> request currently being issued by that tid (inline block I/O link). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u64);
} current_req SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct jprof_uring_hist_key);
    __type(value, __u64);
} uring_hist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    /* Block issue/complete correlation can leg out for merged/split requests;
     * size it for long captures so unmatched entries do not turn into the
     * dominant dropped-event source. */
    __uint(max_entries, 262144);
    __type(key, struct jprof_block_key);
    __type(value, struct jprof_block_issue);
} block_issue SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, JPROF_CNT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} uring_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

/* 0 = submission user stack unavailable (diagnostic, not a lost event). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} stack_failures SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 25); /* 32 MiB: absorb outlier bursts without dropping */
} uring_outliers SEC(".maps");

static __always_inline void bump_dropped(void)
{
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&dropped_events, &key);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline void bump_stack_failure(__u32 which)
{
    __u64 *value = bpf_map_lookup_elem(&stack_failures, &which);

    if (value)
        __sync_fetch_and_add(value, 1);
}

static __always_inline void bump_counter(__u32 index, __u64 delta)
{
    __u64 *value = bpf_map_lookup_elem(&uring_counters, &index);

    if (value)
        __sync_fetch_and_add(value, delta);
}

static __always_inline struct jprof_config *get_config(void)
{
    __u32 key = 0;

    return bpf_map_lookup_elem(&jprof_config, &key);
}

/* Only requests submitted by a target process (and allowed tids) are tracked.
 * Completion handlers do not use this filter: they look up the in-flight entry,
 * which is already known to belong to the target. */
static __always_inline int current_is_target(struct jprof_config *cfg)
{
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;

    if (!cfg || cfg->target_count == 0)
        return 0;
    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;
    if (!bpf_map_lookup_elem(&target_tgids, &tgid))
        return 0;
    if (cfg->tid_filter_enabled && !bpf_map_lookup_elem(&tid_filter, &tid))
        return 0;
    return 1;
}

/* Smallest power of two >= latency_us, clamped to 2^30 us.
 * Mirror of jprof_common::uring::bucket_us_for_latency_ns(). */
static __always_inline __u32 jprof_bucket_us(__u64 latency_ns)
{
    __u64 us = latency_ns / 1000;
    __u32 bucket = 1;

    if (us <= 1)
        return 1;
#pragma unroll
    for (int i = 0; i < 31; i++) {
        if ((__u64)bucket < us && bucket < JPROF_MAX_BUCKET_US)
            bucket <<= 1;
    }
    return bucket;
}

static __always_inline int opcode_is_file_io(__u32 opcode)
{
    return opcode == JPROF_OP_READV || opcode == JPROF_OP_WRITEV ||
           opcode == JPROF_OP_READ_FIXED || opcode == JPROF_OP_WRITE_FIXED ||
           opcode == JPROF_OP_READ || opcode == JPROF_OP_WRITE;
}

static __always_inline void record_histogram(__u32 opcode, __u64 latency_ns,
                                             __u32 async_worker_count)
{
    struct jprof_uring_hist_key key = {
        .opcode = opcode,
        .bucket_us = jprof_bucket_us(latency_ns),
        .async_worker_count = async_worker_count,
        .pad = 0,
    };
    __u64 *value = bpf_map_lookup_elem(&uring_hist, &key);

    if (value) {
        __sync_fetch_and_add(value, 1);
        return;
    }

    __u64 initial = 1;
    if (bpf_map_update_elem(&uring_hist, &key, &initial, BPF_NOEXIST) < 0) {
        /* Another CPU may have inserted the same key concurrently. */
        value = bpf_map_lookup_elem(&uring_hist, &key);
        if (value)
            __sync_fetch_and_add(value, 1);
        else
            bump_dropped();
    }
}

SEC("tp/io_uring/io_uring_submit_req")
int jprof_on_uring_submit_req(struct trace_event_raw_io_uring_submit_req *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 pid_tgid;
    __u32 tid;
    __u32 tgid;
    __u64 req;

    if (!cfg || !cfg->enable_uring)
        return 0;
    if (!current_is_target(cfg))
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    tid = (__u32)pid_tgid;
    tgid = pid_tgid >> 32;
    req = (__u64)ctx->req;

    struct jprof_uring_inflight info = {
        .submit_ts_ns = bpf_ktime_get_ns(),
        .user_data = ctx->user_data,
        .block_latency_ns = 0,
        .opcode = ctx->opcode,
        .submit_tid = tid,
        .submit_tgid = tgid,
        .submit_stack_id = JPROF_NO_STACK,
        .went_async_wq = 0,
    };

    long stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
    if (stack_id < 0)
        bump_stack_failure(0);
    else
        info.submit_stack_id = (__s32)stack_id;

    if (bpf_map_update_elem(&inflight, &req, &info, BPF_ANY) < 0)
        bump_dropped();
    if (bpf_map_update_elem(&current_req, &tid, &req, BPF_ANY) < 0)
        bump_dropped();
    bump_counter(JPROF_CNT_SUBMITS, 1);
    return 0;
}

SEC("tp/io_uring/io_uring_queue_async_work")
int jprof_on_uring_queue_async_work(
    struct trace_event_raw_io_uring_queue_async_work *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 req;

    if (!cfg || !cfg->enable_uring)
        return 0;
    if (!current_is_target(cfg))
        return 0;

    req = (__u64)ctx->req;
    struct jprof_uring_inflight *info = bpf_map_lookup_elem(&inflight, &req);
    if (info) {
        info->went_async_wq = 1;
        return 0;
    }

    /* The submit tracepoint can be missed if it fired before the probe was
     * attached; still create an entry so the completion is attributable. */
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct jprof_uring_inflight created = {
        .submit_ts_ns = bpf_ktime_get_ns(),
        .user_data = ctx->user_data,
        .opcode = ctx->opcode,
        .submit_tid = (__u32)pid_tgid,
        .submit_tgid = pid_tgid >> 32,
        .submit_stack_id = JPROF_NO_STACK,
        .went_async_wq = 1,
    };
    if (bpf_map_update_elem(&inflight, &req, &created, BPF_ANY) < 0)
        bump_dropped();
    return 0;
}

SEC("tp/io_uring/io_uring_complete")
int jprof_on_uring_complete(struct trace_event_raw_io_uring_complete *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 req;
    __u64 now;
    __u64 latency_ns;
    __u64 threshold_ns;
    __u32 async_worker_count;
    __u32 submit_tid;

    if (!cfg || !cfg->enable_uring)
        return 0;

    req = (__u64)ctx->req;
    struct jprof_uring_inflight *info = bpf_map_lookup_elem(&inflight, &req);
    if (!info) {
        /* A completion without a tracked submission (e.g. submitted before the
         * probe attached, or a submission map-full drop).  It is visible in the
         * unmatched counter, not silently counted as a zero-latency op. */
        bump_counter(JPROF_CNT_UNMATCHED_COMPLETIONS, 1);
        return 0;
    }

    now = bpf_ktime_get_ns();
    latency_ns = now > info->submit_ts_ns ? now - info->submit_ts_ns : 0;
    async_worker_count = info->went_async_wq ? 1 : 0;
    submit_tid = info->submit_tid;

    record_histogram(info->opcode, latency_ns, async_worker_count);

    if (info->went_async_wq)
        bump_counter(JPROF_CNT_ASYNC_WQ_COMPLETIONS, 1);
    if (info->block_latency_ns > 0)
        bump_counter(JPROF_CNT_BLOCK_IO_COMPLETIONS, 1);
    else if (opcode_is_file_io(info->opcode))
        bump_counter(JPROF_CNT_PAGE_CACHE_COMPLETIONS, 1);

    threshold_ns = (__u64)cfg->uring_min_latency_us * 1000ULL;
    if (latency_ns >= threshold_ns) {
        struct jprof_uring_outlier *rec =
            bpf_ringbuf_reserve(&uring_outliers, sizeof(*rec), 0);
        if (rec) {
            rec->submit_ts_ns = info->submit_ts_ns;
            rec->complete_ts_ns = now;
            rec->latency_ns = latency_ns;
            rec->user_data = info->user_data;
            rec->block_latency_ns = info->block_latency_ns;
            rec->opcode = info->opcode;
            rec->submit_tid = submit_tid;
            rec->went_async_wq = async_worker_count;
            rec->res = ctx->res;
            rec->submit_stack_id = info->submit_stack_id;
            rec->submit_tgid = info->submit_tgid;
            bpf_ringbuf_submit(rec, 0);
        } else {
            bump_dropped();
        }
    }

    /* Clean up both maps so a long-lived ring cannot exhaust them. */
    __u64 *current = bpf_map_lookup_elem(&current_req, &submit_tid);
    if (current && *current == req)
        bpf_map_delete_elem(&current_req, &submit_tid);
    bpf_map_delete_elem(&inflight, &req);
    return 0;
}

SEC("tp/block/block_rq_issue")
int jprof_on_block_rq_issue(struct trace_event_raw_block_rq *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 pid_tgid;
    __u32 tid;
    __u64 req = 0;
    __u64 *current;

    if (!cfg || !cfg->enable_block_io)
        return 0;
    if (!current_is_target(cfg))
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    tid = (__u32)pid_tgid;
    current = bpf_map_lookup_elem(&current_req, &tid);
    if (current)
        req = *current;

    struct jprof_block_key key = {
        .dev = (__u32)ctx->dev,
        .pad = 0,
        .sector = ctx->sector,
    };
    struct jprof_block_issue value = {
        .issue_ts_ns = bpf_ktime_get_ns(),
        .req = req,
        .nr_sector = ctx->nr_sector,
    };
    if (bpf_map_update_elem(&block_issue, &key, &value, BPF_ANY) < 0)
        bump_dropped();
    bump_counter(JPROF_CNT_BLOCK_ISSUES, 1);
    return 0;
}

SEC("tp/block/block_rq_complete")
int jprof_on_block_rq_complete(struct trace_event_raw_block_rq_completion *ctx)
{
    struct jprof_config *cfg = get_config();
    __u64 now;
    __u64 latency_ns;

    if (!cfg || !cfg->enable_block_io)
        return 0;

    struct jprof_block_key key = {
        .dev = (__u32)ctx->dev,
        .pad = 0,
        .sector = ctx->sector,
    };
    struct jprof_block_issue *issue = bpf_map_lookup_elem(&block_issue, &key);
    if (!issue) {
        bump_counter(JPROF_CNT_UNMATCHED_BLOCK_COMPLETIONS, 1);
        return 0;
    }

    now = bpf_ktime_get_ns();
    latency_ns = now > issue->issue_ts_ns ? now - issue->issue_ts_ns : 0;

    if (issue->req) {
        struct jprof_uring_inflight *info =
            bpf_map_lookup_elem(&inflight, &issue->req);
        if (info)
            __sync_fetch_and_add(&info->block_latency_ns, latency_ns);
    }

    bump_counter(JPROF_CNT_BLOCK_COMPLETIONS, 1);
    bump_counter(JPROF_CNT_BLOCK_TOTAL_LATENCY_NS, latency_ns);
    bpf_map_delete_elem(&block_issue, &key);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
