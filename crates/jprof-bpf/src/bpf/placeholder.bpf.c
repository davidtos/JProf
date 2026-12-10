// Phase 0 placeholder probe: validates vmlinux.h + CO-RE + map + skeleton
// generation.  It is not attached by the CLI yet; Phase 1 adds sampler.bpf.c.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#include "config.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct jprof_config);
} jprof_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} jprof_placeholder_count SEC(".maps");

SEC("tp/sched/sched_switch")
int jprof_placeholder_probe(void *ctx)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&jprof_placeholder_count, &key);

    (void)ctx;
    if (count)
        __sync_fetch_and_add(count, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
