// Native two-thread shared-memory ring used by the custom-probe gate.
//
// `ring_enqueue` and `ring_dequeue` are deliberately noinline so a uprobe can
// attach to them by symbol.  The consumer sleeps briefly before each dequeue,
// producing a measurable enqueue -> dequeue latency.
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define RING_SLOTS 1024

struct ring {
    _Atomic uint64_t head;
    _Atomic uint64_t tail;
    uint64_t slots[RING_SLOTS];
};

static struct ring ring;
static atomic_int stop_flag;
static atomic_uint_fast64_t produced;
static atomic_uint_fast64_t consumed;

__attribute__((noinline))
int ring_enqueue(struct ring *r, uint64_t seq)
{
    uint64_t slot = atomic_load_explicit(&r->tail, memory_order_relaxed) % RING_SLOTS;
    r->slots[slot] = seq;
    atomic_store_explicit(&r->tail, seq, memory_order_release);
    return 0;
}

__attribute__((noinline))
int ring_dequeue(struct ring *r, uint64_t seq)
{
    uint64_t slot = seq % RING_SLOTS;
    while (atomic_load_explicit(&r->tail, memory_order_acquire) < seq) {
        if (atomic_load_explicit(&stop_flag, memory_order_relaxed))
            return -1;
        sched_yield();
    }
    return r->slots[slot] == seq ? 0 : -1;
}

static void *producer(void *arg)
{
    (void)arg;
    for (uint64_t seq = 1; seq <= 200000; seq++) {
        ring_enqueue(&ring, seq);
        (void)syscall(SYS_getpid);
        atomic_store_explicit(&produced, seq, memory_order_release);
        /* Force the consumer to wait and keep the event rate bounded. */
        usleep(500);
    }
    atomic_store_explicit(&stop_flag, 1, memory_order_release);
    return NULL;
}

static void *consumer(void *arg)
{
    (void)arg;
    for (uint64_t seq = 1; seq <= 200000; seq++) {
        while (atomic_load_explicit(&produced, memory_order_acquire) < seq) {
            if (atomic_load_explicit(&stop_flag, memory_order_relaxed))
                return NULL;
            sched_yield();
        }
        /* Make the ring residence time visible above the outlier gate. */
        usleep(300);
        (void)ring_dequeue(&ring, seq);
        atomic_store_explicit(&consumed, seq, memory_order_release);
    }
    return NULL;
}

int main(void)
{
    pthread_t prod, cons;
    memset(&ring, 0, sizeof(ring));
    atomic_store(&stop_flag, 0);
    if (pthread_create(&cons, NULL, consumer, NULL) != 0)
        return 1;
    if (pthread_create(&prod, NULL, producer, NULL) != 0)
        return 1;
    pthread_join(prod, NULL);
    atomic_store(&stop_flag, 1);
    pthread_join(cons, NULL);
    fprintf(stderr, "custom-ring-bench: produced=%llu consumed=%llu\n",
            (unsigned long long)atomic_load(&produced),
            (unsigned long long)atomic_load(&consumed));
    return 0;
}
