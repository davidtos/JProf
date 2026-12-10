/*
 * false_sharing_bench.c: pin two threads to different CPUs and make them
 * update adjacent volatile longs in one cache line.
 *
 * This is the native companion to FalseSharingBench.java.  It starts faster
 * than a JVM, needs no JVMTI agent, and is what the c2c VM gate uses to have a
 * live target that might exhibit HITM.  On TCG guests the perf c2c mechanism
 * is expected to be unavailable; on bare metal this produces the real
 * local/remote HITM signature.
 *
 * Build:
 *   cc -O2 -pthread -o false-sharing-bench bench-java/false_sharing_bench.c
 *
 * Usage:
 *   ./false-sharing-bench [seconds] [cpu_a] [cpu_b]
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    volatile long a;
    volatile long b;
} shared_pair;

typedef struct {
    shared_pair *pair;
    int first;
    int cpu;
    volatile int stop;
    volatile long ops;
} worker_state;

static int pin_to_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
}

static void *worker(void *arg) {
    worker_state *state = (worker_state *)arg;
    if (pin_to_cpu(state->cpu) != 0) {
        fprintf(stderr, "warning: could not pin tid to cpu %d\n", state->cpu);
    }
    long count = 0;
    while (!state->stop) {
        for (int i = 0; i < 1000000; i++) {
            // Read-modify-write is required: perf c2c attributes HITM to the
            // load side, so a store-only loop would not demonstrate bouncing.
            if (state->first) {
                state->pair->a = state->pair->a + 1;
            } else {
                state->pair->b = state->pair->b + 1;
            }
            count++;
        }
        state->ops = count;
    }
    return NULL;
}

int main(int argc, char **argv) {
    int seconds = argc > 1 ? atoi(argv[1]) : 30;
    int cpu_a = argc > 2 ? atoi(argv[2]) : 0;
    int cpu_b = argc > 3 ? atoi(argv[3]) : 1;
    if (seconds <= 0) {
        fprintf(stderr, "seconds must be positive\n");
        return 2;
    }

    static shared_pair pair;
    static worker_state left;
    static worker_state right;
    pthread_t left_thread, right_thread;

    left.pair = &pair;
    left.first = 1;
    left.cpu = cpu_a;
    right.pair = &pair;
    right.first = 0;
    right.cpu = cpu_b;

    printf("false-sharing-bench: pid=%d seconds=%d cpu_a=%d cpu_b=%d\n",
           (int)getpid(), seconds, cpu_a, cpu_b);
    fflush(stdout);

    if (pthread_create(&left_thread, NULL, worker, &left) != 0) {
        perror("pthread_create left");
        return 1;
    }
    if (pthread_create(&right_thread, NULL, worker, &right) != 0) {
        perror("pthread_create right");
        return 1;
    }

    for (int elapsed = 0; elapsed < seconds; elapsed++) {
        sleep(1);
        printf("ops: left=%ld right=%ld\n", left.ops, right.ops);
        fflush(stdout);
    }

    left.stop = 1;
    right.stop = 1;
    pthread_join(left_thread, NULL);
    pthread_join(right_thread, NULL);
    printf("false-sharing-bench: done left=%ld right=%ld\n", left.ops, right.ops);
    return 0;
}
