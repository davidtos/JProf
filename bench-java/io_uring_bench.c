/*
 * Raw io_uring I/O workload for the jprof Phase 3 gate.
 *
 * This intentionally has no liburing dependency: the target guest ships a JDK
 * and busybox but not liburing, and driving io_uring through Java 25 FFM would
 * require a native shim anyway.  It uses io_uring_setup/io_uring_enter plus the
 * mmap'ed SQ/CQ rings directly, so it produces real io_uring tracepoints:
 *
 *   fast: buffered (page-cache) 4 KiB reads, high rate, no block I/O
 *   slow: O_DIRECT reads (and periodic fsync) with a large transfer size and a
 *         rate cap, so completions are genuinely slow and issue block I/O
 *
 * Usage:
 *   io_uring_bench --file /work/io-test.bin --mode fast --duration 20
 *   io_uring_bench --file /work/io-test.bin --mode slow --duration 20 \
 *                  --size 1048576 --rate 100 --fsync-every 50
 *
 * Prints "READY" to stdout once the ring is set up, then a final summary to
 * stderr when the duration expires.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

struct ring {
    int fd;
    unsigned *sq_head;
    unsigned *sq_tail;
    unsigned *sq_ring_mask;
    unsigned *sq_ring_entries;
    unsigned *sq_array;
    struct io_uring_sqe *sqes;
    unsigned *cq_head;
    unsigned *cq_tail;
    unsigned *cq_ring_mask;
    struct io_uring_cqe *cqes;
    unsigned entries;
    size_t sq_ring_sz;
    size_t cq_ring_sz;
    void *sq_ptr;
    void *cq_ptr;
};

struct args {
    const char *file;
    const char *mode;
    int duration_sec;
    unsigned entries;
    size_t size;
    int direct;
    unsigned fsync_every;
    unsigned rate;
    unsigned long long seed;
};

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static uint64_t now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t rng_next(uint64_t *state)
{
    uint64_t x = *state;

    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static long io_uring_enter(int fd, unsigned to_submit, unsigned min_complete,
                           unsigned flags)
{
    return syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL,
                   0);
}

static int ring_setup(struct ring *ring, unsigned entries)
{
    struct io_uring_params p;
    size_t sq_ring_sz;
    size_t cq_ring_sz;

    memset(ring, 0, sizeof(*ring));
    memset(&p, 0, sizeof(p));
    ring->fd = (int)syscall(__NR_io_uring_setup, entries, &p);
    if (ring->fd < 0) {
        perror("io_uring_setup");
        return -1;
    }

    sq_ring_sz = p.sq_off.array + p.sq_entries * sizeof(unsigned);
    cq_ring_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (cq_ring_sz > sq_ring_sz)
            sq_ring_sz = cq_ring_sz;
        cq_ring_sz = sq_ring_sz;
    }

    ring->sq_ptr = mmap(NULL, sq_ring_sz, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE, ring->fd,
                        IORING_OFF_SQ_RING);
    if (ring->sq_ptr == MAP_FAILED) {
        perror("mmap SQ ring");
        return -1;
    }
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        ring->cq_ptr = ring->sq_ptr;
    } else {
        ring->cq_ptr = mmap(NULL, cq_ring_sz, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_POPULATE, ring->fd,
                            IORING_OFF_CQ_RING);
        if (ring->cq_ptr == MAP_FAILED) {
            perror("mmap CQ ring");
            return -1;
        }
    }
    ring->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe),
                      PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                      ring->fd, IORING_OFF_SQES);
    if (ring->sqes == MAP_FAILED) {
        perror("mmap SQEs");
        return -1;
    }

    ring->sq_head = (unsigned *)((char *)ring->sq_ptr + p.sq_off.head);
    ring->sq_tail = (unsigned *)((char *)ring->sq_ptr + p.sq_off.tail);
    ring->sq_ring_mask =
        (unsigned *)((char *)ring->sq_ptr + p.sq_off.ring_mask);
    ring->sq_ring_entries =
        (unsigned *)((char *)ring->sq_ptr + p.sq_off.ring_entries);
    ring->sq_array = (unsigned *)((char *)ring->sq_ptr + p.sq_off.array);
    ring->cq_head = (unsigned *)((char *)ring->cq_ptr + p.cq_off.head);
    ring->cq_tail = (unsigned *)((char *)ring->cq_ptr + p.cq_off.tail);
    ring->cq_ring_mask =
        (unsigned *)((char *)ring->cq_ptr + p.cq_off.ring_mask);
    ring->cqes = (struct io_uring_cqe *)((char *)ring->cq_ptr + p.cq_off.cqes);
    ring->entries = p.sq_entries;
    ring->sq_ring_sz = sq_ring_sz;
    ring->cq_ring_sz = cq_ring_sz;
    return 0;
}

static void ring_destroy(struct ring *ring)
{
    if (ring->sqes && ring->sqes != MAP_FAILED)
        munmap(ring->sqes, ring->entries * sizeof(struct io_uring_sqe));
    if (ring->sq_ptr && ring->sq_ptr != MAP_FAILED)
        munmap(ring->sq_ptr, ring->sq_ring_sz);
    if (ring->cq_ptr && ring->cq_ptr != MAP_FAILED &&
        ring->cq_ptr != ring->sq_ptr)
        munmap(ring->cq_ptr, ring->cq_ring_sz);
    if (ring->fd >= 0)
        close(ring->fd);
}

static int ring_submit_read(struct ring *ring, int fd, void *buf, size_t size,
                            off_t offset, uint64_t user_data)
{
    unsigned tail = *ring->sq_tail;
    unsigned index = tail & *ring->sq_ring_mask;
    struct io_uring_sqe *sqe = &ring->sqes[index];

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_READ;
    sqe->fd = fd;
    sqe->addr = (uint64_t)(uintptr_t)buf;
    sqe->len = (uint32_t)size;
    sqe->off = (uint64_t)offset;
    sqe->user_data = user_data;
    ring->sq_array[index] = index;
    __sync_synchronize();
    *ring->sq_tail = tail + 1;
    return 0;
}

static int ring_submit_fsync(struct ring *ring, int fd, uint64_t user_data)
{
    unsigned tail = *ring->sq_tail;
    unsigned index = tail & *ring->sq_ring_mask;
    struct io_uring_sqe *sqe = &ring->sqes[index];

    memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_FSYNC;
    sqe->fd = fd;
    sqe->user_data = user_data;
    ring->sq_array[index] = index;
    __sync_synchronize();
    *ring->sq_tail = tail + 1;
    return 0;
}

static int parse_args(int argc, char **argv, struct args *args)
{
    int i;

    memset(args, 0, sizeof(*args));
    args->entries = 64;
    args->size = 4096;
    args->duration_sec = 20;
    args->seed = 0x9e3779b97f4a7c15ULL;
    args->mode = "fast";

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--file") && i + 1 < argc)
            args->file = argv[++i];
        else if (!strcmp(argv[i], "--mode") && i + 1 < argc)
            args->mode = argv[++i];
        else if (!strcmp(argv[i], "--duration") && i + 1 < argc)
            args->duration_sec = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--entries") && i + 1 < argc)
            args->entries = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--size") && i + 1 < argc)
            args->size = (size_t)strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--direct") && i + 1 < argc)
            args->direct = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--fsync-every") && i + 1 < argc)
            args->fsync_every = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--rate") && i + 1 < argc)
            args->rate = (unsigned)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc)
            args->seed = (unsigned)strtoul(argv[++i], NULL, 0);
        else {
            fprintf(stderr, "unknown argument %s\n", argv[i]);
            return -1;
        }
    }
    if (!args->file) {
        fprintf(stderr, "--file is required\n");
        return -1;
    }
    if (args->entries == 0 || args->entries > 4096) {
        fprintf(stderr, "--entries must be in 1..4096\n");
        return -1;
    }
    if (args->size == 0 || args->size > (1u << 24)) {
        fprintf(stderr, "--size must be in 1..16777216\n");
        return -1;
    }
    if (!strcmp(args->mode, "slow")) {
        if (args->direct == 0)
            args->direct = 1;
        if (args->entries > 16)
            args->entries = 16;
        if (args->fsync_every == 0)
            args->fsync_every = 64;
    }
    return 0;
}

static int run_main(int argc, char **argv)
{
    struct args args;
    struct ring ring;
    int fd;
    int fsync_fd = -1;
    struct stat st;
    void *buf = NULL;
    uint64_t rng_state;
    uint64_t seq = 0;
    uint64_t completed = 0;
    uint64_t errors = 0;
    uint64_t start;
    uint64_t next_rate_check;
    int fast;

    if (parse_args(argc, argv, &args) < 0)
        return 2;
    fast = strcmp(args.mode, "fast") == 0;

    if (stat(args.file, &st) < 0) {
        perror("stat --file");
        return 2;
    }
    if ((size_t)st.st_size < args.size) {
        fprintf(stderr, "file is smaller than --size\n");
        return 2;
    }

    fd = open(args.file, O_RDONLY | (args.direct ? O_DIRECT : 0));
    if (fd < 0) {
        perror("open read fd");
        return 2;
    }
    if (!fast) {
        fsync_fd = open(args.file, O_RDONLY);
        if (fsync_fd < 0) {
            perror("open fsync fd");
            return 2;
        }
    }
    if (posix_memalign(&buf, 4096, args.size) != 0) {
        perror("posix_memalign");
        return 2;
    }
    memset(buf, 0, args.size);

    /* Pre-warm the page cache in fast mode so reads really hit cache. */
    if (fast) {
        char *warm = malloc(1 << 20);
        ssize_t n;
        off_t off = 0;

        if (warm) {
            while ((n = pread(fd, warm, 1 << 20, off)) > 0) {
                off += n;
                if (off + (off_t)(1 << 20) > st.st_size)
                    break;
            }
            free(warm);
        }
    }

    if (ring_setup(&ring, args.entries) < 0)
        return 2;

    rng_state = args.seed;
    printf("READY mode=%s direct=%d entries=%u size=%zu rate=%u\n", args.mode,
           args.direct, ring.entries, args.size, args.rate);
    fflush(stdout);

    start = now_ns();
    next_rate_check = start;
    while (!stop_requested) {
        uint64_t elapsed = now_ns() - start;
        unsigned batch = ring.entries;
        unsigned i;

        if (args.duration_sec > 0 &&
            elapsed >= (uint64_t)args.duration_sec * 1000000000ULL)
            break;

        if (args.rate > 0 && batch > 4)
            batch = 4;
        if (!fast && batch > 2)
            batch = 2;

        for (i = 0; i < batch; i++) {
            uint64_t r = rng_next(&rng_state);
            off_t max_off = (off_t)(st.st_size - (off_t)args.size);
            off_t off = max_off > 0 ? (off_t)(r % (uint64_t)max_off) : 0;

            /* O_DIRECT offsets/sizes must be block aligned. */
            if (args.direct) {
                off &= ~(off_t)4095;
                if (off + (off_t)args.size > st.st_size)
                    off = (st.st_size - (off_t)args.size) & ~(off_t)4095;
            }
            if (args.fsync_every && (seq % args.fsync_every) == 0)
                ring_submit_fsync(&ring, fsync_fd, seq);
            else
                ring_submit_read(&ring, fd, buf, args.size, off, seq);
            seq++;
        }

        if (io_uring_enter(ring.fd, batch, batch, IORING_ENTER_GETEVENTS) < 0) {
            perror("io_uring_enter");
            errors++;
            break;
        }

        for (i = 0; i < batch; i++) {
            unsigned head = *ring.cq_head;
            struct io_uring_cqe *cqe;

            if (head == *ring.cq_tail)
                break;
            cqe = &ring.cqes[head & *ring.cq_ring_mask];
            if (cqe->res < 0) {
                if (cqe->res != -EAGAIN)
                    errors++;
            }
            completed++;
            __sync_synchronize();
            *ring.cq_head = head + 1;
        }

        if (args.rate > 0) {
            uint64_t target_ns =
                (uint64_t)args.rate ? (uint64_t)args.rate : 1;
            uint64_t expected =
                start + (completed * 1000000000ULL) / target_ns;

            next_rate_check = now_ns();
            if (expected > next_rate_check) {
                uint64_t sleep_ns = expected - next_rate_check;
                struct timespec ts = {
                    .tv_sec = (time_t)(sleep_ns / 1000000000ULL),
                    .tv_nsec = (long)(sleep_ns % 1000000000ULL),
                };
                nanosleep(&ts, NULL);
            }
        }
    }

    fprintf(stderr,
            "io_uring_bench: mode=%s completed=%llu errors=%llu elapsed_ms=%llu\n",
            args.mode, (unsigned long long)completed,
            (unsigned long long)errors,
            (unsigned long long)((now_ns() - start) / 1000000ULL));
    ring_destroy(&ring);
    free(buf);
    close(fd);
    if (fsync_fd >= 0)
        close(fsync_fd);
    return errors == 0 ? 0 : 1;
}

/*
 * Shared-library entry point used by bench-java/IoBench.java through Java FFM.
 * A single space-separated argument string keeps the FFM descriptor tiny.
 */
int jprof_iobench_run(const char *spec)
{
    char *copy;
    char *saveptr = NULL;
    char *token;
    char *argv[64];
    int argc = 0;

    if (!spec)
        return 2;
    copy = strdup(spec);
    if (!copy)
        return 2;
    argv[argc++] = (char *)"io_uring_bench";
    for (token = strtok_r(copy, " \t", &saveptr); token;
         token = strtok_r(NULL, " \t", &saveptr)) {
        if (argc >= (int)(sizeof(argv) / sizeof(argv[0])) - 1)
            break;
        argv[argc++] = token;
    }
    argc = run_main(argc, argv);
    free(copy);
    return argc;
}

int main(int argc, char **argv)
{
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    return run_main(argc, argv);
}
