#ifndef __RB_BATCH_UNIT_H__
#define __RB_BATCH_UNIT_H__

#include <stdlib.h>
#include <sys/epoll.h>
#include <bpf/libbpf.h>

// libbpfgo.c below uses these instead of the real ones.
static void *unit_realloc(void *p, size_t size);
static int unit_consume(struct ring_buffer *rb);
static int unit_epoll_fd(const struct ring_buffer *rb);
#define realloc               unit_realloc
#define ring_buffer__consume  unit_consume
#define ring_buffer__epoll_fd unit_epoll_fd

#include "../../libbpfgo.c"

#undef realloc
#undef ring_buffer__consume
#undef ring_buffer__epoll_fd

// Go callbacks that libbpfgo.c refers to; nothing here calls them.
void loggerCallback(enum libbpf_print_level level, char *output) {}
void perfCallback(void *ctx, int cpu, void *data, __u32 size) {}
void perfLostCallback(void *ctx, int cpu, __u64 cnt) {}
int ringbufferCallback(void *ctx, void *data, size_t size)
{
    return 0;
}

#define MIB ((size_t) 1 << 20)

static int fail_realloc;
static int epoll_fd = -1; // an empty epoll set

// The fake ring: count records of size bytes, or of sizes[i] if set. Every
// byte of record i is i + 1.
static struct {
    struct rb_batch *b;
    size_t size;
    const size_t *sizes;
    int count;
    int next;
} ring;

static char record[MIB];

static void *unit_realloc(void *p, size_t size)
{
    return fail_realloc ? NULL : realloc(p, size);
}

static int unit_epoll_fd(const struct ring_buffer *rb)
{
    return epoll_fd;
}

static size_t record_len(int i)
{
    return ring.sizes ? ring.sizes[i] : ring.size;
}

// As libbpf does: moves past a record even if its callback fails.
static int unit_consume(struct ring_buffer *rb)
{
    int n = 0;
    while (ring.next < ring.count) {
        int i = ring.next++;
        memset(record, i + 1, record_len(i));
        int err = rb_batch_cb(ring.b, record, record_len(i));
        if (err < 0)
            return err;
        n++;
    }
    return n;
}

static void fill(struct rb_batch *b, size_t size, int count)
{
    ring.b = b;
    ring.size = size;
    ring.sizes = NULL;
    ring.count = count;
    ring.next = 0;
}

// Polls, after dropping the last batch as Go does once it copied it.
static int poll_max(struct rb_batch *b, size_t max)
{
    b->len = 0;
    return cgo_ring_buf_batch_poll(NULL, b, 0, max);
}

static int poll_batch(struct rb_batch *b)
{
    return poll_max(b, 4096);
}

// Polls a ring that holds one batch of about size bytes.
static int poll_bytes(struct rb_batch *b, size_t size)
{
    size_t rec = size < 64000 ? size : 64000;
    fill(b, rec, rec ? size / rec : 0);
    return poll_batch(b);
}

// Returns 1 if the block holds exactly records first..first+n-1, each with
// its header and zeroed padding.
static int holds(struct rb_batch *b, int first, int n)
{
    size_t off = 0;
    for (int i = first; i < first + n; i++) {
        size_t size = record_len(i);
        size_t end = RB_BATCH_HDR_SZ + (size + 7) / 8 * 8;
        __u32 hdr[2];
        if (off + end > b->len)
            return 0;
        memcpy(hdr, b->buf + off, sizeof(hdr));
        if (hdr[0] != size || hdr[1] != 0)
            return 0;
        for (size_t j = RB_BATCH_HDR_SZ; j < end; j++) {
            char want = j < RB_BATCH_HDR_SZ + size ? (char) (i + 1) : 0;
            if (b->buf[off + j] != want)
                return 0;
        }
        off += end;
    }
    return off == b->len;
}

// Each test returns 0, or the line of the check that failed.
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond))                                                                               \
            return __LINE__;                                                                       \
    } while (0)

static int test_layout(struct rb_batch *b)
{
    static const size_t sizes[] = {0, 1, 7, 8, 9, 2031, 0};
    fill(b, 0, 7);
    ring.sizes = sizes;
    CHECK(poll_batch(b) == 7);
    CHECK(!b->more);
    CHECK(holds(b, 0, 7));
    CHECK(poll_batch(b) == 0);
    CHECK(b->len == 0);
    return 0;
}

static int test_record_limit(struct rb_batch *b)
{
    fill(b, 100, 10);
    CHECK(poll_max(b, 4) == 4);
    CHECK(b->more && holds(b, 0, 4));
    CHECK(poll_max(b, 4) == 4);
    CHECK(b->more && holds(b, 4, 4));
    CHECK(poll_max(b, 4) == 2);
    CHECK(!b->more && holds(b, 8, 2));
    return 0;
}

// 64 records of 1 MiB and their headers are the first to reach 64 MiB.
static int test_byte_limit(struct rb_batch *b)
{
    fill(b, MIB, 70);
    CHECK(poll_batch(b) == 64);
    CHECK(b->more && holds(b, 0, 64));
    CHECK(b->len >= RB_BATCH_MAX_BYTES && b->len <= RB_BATCH_MAX_BYTES + MIB + 8);
    CHECK(poll_batch(b) == 6);
    CHECK(!b->more && holds(b, 64, 6));
    return 0;
}

// The first block, 64 KiB, takes 65 records of 1000 bytes. The one that needs
// a larger block is lost; those before and after it are not.
static int test_lost(struct rb_batch *b)
{
    fill(b, 1000, 100);
    CHECK(b->cap == 0);
    fail_realloc = 1;
    CHECK(poll_batch(b) == -ENOMEM); // not even the first block
    CHECK(b->lost == 1 && b->len == 0);
    fail_realloc = 0;
    CHECK(poll_max(b, 1) == 1);
    CHECK(b->cap == 65536 && holds(b, 1, 1));
    fail_realloc = 1;
    CHECK(poll_batch(b) == -ENOMEM);
    CHECK(b->lost == 2 && !b->more);
    CHECK(holds(b, 2, 65));
    fail_realloc = 0;
    CHECK(poll_batch(b) == 32);
    CHECK(b->lost == 2 && holds(b, 68, 32));
    return 0;
}

static int test_shrink(struct rb_batch *b)
{
    // An empty ring gives a burst's memory back at once.
    CHECK(poll_bytes(b, 60 * MIB) > 0);
    CHECK(b->cap >= 60 * MIB);
    CHECK(poll_bytes(b, 0) == 0);
    CHECK(b->cap == RB_BATCH_KEEP_BYTES);

    // Small batches do so after RB_BATCH_SHRINK_AFTER of them, and the batch
    // that shrinks the block is still whole.
    CHECK(poll_bytes(b, 60 * MIB) > 0);
    size_t cap = b->cap;
    for (int i = 1; i < RB_BATCH_SHRINK_AFTER; i++) {
        CHECK(poll_bytes(b, 2 * MIB) > 0);
        CHECK(b->cap == cap);
    }
    int n = poll_bytes(b, 2 * MIB);
    CHECK(n > 0 && holds(b, 0, n));
    CHECK(b->cap < cap && b->cap >= 2 * b->len);

    // The same load then neither shrinks nor grows it.
    cap = b->cap;
    for (int i = 0; i < 3 * RB_BATCH_SHRINK_AFTER; i++) {
        CHECK(poll_bytes(b, 2 * MIB) > 0);
        CHECK(b->cap == cap);
    }

    // Among small batches of mixed sizes the largest one counts, wherever it
    // comes, and only until the block shrinks.
    CHECK(poll_bytes(b, 60 * MIB) > 0);
    cap = b->cap;
    size_t peak = 0;
    for (int i = 1; i <= RB_BATCH_SHRINK_AFTER; i++) {
        CHECK(b->cap == cap);
        CHECK(poll_bytes(b, i == 3 ? 8 * MIB : 2 * MIB) > 0);
        if (i == 3)
            peak = b->len;
    }
    CHECK(b->cap < cap && b->cap >= 2 * peak);
    cap = b->cap;
    for (int i = 0; i < RB_BATCH_SHRINK_AFTER; i++)
        CHECK(poll_bytes(b, 2 * MIB) > 0);
    CHECK(b->cap < cap && b->cap >= 2 * b->len);

    // A large batch now and then keeps the block large.
    CHECK(poll_bytes(b, 60 * MIB) > 0);
    cap = b->cap;
    for (int i = 1; i < 4 * RB_BATCH_SHRINK_AFTER; i++) {
        CHECK(poll_bytes(b, i % 10 ? 2 * MIB : 40 * MIB) > 0);
        CHECK(b->cap == cap);
    }

    // A shrink that fails keeps the block, and the next one works.
    fail_realloc = 1;
    CHECK(poll_bytes(b, 0) == 0);
    fail_realloc = 0;
    CHECK(b->cap == cap && b->lost == 0);
    CHECK(poll_bytes(b, 0) == 0);
    CHECK(b->cap == RB_BATCH_KEEP_BYTES);
    return 0;
}

static int run_unit(void)
{
    static int (*const tests[])(struct rb_batch *) = {
        test_layout,
        test_record_limit,
        test_byte_limit,
        test_lost,
        test_shrink,
    };
    epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    CHECK(epoll_fd >= 0);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        struct rb_batch b = {0};
        int line = tests[i](&b);
        free(b.buf);
        if (line)
            return line;
    }
    close(epoll_fd);
    return 0;
}

#endif
