#include "libbpfgo.h"
#include <sys/epoll.h>
#include <limits.h>
#include <sys/eventfd.h>
#include <unistd.h>

extern void loggerCallback(enum libbpf_print_level level, char *output);
extern void perfCallback(void *ctx, int cpu, void *data, __u32 size);
extern void perfLostCallback(void *ctx, int cpu, __u64 cnt);
extern int ringbufferCallback(void *ctx, void *data, size_t size);

int libbpf_print_fn(enum libbpf_print_level level, // libbpf print level
                    const char *format,            // format used for the msg
                    va_list args)                  // args used by format
{
    int ret;
    size_t len;
    char *out;
    va_list check;

    va_copy(check, args);
    ret = vsnprintf(NULL, 0, format, check); // get output length
    va_end(check);

    if (ret < 0)
        return ret;

    len = ret + 1; // add 1 for NUL
    out = malloc(len);
    if (!out)
        return -ENOMEM;

    va_copy(check, args);
    ret = vsnprintf(out, len, format, check);
    va_end(check);

    if (ret > 0)
        loggerCallback(level, out);

    free(out);

    return ret;
}

void cgo_libbpf_set_print_fn()
{
    libbpf_set_print(libbpf_print_fn);
}

struct user_ring_buffer *cgo_init_user_ring_buf(int map_fd)
{
    struct user_ring_buffer *rb;

    rb = user_ring_buffer__new(map_fd, NULL);
    if (!rb) {
        int saved_errno = errno;
        fprintf(stderr, "Failed to initialize user ring buffer: %s\n", strerror(errno));
        errno = saved_errno;

        return NULL;
    }

    return rb;
}

struct ring_buffer *cgo_init_ring_buf(int map_fd, uintptr_t ctx)
{
    struct ring_buffer *rb;

    rb = ring_buffer__new(map_fd, ringbufferCallback, (void *) ctx, NULL);
    if (!rb) {
        int saved_errno = errno;
        fprintf(stderr, "Failed to initialize ring buffer: %s\n", strerror(errno));
        errno = saved_errno;

        return NULL;
    }

    return rb;
}

int cgo_add_ring_buf(struct ring_buffer *rb, int map_fd, uintptr_t ctx)
{
    int ret = ring_buffer__add(rb, map_fd, ringbufferCallback, (void *) ctx);
    if (ret != 0) {
        int saved_errno = errno;
        fprintf(stderr, "Failed to add ring buffer: %s\n", strerror(errno));
        errno = saved_errno;

        return ret;
    }

    return ret;
}

struct perf_buffer *cgo_init_perf_buf(int map_fd, int page_cnt, uintptr_t ctx)
{
    struct perf_buffer_opts pb_opts = {};
    struct perf_buffer *pb = NULL;

    pb_opts.sz = sizeof(struct perf_buffer_opts);

    pb = perf_buffer__new(map_fd, page_cnt, perfCallback, perfLostCallback, (void *) ctx, &pb_opts);
    if (!pb) {
        int saved_errno = errno;
        fprintf(stderr, "Failed to initialize perf buffer: %s\n", strerror(errno));
        errno = saved_errno;

        return NULL;
    }

    return pb;
}

void cgo_bpf_map__initial_value(struct bpf_map *map, void *value)
{
    size_t psize;
    const void *data;

    data = bpf_map__initial_value(map, &psize);
    if (!data)
        return;

    memcpy(value, data, psize);
}

int cgo_bpf_prog_attach_cgroup_legacy(int prog_fd,   // eBPF program file descriptor
                                      int target_fd, // cgroup directory file descriptor
                                      int type)      // BPF_CGROUP_INET_{INGRESS,EGRESS}, ...
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.target_fd = target_fd;
    attr.attach_bpf_fd = prog_fd;
    attr.attach_type = type;
    attr.attach_flags = BPF_F_ALLOW_MULTI; // or BPF_F_ALLOW_OVERRIDE

    return syscall(__NR_bpf, BPF_PROG_ATTACH, &attr, sizeof(attr));
}

int cgo_bpf_prog_detach_cgroup_legacy(int prog_fd,   // eBPF program file descriptor
                                      int target_fd, // cgroup directory file descriptor
                                      int type)      // BPF_CGROUP_INET_{INGRESS,EGRESS}, ...
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.target_fd = target_fd;
    attr.attach_bpf_fd = prog_fd;
    attr.attach_type = type;

    return syscall(__NR_bpf, BPF_PROG_DETACH, &attr, sizeof(attr));
}

struct bpf_link *cgo_bpf_program__attach_uprobe_multi(
    struct bpf_program *prog,
    pid_t pid,
    const char *binary_path,
    const char *func_pattern,
    const unsigned long *offsets, // bpf_uprobe_multi_opts.offsets
    const __u64 *cookies,         // bpf_uprobe_multi_opts.cookies
    size_t cnt,                   // bpf_uprobe_multi_opts.cnt
    bool retprobe                 // bpf_uprobe_multi_opts.retprobe
)
{
    struct bpf_uprobe_multi_opts opts = {};
    opts.sz = sizeof(opts);
    opts.offsets = offsets;
    opts.cookies = cookies;
    opts.cnt = cnt;
    opts.retprobe = retprobe;

    return bpf_program__attach_uprobe_multi(prog, pid, binary_path, func_pattern, &opts);
}

struct bpf_link *cgo_bpf_program__attach_uprobe_opts(struct bpf_program *prog,
                                                     pid_t pid,
                                                     const char *binary_path,
                                                     size_t func_offset,
                                                     size_t ref_ctr_offset,
                                                     __u64 bpf_cookie,
                                                     bool retprobe)
{
    struct bpf_uprobe_opts opts = {};
    opts.sz = sizeof(opts);
    opts.ref_ctr_offset = ref_ctr_offset;
    opts.bpf_cookie = bpf_cookie;
    opts.retprobe = retprobe;

    return bpf_program__attach_uprobe_opts(prog, pid, binary_path, func_offset, &opts);
}

//
// struct handlers
//

struct bpf_iter_attach_opts *cgo_bpf_iter_attach_opts_new(__u32 map_fd,
                                                          enum bpf_cgroup_iter_order order,
                                                          __u32 cgroup_fd,
                                                          __u64 cgroup_id,
                                                          __u32 tid,
                                                          __u32 pid,
                                                          __u32 pid_fd)
{
    union bpf_iter_link_info *linfo;
    linfo = calloc(1, sizeof(*linfo));
    if (!linfo)
        return NULL;

    linfo->map.map_fd = map_fd;
    linfo->cgroup.order = order;
    linfo->cgroup.cgroup_fd = cgroup_fd;
    linfo->cgroup.cgroup_id = cgroup_id;
    linfo->task.tid = tid;
    linfo->task.pid = pid;
    linfo->task.pid_fd = pid_fd;

    struct bpf_iter_attach_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts) {
        free(linfo);
        return NULL;
    }

    opts->sz = sizeof(*opts);
    opts->link_info_len = sizeof(*linfo);
    opts->link_info = linfo;

    return opts;
}

void cgo_bpf_iter_attach_opts_free(struct bpf_iter_attach_opts *opts)
{
    if (!opts)
        return;

    free(opts->link_info);
    free(opts);
}

struct bpf_test_run_opts *cgo_bpf_test_run_opts_new(const void *data_in,
                                                    void *data_out,
                                                    __u32 data_size_in,
                                                    __u32 data_size_out,
                                                    const void *ctx_in,
                                                    void *ctx_out,
                                                    __u32 ctx_size_in,
                                                    __u32 ctx_size_out,
                                                    int repeat,
                                                    __u32 flags,
                                                    __u32 cpu,
                                                    __u32 batch_size)
{
    struct bpf_test_run_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts)
        return NULL;

    opts->sz = sizeof(*opts);
    opts->data_in = data_in;
    opts->data_out = data_out;
    opts->data_size_in = data_size_in;
    opts->data_size_out = data_size_out;
    opts->ctx_in = ctx_in;
    opts->ctx_out = ctx_out;
    opts->ctx_size_in = ctx_size_in;
    opts->ctx_size_out = ctx_size_out;
    opts->repeat = repeat;
    opts->flags = flags;
    opts->cpu = cpu;
    opts->batch_size = batch_size;

    return opts;
}

void cgo_bpf_test_run_opts_free(struct bpf_test_run_opts *opts)
{
    if (!opts)
        return;

    free(opts);
}

struct bpf_object_open_opts *cgo_bpf_object_open_opts_new(const char *btf_file_path,
                                                          const char *kconfig_path,
                                                          const char *bpf_obj_name,
                                                          __u32 kernel_log_level)
{
    struct bpf_object_open_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts)
        return NULL;

    opts->sz = sizeof(*opts);
    opts->btf_custom_path = btf_file_path;
    opts->kconfig = kconfig_path;
    opts->object_name = bpf_obj_name;
    opts->kernel_log_level = kernel_log_level;

    return opts;
}

void cgo_bpf_object_open_opts_free(struct bpf_object_open_opts *opts)
{
    free(opts);
}

struct bpf_map_create_opts *cgo_bpf_map_create_opts_new(__u32 btf_fd,
                                                        __u32 btf_key_type_id,
                                                        __u32 btf_value_type_id,
                                                        __u32 btf_vmlinux_value_type_id,
                                                        __u32 inner_map_fd,
                                                        __u32 map_flags,
                                                        __u64 map_extra,
                                                        __u32 numa_node,
                                                        __u32 map_ifindex)
{
    struct bpf_map_create_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts)
        return NULL;

    opts->sz = sizeof(*opts);
    opts->btf_fd = btf_fd;
    opts->btf_key_type_id = btf_key_type_id;
    opts->btf_value_type_id = btf_value_type_id;
    opts->btf_vmlinux_value_type_id = btf_vmlinux_value_type_id;
    opts->inner_map_fd = inner_map_fd;
    opts->map_flags = map_flags;
    opts->map_extra = map_extra;
    opts->numa_node = numa_node;
    opts->map_ifindex = map_ifindex;

    return opts;
}

void cgo_bpf_map_create_opts_free(struct bpf_map_create_opts *opts)
{
    free(opts);
}

struct bpf_map_batch_opts *cgo_bpf_map_batch_opts_new(__u64 elem_flags, __u64 flags)
{
    struct bpf_map_batch_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts)
        return NULL;

    opts->sz = sizeof(*opts);
    opts->elem_flags = elem_flags;
    opts->flags = flags;

    return opts;
}

void cgo_bpf_map_batch_opts_free(struct bpf_map_batch_opts *opts)
{
    free(opts);
}

struct bpf_map_info *cgo_bpf_map_info_new()
{
    struct bpf_map_info *info;
    info = calloc(1, sizeof(*info));
    if (!info)
        return NULL;

    return info;
}

__u32 cgo_bpf_map_info_size()
{
    return sizeof(struct bpf_map_info);
}

void cgo_bpf_map_info_free(struct bpf_map_info *info)
{
    free(info);
}

struct bpf_tc_opts *cgo_bpf_tc_opts_new(
    int prog_fd, __u32 flags, __u32 prog_id, __u32 handle, __u32 priority)
{
    struct bpf_tc_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts)
        return NULL;

    opts->sz = sizeof(*opts);
    opts->prog_fd = prog_fd;
    opts->flags = flags;
    opts->prog_id = prog_id;
    opts->handle = handle;
    opts->priority = priority;

    return opts;
}

void cgo_bpf_tc_opts_free(struct bpf_tc_opts *opts)
{
    free(opts);
}

struct bpf_tc_hook *cgo_bpf_tc_hook_new()
{
    struct bpf_tc_hook *hook;
    hook = calloc(1, sizeof(*hook));
    if (!hook)
        return NULL;

    hook->sz = sizeof(*hook);

    return hook;
}

void cgo_bpf_tc_hook_free(struct bpf_tc_hook *hook)
{
    free(hook);
}

struct bpf_kprobe_opts *cgo_bpf_kprobe_opts_new(__u64 bpf_cookie,
                                                size_t offset,
                                                bool retprobe,
                                                int attach_mode)
{
    struct bpf_kprobe_opts *opts;
    opts = calloc(1, sizeof(*opts));
    if (!opts)
        return NULL;

    opts->sz = sizeof(*opts);
    opts->bpf_cookie = bpf_cookie;
    opts->offset = offset;
    opts->retprobe = retprobe;
    opts->attach_mode = attach_mode;

    return opts;
}

void cgo_bpf_kprobe_opts_free(struct bpf_kprobe_opts *opts)
{
    free(opts);
}

//
// struct getters
//

// bpf_map_info

__u32 cgo_bpf_map_info_type(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->type;
}

__u32 cgo_bpf_map_info_id(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->id;
}

__u32 cgo_bpf_map_info_key_size(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->key_size;
}

__u32 cgo_bpf_map_info_value_size(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->value_size;
}

__u32 cgo_bpf_map_info_max_entries(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->max_entries;
}

__u32 cgo_bpf_map_info_map_flags(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->map_flags;
}

char *cgo_bpf_map_info_name(struct bpf_map_info *info)
{
    if (!info)
        return NULL;

    return info->name;
}

__u32 cgo_bpf_map_info_ifindex(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->ifindex;
}

__u32 cgo_bpf_map_info_btf_vmlinux_value_type_id(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->btf_vmlinux_value_type_id;
}

__u64 cgo_bpf_map_info_netns_dev(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->netns_dev;
}

__u64 cgo_bpf_map_info_netns_ino(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->netns_ino;
}

__u32 cgo_bpf_map_info_btf_id(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->btf_id;
}

__u32 cgo_bpf_map_info_btf_key_type_id(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->btf_key_type_id;
}

__u32 cgo_bpf_map_info_btf_value_type_id(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->btf_value_type_id;
}

__u64 cgo_bpf_map_info_map_extra(struct bpf_map_info *info)
{
    if (!info)
        return 0;

    return info->map_extra;
}

// bpf_tc_opts

int cgo_bpf_tc_opts_prog_fd(struct bpf_tc_opts *opts)
{
    if (!opts)
        return 0;

    return opts->prog_fd;
}

__u32 cgo_bpf_tc_opts_flags(struct bpf_tc_opts *opts)
{
    if (!opts)
        return 0;

    return opts->flags;
}

__u32 cgo_bpf_tc_opts_prog_id(struct bpf_tc_opts *opts)
{
    if (!opts)
        return 0;

    return opts->prog_id;
}

__u32 cgo_bpf_tc_opts_handle(struct bpf_tc_opts *opts)
{
    if (!opts)
        return 0;

    return opts->handle;
}

__u32 cgo_bpf_tc_opts_priority(struct bpf_tc_opts *opts)
{
    if (!opts)
        return 0;

    return opts->priority;
}

struct bpf_xdp_attach_opts *cgo_bpf_xdp_attach_opts_new(__u32 fd)
{
    struct bpf_xdp_attach_opts *opts;
    opts = calloc(1, sizeof(*opts));

    if (!opts)
        return NULL;
    opts->sz = sizeof(*opts);
    opts->old_prog_fd = fd;

    return opts;
}

void cgo_bpf_xdp_attach_opts_free(struct bpf_xdp_attach_opts *opts)
{
    free(opts);
}

// A batch stops growing once it holds this many bytes, so its length
// always fits the C int that C.GoBytes takes: a record is under 1 GiB.
#define RB_BATCH_MAX_BYTES (64 << 20)

// Returned by the callback once the batch is full. Any negative return ends
// ring_buffer__consume (libbpf 1.0 and later) after moving the consumer past
// that record, which the batch already holds; b->full tells this apart from
// a real error.
#define RB_BATCH_FULL (-E2BIG)

static int rb_batch_cb(void *ctx, void *data, size_t size)
{
    struct rb_batch *b = ctx;
    // An entry is an 8-byte header ([u32 size][u32 0]) and the record
    // padded to 8 bytes, so every record keeps the 8-byte alignment the
    // kernel gives it in the ring.
    size_t padded = (size + 7) & ~(size_t) 7;
    size_t need = b->len + RB_BATCH_HDR_SZ + padded;
    if (need > b->cap) {
        size_t cap = b->cap ? b->cap : 65536;
        while (cap < need)
            cap *= 2;
        char *buf = realloc(b->buf, cap);
        if (!buf) {
            // libbpf moves past the record anyway: it is lost, count it
            b->lost++;
            return -ENOMEM;
        }
        b->buf = buf;
        b->cap = cap;
    }
    __u32 hdr[2] = {size, 0};
    memcpy(b->buf + b->len, hdr, sizeof(hdr));
    memcpy(b->buf + b->len + RB_BATCH_HDR_SZ, data, size);
    memset(b->buf + b->len + RB_BATCH_HDR_SZ + size, 0, padded - size);
    b->len = need;
    b->n++;
    if (b->n >= b->max || b->len >= RB_BATCH_MAX_BYTES) {
        b->full = 1;
        return RB_BATCH_FULL;
    }
    return 0;
}

// A block up to this size is kept for the life of the reader.
#define RB_BATCH_KEEP_BYTES (1 << 20)
// Batches in a row that must use at most a quarter of a larger block before
// it shrinks, so a steady load does not shrink and grow it in turns.
#define RB_BATCH_SHRINK_AFTER 16

// Gives back the memory a burst left in the block: at once when the ring is
// empty, else after RB_BATCH_SHRINK_AFTER small batches. The current batch
// stays in the block.
static void rb_batch_shrink(struct rb_batch *b)
{
    if (b->cap <= RB_BATCH_KEEP_BYTES)
        return;
    if (b->len > b->cap / 4) {
        b->small = 0;
        b->peak = 0;
        return;
    }
    if (b->len > b->peak)
        b->peak = b->len;
    if (b->len && ++b->small < RB_BATCH_SHRINK_AFTER)
        return;
    size_t cap = RB_BATCH_KEEP_BYTES;
    while (b->len && cap < 2 * b->peak)
        cap *= 2;
    b->small = 0;
    b->peak = 0;
    char *buf = realloc(b->buf, cap);
    if (!buf)
        return; // the larger block is still valid
    b->buf = buf;
    b->cap = cap;
}

// Opens the ring and adds an eventfd to its epoll set, so Stop can end a
// wait at once. Only cgo_ring_buf_batch_poll waits on that set: libbpf's
// ring_buffer__poll would read the eventfd as a ring.
struct ring_buffer *cgo_init_ring_buf_batch(int map_fd, struct rb_batch *b)
{
    int saved_errno;
    struct epoll_event ev = {.events = EPOLLIN};
    struct ring_buffer *rb = ring_buffer__new(map_fd, rb_batch_cb, b, NULL);
    if (!rb) {
        saved_errno = errno;
        fprintf(stderr, "Failed to initialize ring buffer: %s\n", strerror(errno));
        errno = saved_errno;
        return NULL;
    }
    b->stop_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (b->stop_fd < 0)
        goto err;
    if (epoll_ctl(ring_buffer__epoll_fd(rb), EPOLL_CTL_ADD, b->stop_fd, &ev) < 0)
        goto err;
    return rb;
err:
    saved_errno = errno;
    if (b->stop_fd >= 0)
        close(b->stop_fd);
    ring_buffer__free(rb);
    errno = saved_errno;
    return NULL;
}

void cgo_free_ring_buf_batch(struct ring_buffer *rb, struct rb_batch *b)
{
    ring_buffer__free(rb);
    close(b->stop_fd);
    free(b->buf);
    free(b);
}

// Wakes a poll waiting in epoll_wait (Stop), or clears that wakeup (Poll).
void cgo_ring_buf_batch_wake(struct rb_batch *b)
{
    __u64 one = 1;
    if (write(b->stop_fd, &one, sizeof(one)) < 0) {
        // EAGAIN: the counter is full, so a wakeup is already pending
    }
}

void cgo_ring_buf_batch_clear_wake(struct rb_batch *b)
{
    __u64 v;
    if (read(b->stop_fd, &v, sizeof(v)) < 0) {
        // EAGAIN: no wakeup pending
    }
}

// Producers write without waking us (BPF_RB_NO_WAKEUP) unless a lot of data
// is pending, so an epoll timeout is the normal path: always consume after
// it. Consume at most max records, or RB_BATCH_MAX_BYTES, so a busy ring
// still returns to Go. The callback enforces both limits, so this needs only
// ring_buffer__consume (libbpf 0.0.9), not ring_buffer__consume_n (1.5). A
// batch cut short by either limit sets b->more: the ring still holds
// records, so the next poll should not wait. Returns the records gathered,
// or -errno.
int cgo_ring_buf_batch_poll(struct ring_buffer *rb, struct rb_batch *b, int timeout_ms, size_t max)
{
    struct epoll_event ev;
    if (epoll_wait(ring_buffer__epoll_fd(rb), &ev, 1, timeout_ms) < 0 && errno != EINTR)
        return -errno;
    b->n = 0;
    b->max = max ? max : 1;
    b->full = 0;
    b->more = 0;
    int ret = ring_buffer__consume(rb);
    if (b->full) {
        ret = b->n > INT_MAX ? INT_MAX : (int) b->n;
        b->more = 1;
    }
    rb_batch_shrink(b);
    return ret;
}
