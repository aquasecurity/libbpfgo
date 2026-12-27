//+build ignore

#include <vmlinux.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Missing from selftest/common/vmlinux.h; values from uapi/linux/bpf.h.
#define BPF_RB_NO_WAKEUP    (1ULL << 0)
#define BPF_RB_FORCE_WAKEUP (1ULL << 1)
#define BPF_RB_AVAIL_DATA   0
#define BPF_F_MMAPABLE      (1U << 10)

#define MAX_BURST  512
#define MAX_RECORD 2048
#define MAX_EDGE   32   // keep in sync with edgeCount in main.go
#define MAX_STRAND 4300 // more than one batch; keep in sync with maxStrand in main.go

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

// A second ring, for two readers that share one channel.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} events2 SEC(".maps");

struct config {
    __u32 tgid;     // only this process triggers records
    __u32 count;    // records per getppid() call
    __u32 no_force; // ignore rb_idle[0]: never force a wakeup
    __u32 ring2;    // submit to events2 instead of events
    __u32 wakeup;   // submit with flags 0: the kernel's adaptive wakeup
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} config SEC(".maps");

// Not 0 if bpf_ringbuf_output failed to submit records (ring full), so a
// missing record is not blamed on the reader. The increment is not atomic, so
// this is a lower bound: recent clang (seen with 21) compiles an atomic one
// to a fetch-and-add that needs Linux 5.12, and run.sh allows 5.8.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} out_fails SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8[MAX_RECORD + 8]);
} scratch SEC(".maps");

struct strand_config {
    __u32 first;  // records to submit once, in the gap; strand clears it
    __u32 refill; // records to submit after every later poll
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct strand_config);
} strand_config SEC(".maps");

// An array that user space can map like global data, but that is not global
// data: WakeWhenIdle must refuse it.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(map_flags, BPF_F_MMAPABLE);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} mmapable SEC(".maps");

// Set by the reader through WakeWhenIdle while the ring is idle. The array
// sits alone in its own section, so word i is at offset 4 * i in the map. The
// programs read word 0; word 1 is for a reader given an offset that is not 0.
__u32 rb_idle[2] SEC(".data.idle") = {};

__u64 seq = 0;

// Gives the object a .rodata map, which WakeWhenIdle must refuse: it is
// mapped read-only.
const volatile __u32 max_burst = MAX_BURST;

// A record is [seq][...][~seq], with a size that varies with seq and is
// mostly not a multiple of 8, so the reader can check order, length, both
// ends and alignment of every record.
static __always_inline __u32 record_size(__u64 s)
{
    return 16 + s * 37 % 2017; // 16..2032
}

// Writes the next record to buf, MAX_RECORD + 8 bytes long, and returns its
// size. clang knows the range of record_size and would drop the masks, but
// older verifiers (seen on 5.13) do not and need them: barrier_var hides the
// range from clang.
static __always_inline __u32 next_record(__u8 *buf)
{
    __u64 s = seq++;
    __u32 size = record_size(s);
    barrier_var(size);
    size &= MAX_RECORD - 1;
    __u32 tail = size - 8;
    barrier_var(tail);
    tail &= MAX_RECORD - 1; // tail + 8 stays in buf

    *(__u64 *) buf = s;
    __u64 ns = ~s;
    __builtin_memcpy(buf + tail, &ns, sizeof(ns)); // may be unaligned
    return size;
}

SEC("tp/syscalls/sys_enter_getppid")
int trigger(void *ctx)
{
    __u32 zero = 0;
    struct config *cfg = bpf_map_lookup_elem(&config, &zero);
    if (!cfg || (bpf_get_current_pid_tgid() >> 32) != cfg->tgid)
        return 0;

    __u8 *buf = bpf_map_lookup_elem(&scratch, &zero);
    __u64 *fails = bpf_map_lookup_elem(&out_fails, &zero);
    if (!buf || !fails)
        return 0;

    for (__u32 i = 0; i < MAX_BURST; i++) {
        if (i >= cfg->count || i >= max_burst)
            break;

        __u32 size = next_record(buf);
        __u64 flags = BPF_RB_NO_WAKEUP;
        if (cfg->wakeup)
            flags = 0;
        else if (!cfg->no_force && *(volatile __u32 *) &rb_idle[0])
            flags = BPF_RB_FORCE_WAKEUP;
        long ret = cfg->ring2 ? bpf_ringbuf_output(&events2, buf, size, flags)
                              : bpf_ringbuf_output(&events, buf, size, flags);
        if (ret < 0)
            *fails += 1;
    }
    return 0;
}

// Attached to the return of cgo_ring_buf_batch_poll. After a poll that found
// the ring empty, and before the reader sets the idle flag, submits records
// without a wakeup, as producers that come in that gap do. With refill it goes
// on after every poll, so the reader never finds the ring empty.
SEC("uretprobe")
int strand(void *ctx)
{
    __u32 zero = 0;
    struct config *cfg = bpf_map_lookup_elem(&config, &zero);
    struct strand_config *scfg = bpf_map_lookup_elem(&strand_config, &zero);
    __u64 *fails = bpf_map_lookup_elem(&out_fails, &zero);
    __u8 *buf = bpf_map_lookup_elem(&scratch, &zero);
    if (!cfg || !scfg || !fails || !buf)
        return 0;
    if ((bpf_get_current_pid_tgid() >> 32) != cfg->tgid)
        return 0;

    __u32 count = scfg->first;
    if (count) {
        if (*(volatile __u32 *) &rb_idle[0] || bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA))
            return 0;
        scfg->first = 0;
    } else {
        count = scfg->refill;
    }

    for (__u32 i = 0; i < MAX_STRAND; i++) {
        if (i >= count)
            break;
        __u32 size = next_record(buf);
        if (bpf_ringbuf_output(&events, buf, size, BPF_RB_NO_WAKEUP) < 0)
            *fails += 1;
    }
    return 0;
}

// Submits, by turns, an 8-byte record holding its index, an empty record,
// and a reservation it discards. The last one is an empty record.
SEC("tp/syscalls/sys_enter_getuid")
int edge(void *ctx)
{
    __u32 zero = 0;
    struct config *cfg = bpf_map_lookup_elem(&config, &zero);
    __u64 *fails = bpf_map_lookup_elem(&out_fails, &zero);
    if (!cfg || !fails || (bpf_get_current_pid_tgid() >> 32) != cfg->tgid)
        return 0;

    for (__u32 i = 0; i < MAX_EDGE; i++) {
        __u64 v = i;
        long ret = 0;
        if (i % 3 == 2) {
            __u64 *r = bpf_ringbuf_reserve(&events, 5 * sizeof(v), 0);
            if (r)
                bpf_ringbuf_discard(r, BPF_RB_NO_WAKEUP);
            else
                ret = -1;
        } else if (i % 3 == 1) {
            ret = bpf_ringbuf_output(&events, &v, 0, BPF_RB_NO_WAKEUP);
        } else {
            ret = bpf_ringbuf_output(&events, &v, sizeof(v), BPF_RB_NO_WAKEUP);
        }
        if (ret < 0)
            *fails += 1;
    }
    return 0;
}

// Bytes in events that its reader has not consumed, as of the last getgid().
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} unread SEC(".maps");

SEC("tp/syscalls/sys_enter_getgid")
int query(void *ctx)
{
    __u32 zero = 0;
    struct config *cfg = bpf_map_lookup_elem(&config, &zero);
    __u64 *bytes = bpf_map_lookup_elem(&unread, &zero);
    if (cfg && bytes && (bpf_get_current_pid_tgid() >> 32) == cfg->tgid)
        *bytes = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
