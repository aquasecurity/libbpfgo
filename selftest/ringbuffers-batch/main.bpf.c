//+build ignore

#include <vmlinux.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Missing from selftest/common/vmlinux.h; values from uapi/linux/bpf.h.
#define BPF_RB_NO_WAKEUP    (1ULL << 0)
#define BPF_RB_FORCE_WAKEUP (1ULL << 1)

#define MAX_BURST  512
#define MAX_RECORD 2048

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
    __u32 no_force; // ignore rb_idle: never force a wakeup
    __u32 ring2;    // submit to events2 instead of events
    __u32 wakeup;   // submit with flags 0: the kernel's adaptive wakeup
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} config SEC(".maps");

// Records bpf_ringbuf_output failed to submit (ring full), so a missing
// record is not blamed on the reader.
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

// Set by the reader through WakeWhenIdle while the ring is idle. It sits
// alone in its own section, so its offset in the map is 0.
__u32 rb_idle SEC(".data.idle") = 0;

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

        __u64 s = seq++;
        __u32 size = record_size(s) & (MAX_RECORD - 1);
        if (size < 16)
            return 0;

        *(__u64 *) buf = s;
        __u64 ns = ~s;
        __u32 tail = (size - 8) & (MAX_RECORD - 1);    // tail + 8 stays in buf
        __builtin_memcpy(buf + tail, &ns, sizeof(ns)); // may be unaligned

        __u64 flags = BPF_RB_NO_WAKEUP;
        if (cfg->wakeup)
            flags = 0;
        else if (!cfg->no_force && *(volatile __u32 *) &rb_idle)
            flags = BPF_RB_FORCE_WAKEUP;
        long ret = cfg->ring2 ? bpf_ringbuf_output(&events2, buf, size, flags)
                              : bpf_ringbuf_output(&events, buf, size, flags);
        if (ret < 0)
            __sync_fetch_and_add(fails, 1);
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
