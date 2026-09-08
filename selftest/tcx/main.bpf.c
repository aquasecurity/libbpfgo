//+build ignore

#include <vmlinux.h>

#include <bpf/bpf_helpers.h>

// TCX_NEXT comes from enum tcx_action_base in include/uapi/linux/bpf.h, which
// the selftest vmlinux.h predates. It hands the packet to the next program in
// the device's tcx chain, so these programs leave the traffic of lo untouched.
#define TCX_NEXT -1

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");
long ringbuffer_flags = 0;

// The section sets the expected attach type to BPF_TCX_INGRESS.
SEC("tcx/ingress")
int target(struct __sk_buff *skb)
{
    int *process;

    // Reserve space on the ringbuffer for the sample
    process = bpf_ringbuf_reserve(&events, sizeof(int), ringbuffer_flags);
    if (!process) {
        return TCX_NEXT;
    }

    *process = 2021;

    bpf_ringbuf_submit(process, ringbuffer_flags);
    return TCX_NEXT;
}

// The legacy section leaves the expected attach type unset. The test sets it
// to BPF_TCX_EGRESS with SetExpectedAttachType before loading the object.
SEC("tc")
int target_egress(struct __sk_buff *skb)
{
    return TCX_NEXT;
}

// The legacy section leaves the expected attach type unset, so AttachTCX must
// refuse this program.
SEC("tc")
int legacy_tc(struct __sk_buff *skb)
{
    return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
