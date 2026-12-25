//+build ignore

#include <vmlinux.h>

#include <bpf/bpf_helpers.h>

// Returns 1 as built: the test replaces its instructions with ones that
// return 7.
SEC("tc")
int replaced(struct __sk_buff *skb)
{
    return 1;
}

static long count(__u32 index, void *ctx)
{
    (*(__u32 *) ctx)++;
    return 0;
}

// Never loaded. It takes the address of a subprogram (bpf_loop), which libbpf
// relocates while preparing even in a program that does not load, and the
// test replaces its instructions after that.
SEC("tc")
int not_loaded(struct __sk_buff *skb)
{
    __u32 n = 0;

    bpf_loop(skb->len, count, &n, 0);

    return n;
}

char LICENSE[] SEC("license") = "GPL";
