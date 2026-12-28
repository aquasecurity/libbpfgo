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

// Longer than the 2 instructions of the body the test gives it, so its line
// info points past that body.
SEC("tc")
int longer(struct __sk_buff *skb)
{
    __u32 n = skb->len;

    n += skb->protocol;
    n += skb->mark;

    return n;
}

static __noinline int twice(__u32 n)
{
    return n * 2;
}

// Its function info lists 2 functions: this one and twice.
SEC("tc")
int with_subprog(struct __sk_buff *skb)
{
    return twice(skb->len);
}

char LICENSE[] SEC("license") = "GPL";
