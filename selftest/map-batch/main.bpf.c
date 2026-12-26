//+build ignore

#include <vmlinux.h>

#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 4);
} tester SEC(".maps");

// From include/uapi/linux/bpf.h: selftest/common/vmlinux.h does not have it.
#define BPF_F_ZERO_SEED (1U << 6)

// collider is tester with a zero hash seed. The kernel then puts keys 8, 16, 21
// and 26 in the same one of its 4 hash buckets, so a batch lookup of fewer than
// 4 elements always gets ENOSPC. See BPFMapLow.GetValueBatch in libbpfgo.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_ZERO_SEED);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 4);
} collider SEC(".maps");

char LICENSE[] SEC("license") = "Dual BSD/GPL";
