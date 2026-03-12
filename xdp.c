#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
// #include <bpf/bpf.h>


static unsigned short htons(unsigned short x) {
    return __builtin_bswap16(x);
}

#define ETH_P_IP 0x0800
#define PORT 12345

char _license[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_XSKMAP);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 64);
} xsks_map SEC(".maps");



SEC("xdp")
int my_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;

    // I will look for very specific packets, UDP over IPv4 only

    if (data + sizeof(*eth) > data_end) {
        return XDP_PASS;
    }

    if (eth->h_proto != htons(ETH_P_IP)) {
        return XDP_PASS;
    }

    struct iphdr *ip = (struct iphdr*)((char*)(eth) + sizeof(*eth));

    if ((void*)(ip) + sizeof(*ip) > data_end) {
        return XDP_PASS;
    }
    
    if (ip->protocol != IPPROTO_UDP) {
        return XDP_PASS;
    }

    if ((void*)(ip) + ip->ihl > data_end) {
        return XDP_PASS;
    }

    struct udphdr *udp = (struct udphdr*)((char*)(ip) + ip->ihl * 4);

    if ((void*)(udp) + sizeof(*udp) > data_end) {
        return XDP_PASS;
    }
    
    if (udp->dest != htons(PORT)) {
        return XDP_PASS;
    }

    uint32_t queue_index = ctx->rx_queue_index;
    
    

    if (bpf_map_lookup_elem(&xsks_map, &queue_index)) {
        // bpf_printk("Sending to %u", queue_index);
        return bpf_redirect_map(&xsks_map, queue_index, 0);
    } {
        // bpf_printk("Too bad, I can't redirect it anywhere");
    }


    return XDP_PASS;
}