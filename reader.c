#include <linux/if_xdp.h>
#include <sys/socket.h>
#include <sys/mman.h>

#include <unistd.h>
#include <poll.h>

#include <stddef.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <bpf/btf.h>

#include <linux/if_ether.h>
#include <linux/udp.h>
#include <linux/ip.h>

#define IF_INDEX 2
#define QUEUE_ID 0

#define CHUNK_SIZE 4096
#define NUM_CHUNKS 4096
#define RING_SIZE  512

enum {
    RX,
    TX,
    FILL,
    COMPLETION
};

struct ring {
    void *base;
    volatile uint32_t *consumer;
    volatile uint32_t *producer;
    volatile struct xdp_desc *descriptor;
};

struct ring_type {
    const char *name;
    uint64_t type;
    uint64_t pg_offset;
    uint64_t desc_offset;
};

struct setup {
    void *umem;
    struct ring rings[4];
    int socket;
};


static const struct ring_type RING_TYPES[4] = {
    { .name = "rx", .type = XDP_RX_RING, .pg_offset = XDP_PGOFF_RX_RING , .desc_offset = offsetof(struct xdp_mmap_offsets, rx) },
    { .name = "tx", .type = XDP_TX_RING, .pg_offset = XDP_PGOFF_TX_RING , .desc_offset = offsetof(struct xdp_mmap_offsets, tx) },
    { .name = "fill", .type = XDP_UMEM_FILL_RING, .pg_offset = XDP_UMEM_PGOFF_FILL_RING , .desc_offset = offsetof(struct xdp_mmap_offsets, fr) },
    { .name = "completion", .type = XDP_UMEM_COMPLETION_RING, .pg_offset = XDP_UMEM_PGOFF_COMPLETION_RING , .desc_offset = offsetof(struct xdp_mmap_offsets, cr) },
};


static int create_socket(struct setup *setup) {

    /* Create XDP socket */

    int sock = socket(AF_XDP, SOCK_RAW, 0);
    if (sock < 0) {
        return -1;
    }

    /* Create UMEM area */

    size_t umem_size = CHUNK_SIZE * NUM_CHUNKS;
    void *umem = mmap(NULL, umem_size, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (umem == MAP_FAILED) {
        return -1;
    }

    struct xdp_umem_reg umem_reg = {
        .addr = (uint64_t)umem,
        .chunk_size = CHUNK_SIZE,
        .len = umem_size,
        .headroom = 0,
        .flags = 0
    };

    /* Register UMEM area */

    if (setsockopt(sock, SOL_XDP, XDP_UMEM_REG, &umem_reg, sizeof(umem_reg))) {
        return -1;
    }

    /* Register ring sizes  */

    const uint32_t ring_size = RING_SIZE;

    for (int i = 0; i < 4; i++) {
        if (setsockopt(sock, SOL_XDP, RING_TYPES[i].type, &ring_size, sizeof(ring_size))) {
            return -1;
        }
    }

    /* Get ring descriptor offsets */

    struct xdp_mmap_offsets offsets = {};
    socklen_t opt_size = sizeof(offsets);
    
    if (getsockopt(sock, SOL_XDP, XDP_MMAP_OFFSETS, &offsets, &opt_size)) {
        return -1;
    }

    struct ring rings[4];

    /* Allocate memory for rings */
    for (int i = 0; i < 4; i++) {
        struct ring_type ring_type = RING_TYPES[i];
        struct xdp_ring_offset offset;

        memcpy(&offset, (char*)(&offsets) + ring_type.desc_offset, sizeof(offset));

        void *ring_mmap = mmap(
            NULL,
            ring_size * sizeof(struct xdp_desc),
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_POPULATE,
            sock,
            ring_type.pg_offset
        );

        if (ring_mmap == MAP_FAILED) {
            return -1;
        }

        rings[i] = (struct ring) {
            .consumer = (uint32_t*)((char*)(ring_mmap) + offset.consumer),
            .producer = (uint32_t*)((char*)(ring_mmap) + offset.producer),
            .descriptor = (struct xdp_desc*)((char*)(ring_mmap) + offset.desc),
        };
    }

    /* Bind to a device */
    struct sockaddr_xdp addr = {
        .sxdp_family = AF_XDP,
        .sxdp_flags = 0,
        .sxdp_ifindex = IF_INDEX,
        .sxdp_queue_id = QUEUE_ID,
        .sxdp_shared_umem_fd = sock
    };

    if (bind(sock, (struct sockaddr*)(&addr), sizeof(addr))) {
        return -1;
    }

    *setup = (struct setup) {
        .rings = { rings[0], rings[1], rings[2], rings[3] },
        .socket = sock,
        .umem = umem
    };

    return 0;
}

static void fill_buffer(struct setup *setup) {
    struct ring fill = setup->rings[FILL];

    for (size_t i = 0; i < 200; i++) {
        fill.descriptor[i] = (struct xdp_desc) {
            .addr = i * CHUNK_SIZE,
            .len = CHUNK_SIZE,
            .options = 0
        };
        *fill.producer += 1;
    }

}


static int load_program(struct setup *setup, char *name) {
    
    struct bpf_object *object = bpf_object__open(name);
    if (object == NULL) {
        return -1;
    }

    if (bpf_object__load(object)) {
        return -1;
    }

    struct bpf_map *map = bpf_object__next_map(object, NULL);
    if (map == NULL) {
        return -1;
    }

    uint32_t key = QUEUE_ID;
    uint32_t value = setup->socket;
    if (bpf_map__update_elem(map, &key, sizeof(key), &value, sizeof(value), BPF_NOEXIST)) {
        return -1;
    }


    struct bpf_program *prog = bpf_object__next_program(object, NULL);
    if (!prog) {
        printf("failed to query for bpf program in loaded object\n");
        return -1;
    }

    struct bpf_link *link = bpf_program__attach_xdp(prog, IF_INDEX);
    if (!link) {
        perror("failed to attach");
        return -1;
    }

    return 0;
}


static void process_packet(char *base, size_t size) {
    struct ethhdr *eth = (struct ethhdr*)(base);
    struct iphdr *ip = (struct iphdr*)(eth + 1);
    struct udphdr *udp = (struct udphdr*)((uint32_t*)(ip) + ip->ihl);
    char *data = (char*)(udp + 1);
    size_t length = udp->len;


    printf("%.*s", (int)length, data);
}


static void do_recv(struct setup *setup) {
    
    struct ring rx = setup->rings[RX];

    while (*rx.consumer == *rx.producer) {
    }

    struct xdp_desc desc = rx.descriptor[*rx.consumer];
    *rx.consumer += 1;

    char *base = (char*)(setup->umem + desc.addr);
    process_packet(base, desc.len); 
}




int main(int argc, char **argv) {
    char *name = NULL;

    if (argc == 2) {
        name = argv[1];
    } else {
        name = "bin/xdp.o";
    }

    struct setup setup;
    int sock = create_socket(&setup);
    if (sock < 0) {
        perror("create_socket()");
        return 1;
    }

    if (load_program(&setup, name) < 0) {
        return 1;
    }

    fill_buffer(&setup);

    for (size_t i = 0; i < 100; i++) {
        do_recv(&setup);
    }

    close(setup.socket);

    return 0;
}