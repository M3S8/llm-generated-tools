#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int parse_mac(const char *s, unsigned char mac[6]) {
    int v[6], n = 0;
    if (sscanf(s, "%x:%x:%x:%x:%x:%x%n",
               &v[0],&v[1],&v[2],&v[3],&v[4],&v[5],&n) != 6 &&
        sscanf(s, "%x-%x-%x-%x-%x-%x%n",
               &v[0],&v[1],&v[2],&v[3],&v[4],&v[5],&n) != 6) {
        return -1;
    }
    if ((size_t)n != strlen(s)) return -1;
    for (int i = 0; i < 6; i++) {
        if (v[i] < 0 || v[i] > 0xff) return -1;
        mac[i] = (unsigned char)v[i];
    }
    return 0;
}

static void usage(const char *p) {
    fprintf(stderr,
        "usage: %s [-b broadcast] [-p port] <mac>\n"
        "  -b  broadcast address (default 255.255.255.255)\n"
        "  -p  UDP port (default 9)\n"
        "  mac formats: AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF\n", p);
}

int main(int argc, char **argv) {
    const char *bcast = "255.255.255.255";
    int port = 9, opt;

    while ((opt = getopt(argc, argv, "b:p:h")) != -1) {
        switch (opt) {
            case 'b': bcast = optarg; break;
            case 'p': port = atoi(optarg); break;
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 2;
        }
    }
    if (optind >= argc) { usage(argv[0]); return 2; }

    unsigned char mac[6];
    if (parse_mac(argv[optind], mac) < 0) {
        fprintf(stderr, "invalid mac: %s\n", argv[optind]);
        return 2;
    }

    unsigned char pkt[102];
    memset(pkt, 0xff, 6);
    for (int i = 0; i < 16; i++) memcpy(pkt + 6 + i*6, mac, 6);

    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { perror("socket"); return 1; }

    int on = 1;
    if (setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) < 0) {
        perror("setsockopt"); close(s); return 1;
    }

    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, bcast, &a.sin_addr) != 1) {
        fprintf(stderr, "invalid broadcast: %s\n", bcast);
        close(s); return 2;
    }

    if (sendto(s, pkt, sizeof(pkt), 0, (struct sockaddr*)&a, sizeof(a)) < 0) {
        perror("sendto"); close(s); return 1;
    }

    close(s);
    printf("sent magic packet to %02x:%02x:%02x:%02x:%02x:%02x via %s:%d\n",
           mac[0],mac[1],mac[2],mac[3],mac[4],mac[5], bcast, port);
    return 0;
}
