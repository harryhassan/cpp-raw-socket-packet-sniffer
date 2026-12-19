#include <algorithm>
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace std;

int main() {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) {
        perror("Socket Creation Failed");
        return EXIT_FAILURE;
    }

    unsigned char buffer[65536];
    cout << "Listening for IPv4 TCP packets via raw socket...\n" << endl;

    while (true) {
        memset(buffer, 0, sizeof(buffer));
        ssize_t recv_size = recv(fd, buffer, sizeof(buffer), 0);
        if (recv_size <= 0) {
            perror("Receive failed on socket");
            close(fd);
            return EXIT_FAILURE;
        }

        if (recv_size < static_cast<ssize_t>(sizeof(struct iphdr))) {
            continue;
        }

        // Parse IPv4 header directly from packet buffer
        auto *ip = reinterpret_cast<struct iphdr *>(buffer);
        int ip_header_len = static_cast<int>(ip->ihl) * 4;

        if (ip_header_len < static_cast<int>(sizeof(struct iphdr)) ||
            recv_size < ip_header_len + static_cast<ssize_t>(sizeof(struct tcphdr))) {
            continue;
        }

        // Parse TCP header starting immediately after IP header
        auto *tcp = reinterpret_cast<struct tcphdr *>(buffer + ip_header_len);

        char src_ip[INET_ADDRSTRLEN];
        char dst_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &ip->saddr, src_ip, sizeof(src_ip));
        inet_ntop(AF_INET, &ip->daddr, dst_ip, sizeof(dst_ip));

        uint16_t src_port = ntohs(tcp->source);
        uint16_t dst_port = ntohs(tcp->dest);

        cout << "Received " << recv_size << " bytes | "
             << "Src IP: " << src_ip << ":" << src_port
             << " -> Dst IP: " << dst_ip << ":" << dst_port << endl;

        int dump_len = min(static_cast<int>(recv_size), 60);
        for (int i = 0; i < dump_len; i++) {
            printf("%02X ", buffer[i]);
            if ((i + 1) % 16 == 0) {
                printf("\n");
            }
        }
        if (dump_len % 16 != 0) {
            printf("\n");
        }
        printf("\n");
    }

    close(fd);
    return 0;
}