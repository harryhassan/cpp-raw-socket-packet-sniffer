#include <algorithm>
#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace std;
using namespace std::chrono;

static void print_window_stats(int window_num, uint64_t tcp_cnt, uint64_t udp_cnt, uint64_t icmp_cnt) {
    uint64_t total = tcp_cnt + udp_cnt + icmp_cnt;
    cout << "\n--- [60s Window #" << window_num << " Summary] ---\n"
         << "TCP : " << tcp_cnt << "\n"
         << "UDP : " << udp_cnt << "\n"
         << "ICMP: " << icmp_cnt << "\n"
         << "Total (60s window): " << total << "\n"
         << "---------------------------------\n" << endl;
}

int main() {
    int tcp_fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    int udp_fd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    int icmp_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

    if (tcp_fd < 0 || udp_fd < 0 || icmp_fd < 0) {
        perror("Raw socket creation failed (run with sudo)");
        if (tcp_fd >= 0) close(tcp_fd);
        if (udp_fd >= 0) close(udp_fd);
        if (icmp_fd >= 0) close(icmp_fd);
        return EXIT_FAILURE;
    }

    int max_fd = max({tcp_fd, udp_fd, icmp_fd});
    unsigned char buffer[65536];

    uint64_t tcp_count = 0;
    uint64_t udp_count = 0;
    uint64_t icmp_count = 0;
    int window_num = 1;

    auto window_start = steady_clock::now();
    cout << "Monitoring IPv4 TCP, UDP, and ICMP across 60-second windows...\n" << endl;

    while (true) {
        auto now = steady_clock::now();
        auto elapsed = duration_cast<seconds>(now - window_start);

        if (elapsed.count() >= 60) {
            print_window_stats(window_num, tcp_count, udp_count, icmp_count);
            window_num++;
            tcp_count = 0;
            udp_count = 0;
            icmp_count = 0;
            window_start = steady_clock::now();
            now = window_start;
            elapsed = seconds(0);
        }

        int remaining_sec = static_cast<int>(60 - elapsed.count());
        if (remaining_sec <= 0) {
            remaining_sec = 1;
        }

        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(tcp_fd, &readfds);
        FD_SET(udp_fd, &readfds);
        FD_SET(icmp_fd, &readfds);

        struct timeval tv;
        tv.tv_sec = remaining_sec;
        tv.tv_usec = 0;

        int ready = select(max_fd + 1, &readfds, nullptr, nullptr, &tv);
        if (ready < 0) {
            perror("select() failed");
            break;
        }

        if (ready == 0) {
            continue;
        }

        int sockets[3] = {tcp_fd, udp_fd, icmp_fd};
        const char *labels[3] = {"TCP", "UDP", "ICMP"};
        uint8_t expected_proto[3] = {IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP};

        for (int i = 0; i < 3; i++) {
            if (!FD_ISSET(sockets[i], &readfds)) {
                continue;
            }

            memset(buffer, 0, sizeof(buffer));
            ssize_t recv_size = recv(sockets[i], buffer, sizeof(buffer), 0);
            if (recv_size <= 0) {
                perror("recv() failed");
                continue;
            }

            if (recv_size < static_cast<ssize_t>(sizeof(struct iphdr))) {
                continue;
            }

            auto *ip = reinterpret_cast<struct iphdr *>(buffer);
            uint8_t proto = ip->protocol;

            char src_ip[INET_ADDRSTRLEN];
            char dst_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ip->saddr, src_ip, sizeof(src_ip));
            inet_ntop(AF_INET, &ip->daddr, dst_ip, sizeof(dst_ip));

            if (proto == IPPROTO_TCP && expected_proto[i] == IPPROTO_TCP) {
                tcp_count++;
            } else if (proto == IPPROTO_UDP && expected_proto[i] == IPPROTO_UDP) {
                udp_count++;
            } else if (proto == IPPROTO_ICMP && expected_proto[i] == IPPROTO_ICMP) {
                icmp_count++;
            }

            auto sec_into_window = duration_cast<seconds>(steady_clock::now() - window_start).count();
            cout << "[W" << window_num << " | " << setw(2) << sec_into_window << "s/60s] "
                 << setw(4) << labels[i] << " (proto=" << static_cast<int>(proto) << ") "
                 << recv_size << "B | " << src_ip << " -> " << dst_ip
                 << " || Running (60s): TCP=" << tcp_count
                 << ", UDP=" << udp_count
                 << ", ICMP=" << icmp_count << endl;
        }
    }

    close(tcp_fd);
    close(udp_fd);
    close(icmp_fd);
    return 0;
}