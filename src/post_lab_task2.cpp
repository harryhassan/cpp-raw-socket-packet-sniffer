#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sstream>
#include <string>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace std;
using namespace std::chrono;

namespace {
atomic<bool> g_running{true};

void handle_sigint(int) {
    g_running.store(false);
}

uint16_t compute_ipv4_checksum(const struct iphdr *ip, size_t header_len) {
    const auto *words = reinterpret_cast<const uint16_t *>(ip);
    size_t num_words = header_len / sizeof(uint16_t);
    size_t check_word_idx = offsetof(struct iphdr, check) / sizeof(uint16_t);

    uint32_t sum = 0;
    for (size_t i = 0; i < num_words; i++) {
        if (i == check_word_idx) {
            continue;
        }
        sum += ntohs(words[i]);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum);
}

string format_tcp_flags(const struct tcphdr *tcp) {
    string flags;
    if (tcp->syn) flags += "S";
    if (tcp->ack) flags += "A";
    if (tcp->fin) flags += "F";
    if (tcp->rst) flags += "R";
    if (tcp->psh) flags += "P";
    return flags.empty() ? "-" : flags;
}

string format_l4_details(uint8_t proto, const unsigned char *l4_ptr, size_t l4_len) {
    ostringstream oss;
    if (proto == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
        const auto *tcp = reinterpret_cast<const struct tcphdr *>(l4_ptr);
        uint16_t sport = ntohs(tcp->th_sport);
        uint16_t dport = ntohs(tcp->th_dport);
        uint32_t seq = ntohl(tcp->th_seq);
        oss << sport << " -> " << dport
            << " [flags=" << format_tcp_flags(tcp) << ", seq=" << seq << "]";
    } else if (proto == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
        const auto *udp = reinterpret_cast<const struct udphdr *>(l4_ptr);
        uint16_t sport = ntohs(udp->uh_sport);
        uint16_t dport = ntohs(udp->uh_dport);
        uint16_t ulen = ntohs(udp->uh_ulen);
        oss << sport << " -> " << dport << " [ulen=" << ulen << "]";
    } else if (proto == IPPROTO_ICMP && l4_len >= sizeof(struct icmphdr)) {
        const auto *icmp = reinterpret_cast<const struct icmphdr *>(l4_ptr);
        oss << "type=" << static_cast<unsigned>(icmp->type)
            << " code=" << static_cast<unsigned>(icmp->code);
        if (icmp->type == ICMP_ECHO || icmp->type == ICMP_ECHOREPLY) {
            oss << " id=" << ntohs(icmp->un.echo.id)
                << " seq=" << ntohs(icmp->un.echo.sequence);
        }
    } else {
        oss << "(short/unknown L4 header)";
    }
    return oss.str();
}

void print_window_summary(int win_num, uint64_t tcp_c, uint64_t udp_c, uint64_t icmp_c, uint64_t bad_csum_c) {
    cout << "\n[Window #" << win_num << " (60s)] TCP=" << tcp_c
         << " | UDP=" << udp_c
         << " | ICMP=" << icmp_c
         << " | Total=" << (tcp_c + udp_c + icmp_c)
         << " | BadIPv4Csum=" << bad_csum_c << "\n" << endl;
}
} // namespace

int main() {
    signal(SIGINT, handle_sigint);

    int tcp_fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    int udp_fd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
    int icmp_fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

    if (tcp_fd < 0 || udp_fd < 0 || icmp_fd < 0) {
        perror("socket() failed (run with sudo)");
        if (tcp_fd >= 0) close(tcp_fd);
        if (udp_fd >= 0) close(udp_fd);
        if (icmp_fd >= 0) close(icmp_fd);
        return EXIT_FAILURE;
    }

    int max_fd = max({tcp_fd, udp_fd, icmp_fd});
    unsigned char buf[65536];

    uint64_t tcp_cnt = 0, udp_cnt = 0, icmp_cnt = 0, bad_csum_cnt = 0;
    int win_num = 1;
    auto win_start = steady_clock::now();

    cout << "Capturing IPv4 TCP/UDP/ICMP with L4/ICMP header details & IPv4 checksum check...\n" << endl;

    while (g_running.load()) {
        auto now = steady_clock::now();
        auto elapsed_sec = duration_cast<seconds>(now - win_start).count();

        if (elapsed_sec >= 60) {
            print_window_summary(win_num++, tcp_cnt, udp_cnt, icmp_cnt, bad_csum_cnt);
            tcp_cnt = udp_cnt = icmp_cnt = bad_csum_cnt = 0;
            win_start = steady_clock::now();
            elapsed_sec = 0;
        }

        int wait_sec = max(1, static_cast<int>(60 - elapsed_sec));
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(tcp_fd, &rfds);
        FD_SET(udp_fd, &rfds);
        FD_SET(icmp_fd, &rfds);

        timeval tv{wait_sec, 0};
        int ready = select(max_fd + 1, &rfds, nullptr, nullptr, &tv);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("select() failed");
            break;
        }
        if (ready == 0) continue;

        int fds[3] = {tcp_fd, udp_fd, icmp_fd};
        const char *proto_name[3] = {"TCP", "UDP", "ICMP"};
        uint8_t proto_id[3] = {IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP};

        for (int i = 0; i < 3; i++) {
            if (!FD_ISSET(fds[i], &rfds)) continue;

            ssize_t n = recv(fds[i], buf, sizeof(buf), 0);
            if (n < static_cast<ssize_t>(sizeof(struct iphdr))) continue;

            const auto *ip = reinterpret_cast<const struct iphdr *>(buf);
            if (ip->protocol != proto_id[i]) continue;

            size_t ihl_bytes = static_cast<size_t>(ip->ihl) * 4;
            if (ihl_bytes < sizeof(struct iphdr) || static_cast<size_t>(n) < ihl_bytes) {
                continue;
            }

            uint16_t pkt_csum = ntohs(ip->check);
            uint16_t calc_csum = compute_ipv4_checksum(ip, ihl_bytes);
            bool csum_valid = (pkt_csum == calc_csum);

            if (proto_id[i] == IPPROTO_TCP) tcp_cnt++;
            else if (proto_id[i] == IPPROTO_UDP) udp_cnt++;
            else if (proto_id[i] == IPPROTO_ICMP) icmp_cnt++;

            if (!csum_valid) bad_csum_cnt++;

            char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ip->saddr, src, sizeof(src));
            inet_ntop(AF_INET, &ip->daddr, dst, sizeof(dst));

            uint16_t tot_len = ntohs(ip->tot_len);
            const unsigned char *l4_ptr = buf + ihl_bytes;
            size_t l4_len = static_cast<size_t>(n) - ihl_bytes;
            string l4_info = format_l4_details(proto_id[i], l4_ptr, l4_len);

            auto sec_in_win = duration_cast<seconds>(steady_clock::now() - win_start).count();

            cout << "[W" << win_num << " " << setw(2) << sec_in_win << "s] "
                 << setw(4) << proto_name[i] << " "
                 << src << " -> " << dst << " | " << l4_info
                 << " | ttl=" << static_cast<unsigned>(ip->ttl)
                 << " | tot_len=" << tot_len
                 << " | csum=" << (csum_valid ? "OK" : "FAIL")
                 << " | 60s(T=" << tcp_cnt << ", U=" << udp_cnt << ", I=" << icmp_cnt << ")\n";
        }
    }

    print_window_summary(win_num, tcp_cnt, udp_cnt, icmp_cnt, bad_csum_cnt);
    close(tcp_fd);
    close(udp_fd);
    close(icmp_fd);
    return 0;
}