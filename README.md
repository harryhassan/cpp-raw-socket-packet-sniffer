# C++ Raw Socket Packet Sniffer & IPv4/TCP Header Analyzer

A Linux/WSL **raw-packet socket** (`AF_INET`, `SOCK_RAW`) sniffer and header analyzer suite written in **C++17** without `libpcap` or external parsing libraries.

> **Branch Overview:**
> - `main` — **Post-Lab Raw Socket Analyzers** (IPv4 checksum verification, rolling 60s protocol counters, TCP flags/sequence/port parsing, and Wireshark `.pcapng` cross-verification)
> - [`variant/inlab-raw-tcp-ttl`](../../tree/variant/inlab-raw-tcp-ttl) — **In-Lab Raw TCP, Multi-Protocol & TTL/Length Analyzers** (`task1_tcp_raw.cpp`, `task2_multi_raw.cpp`, `task3_ttl_len.cpp`)

---

## Problem Statement
Develop raw-socket packet capture tools on Linux/WSL using POSIX `AF_INET` `SOCK_RAW` sockets to manually parse network- and transport-layer headers:
1. **`post_lab_task1.cpp`**: Capture TCP, UDP, and ICMP packets, print per-packet **TTL**, **total length**, verify the **IPv4 header checksum** directly from the wire bytes, and report **rolling 60-second** per-protocol packet counts.
2. **`post_lab_task2.cpp`**: Extend header decoding to extract **TCP/UDP port numbers**, **TCP flags** (`SYN`, `ACK`, `FIN`, `PSH`, `RST`, etc.), and **sequence numbers**, alongside IPv4 checksum validation.
3. **`post_lab_task3.cpp`**: Cross-verify parsed output against a live **Wireshark capture** ([`captures/postlab3.pcapng`](captures/postlab3.pcapng)) to confirm accuracy of ports, flags, TTL, length, and sequence numbers.

---

## Output & Verification Screenshots

### Post-Lab Task 1 — IPv4 Checksum & Rolling 60s Packet Counters
![Post-Lab 1 Rolling Stats](docs/images/postlab1-rolling-stats.png)

### Post-Lab Task 2 — TCP Flags, Ports & Sequence Numbers
![Post-Lab 2 TCP Checksum and Flags](docs/images/postlab2-tcp-checksum-flags.png)

### Post-Lab Task 3 — Wireshark Cross-Verification
![Post-Lab 3 Wireshark Verification](docs/images/postlab3-wireshark-verification.png)
![Post-Lab 3 Output](docs/images/postlab3-output.png)

---

## Project Files
- Post-Lab Task 1 (Checksum + 60s Stats): [`src/post_lab_task1.cpp`](src/post_lab_task1.cpp)
- Post-Lab Task 2 (TCP Flags + Ports + Seq): [`src/post_lab_task2.cpp`](src/post_lab_task2.cpp)
- Post-Lab Task 3 (Wireshark Verification): [`src/post_lab_task3.cpp`](src/post_lab_task3.cpp)
- Wireshark Packet Capture: [`captures/postlab3.pcapng`](captures/postlab3.pcapng)
- Build Configuration: [`Makefile`](Makefile)

---

## Build & Run (Ubuntu / WSL)
Raw sockets require `CAP_NET_RAW` (`sudo`) on Linux/WSL2:

```bash
# Install build tools if needed
sudo apt update && sudo apt install -y build-essential

# Build all analyzers
make

# Run (Ctrl+C to exit gracefully and print summary)
sudo ./bin/post_lab_task1
sudo ./bin/post_lab_task2
sudo ./bin/post_lab_task3
```
