# C++ Raw Socket Sniffers — In-Lab TCP, Multi-Protocol & TTL/Length Analyzers

> Part of the **[C++ Raw Socket Packet Sniffer & IPv4/TCP Header Analyzer](../../tree/main)** repository (see `main` for post-lab checksum verification and Wireshark captures).

---

## Problem Statement
1. **`task1_tcp_raw.cpp`**: Open a raw IPv4 TCP socket (`AF_INET`, `SOCK_RAW`, `IPPROTO_TCP`) to capture live TCP packets and print parsed IPv4/TCP header details.
2. **`task2_multi_raw.cpp`**: Capture across **TCP, UDP, and ICMP** simultaneously using `select()` and print rolling 60-second protocol summary windows.
3. **`task3_ttl_len.cpp`**: Extend packet inspection to decode and display each packet's **Time To Live (`ttl`)** and **Total Length (`tot_len`)** with graceful `SIGINT` shutdown.

---

## Output Screenshots

### Task 1 — Raw TCP Packet Capture
![Task 1 TCP Raw](docs/images/task1-tcp-raw.png)

### Task 2 — Multi-Protocol Capture (TCP / UDP / ICMP)
![Task 2 Multi-Protocol](docs/images/task2-multi-protocol.png)

### Task 3 — TTL & Total Length Parsing
![Task 3 TTL and Length](docs/images/task3-ttl-length.png)

---

## Project Files
- Task 1 (TCP Raw Socket): [`src/task1_tcp_raw.cpp`](src/task1_tcp_raw.cpp)
- Task 2 (Multi-Protocol + 60s Window): [`src/task2_multi_raw.cpp`](src/task2_multi_raw.cpp)
- Task 3 (TTL & Total Length): [`src/task3_ttl_len.cpp`](src/task3_ttl_len.cpp)
- Build Configuration: [`Makefile`](Makefile)

---

## Build & Run (Ubuntu / WSL)
```bash
make
sudo ./bin/task1_tcp_raw
sudo ./bin/task2_multi_raw
sudo ./bin/task3_ttl_len
```
