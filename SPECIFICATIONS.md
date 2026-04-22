# DNSBOMB Lab — Technical Specifications

This document provides a detailed explanation of the DNSBOMB (CVE-2024-25617) simulation architecture, component roles, and the underlying mechanism of the pulsing DoS attack.

---

## 1. Attack Theory: The Three Phases
The DNSBOMB attack exploits standard DNS mechanisms to accumulate queries and release them in a concentrated burst (pulse).

1.  **Ka-me (Accumulate):** The attacker sends a stream of spoofed DNS queries to a recursive resolver. The queries appear to come from the **Target IP**. The resolver forwards these queries to an authoritative nameserver.
2.  **Ha-me (Amplify):** The attacker-controlled authoritative nameserver deliberately **delays** its response. Because the resolver has "Query Aggregation" enabled, it holds all identical pending queries from the "attacker" (target) in a queue, waiting for that single upstream answer.
3.  **HA!!! (Concentrate):** Once the nameserver finally responds, the resolver "fast-returns" all accumulated responses simultaneously to the spoofed Target IP. This converts a low-rate stream of queries into a high-bandwidth UDP pulse.

---

## 2. Lab Architecture

The lab is contained within a private Docker bridge network (`172.30.0.0/24`).

### Network Configuration (`docker-compose.yml`)
- **Subnet:** `172.30.0.0/24`
- **Security Bypass:** The `rp_filter` (Reverse Path Filtering) is disabled via `sysctls` on all containers. This is critical because Linux/Docker normally drops packets if the source IP (Target) doesn't match the actual interface it arrived on. Disabling this allows the "spoofed" queries to reach the reflector.

---

## 3. Component Deep-Dive

### A. The Attacker (`172.30.0.2`)
- **Files:** `attacker/Dockerfile`, `attacker/dnsbomb.py`
- **Role:** Orchestrates the attack.
- **Mechanism:** Uses **Scapy** to craft raw UDP packets. It generates DNS queries where the `IP Source` is set to the Target (`172.30.0.4`) and the `IP Destination` is the Reflector.
- **Aggregation Trigger:** It uses a random subdomain (e.g., `xyz.bomb.lab`) for each round to bypass the Reflector's cache and force an upstream lookup.

### B. The Reflector (`172.30.0.3`)
- **Files:** `reflector/Dockerfile`, `reflector/unbound.conf`, `reflector/local-zone.conf`
- **Role:** The vulnerable recursive resolver (Unbound).
- **Configuration:**
    - `edns-buffer-size: 4096`: Allows large UDP responses, increasing the **Size Amplification**.
    - `discard-timeout: 60000`: Prevents Unbound from dropping the "old" queries while waiting for our slow nameserver.
    - `do-not-query-localhost: no`: Specifically allows Unbound to talk to the internal delay script.
- **Upstream Forwarding:** Any query for `*.bomb.lab` is forwarded to `127.0.0.1:5353`.

### C. The Delay Nameserver (Inside Reflector)
- **Files:** `reflector/nameserver_delay.py`
- **Role:** Simulates a malicious authoritative nameserver.
- **Mechanism:** Listens on port `5353`. When it receives a query from Unbound, it `sleeps` for a defined `HOLD_SECONDS` (2.0s). It then constructs a valid DNS response packed with many 'A' records to reach the ~4096B limit.

### D. The Target (`172.30.0.4`)
- **Files:** `target/Dockerfile`, `target/monitor.sh`
- **Role:** The victim of the pulse.
- **Mechanism:** Runs `tcpdump` to capture incoming traffic. It doesn't actually request any DNS records; it simply receives the unwanted burst of responses triggered by the attacker.

---

## 4. File Connections & Data Flow

1.  **`attacker/dnsbomb.py`** sends a packet: 
    `[Src: 172.30.0.4] -> [Dst: 172.30.0.3:53]`
2.  **`reflector/unbound.conf`** receives it, sees it is for `bomb.lab`, and forwards it to the local script.
3.  **`reflector/nameserver_delay.py`** receives the query at `127.0.0.1:5353`, starts a timer, and waits.
4.  **Unbound** (Reflector) waits. If more queries for the same domain arrive from the attacker, Unbound "aggregates" them into the same waiting state.
5.  **`nameserver_delay.py`** timer expires, it sends a 4KB response back to Unbound.
6.  **Unbound** receives the 4KB answer and immediately flushes its queue, sending 4KB packets to the Target:
    `[Src: 172.30.0.3:53] -> [Dst: 172.30.0.4]` (Multiplied by N queries).
7.  **`target/monitor.sh`** logs the arrival of these packets in `/tmp/dnsbomb-capture.pcap`.

---

## 5. Metrics & Calculations

The attack's effectiveness is measured by the **Bandwidth Amplification Factor (BAF)**:

$$BAF = PCE \times SCE \times TCE$$

-   **PCE (Packet Concentration):** Number of responses / Number of queries (usually ~1.0).
-   **SCE (Size Concentration):** Size of Response (~4096B) / Size of Query (~80B) $\approx$ **51x**.
-   **TCE (Time Concentration):** Accumulation Window (e.g., 10s) / Burst Duration (e.g., 0.05s) $\approx$ **200x**.

In this lab, with a 2s delay and a 50ms burst, the **TCE** is roughly **40x**, yielding a significant theoretical amplification even at small scales.
