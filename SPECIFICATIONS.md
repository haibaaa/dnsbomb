# DNSBOMB Lab — Technical Specifications

This document provides a detailed explanation of the DNSBOMB (CVE-2024-25617) simulation architecture and component roles.

---

## 1. Architecture Overview

The lab is contained within a private Docker network (`172.30.0.0/24`).

### Directory Structure (`dnsbomb-lab/`)
- `docker-compose.yml`: Orchestrates the `attacker`, `reflector`, and `target` containers.
- `reflector/`: Contains the vulnerable **Unbound 1.22.0** resolver and a custom Python nameserver delay script.
- `attacker/`: Contains the Python script using **Scapy** to send spoofed queries.
- `target/`: Contains a monitoring script to observe the incoming UDP pulse.
- `test.conf`: A test configuration file for Unbound.

---

## 2. Attack Mechanism

1.  **Spoofing:** The `attacker` sends queries to the `reflector` with the `IP Source` set to the `target`.
2.  **Aggregation:** Identical queries for the same random subdomain in the `bomb.lab` zone are collapsed into a single upstream request by Unbound.
3.  **Delay:** The custom nameserver inside the `reflector` container holds the response for 2 seconds.
4.  **Pulse:** Upon receiving the answer, Unbound releases all queued responses simultaneously to the `target` IP, creating a high-bandwidth burst.

---

## 3. Critical Configurations

- **Network Security:** `rp_filter` is disabled in all containers via `sysctls` in `docker-compose.yml` to allow the spoofed traffic.
- **Unbound Settings:**
    - `discard-timeout: 60000`: Allows long accumulation windows without dropping queries.
    - `do-not-query-localhost: no`: Enables forwarding to the local delay script.
    - `edns-buffer-size: 4096`: Enables large UDP responses.
