# DNSBOMB Simulation Guide

This guide explains how to operate the DNSBOMB (CVE-2024-25617) lab environment, execute the pulsing DoS attack, and extract the resulting metrics.

---

## 1. Prerequisites
- Docker and Docker Compose installed.
- The lab is contained within the `dnsbomb-lab/` directory.

---

## 2. Lab Setup

Build and start the containers from the `dnsbomb-lab/` directory:

```bash
cd dnsbomb-lab
docker compose build --no-cache
docker compose up -d
```

**Verify containers are running:**
```bash
docker compose ps
```

---

## 3. Running the Attack

The attack is executed from the `attacker` container using the `dnsbomb.py` script.

### Small Scale Test (Verification)
Run a slow attack with 5 queries to verify all components are communicating:
```bash
docker exec dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py --queries 5 --rate 1 --rounds 1
```

### Full Pulsing Attack
Run a higher intensity attack to observe the pulse effect:
```bash
docker exec dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py --queries 100 --rate 50 --rounds 1
```

**Attack Parameters:**
- `--queries`: Total number of queries to accumulate.
- `--rate`: Rate (Queries Per Second) at which queries are sent.
- `--edns0`: Maximum UDP response size (default 4096).

---

## 4. Monitoring & Extracting Results

### Live Monitoring (Target)
To watch the pulse arrive at the victim in real-time, run this in a separate terminal:
```bash
docker exec -it dnsbomb-target tcpdump -i eth0 -n udp port 53
```

### Extracting PCAP for Analysis
The target container automatically captures traffic. You can copy the capture file to your host for analysis (e.g., in Wireshark):
```bash
docker cp dnsbomb-target:/tmp/dnsbomb-capture.pcap ./results.pcap
```

### Verifying Aggregation (Reflector)
Check the Unbound logs to see queries being collapsed into a single upstream request:
```bash
docker logs dnsbomb-reflector | grep "info: resolving"
```
*Note: You should see far fewer "resolving" lines than client queries received.*

---

## 5. Testing Mitigations

You can modify `dnsbomb-lab/reflector/unbound.conf` to test the mitigations described in the paper:

1.  **Reduce EDNS0 Size:** Change `edns-buffer-size: 4096` to `1232`.
2.  **Restrict Rate Limits:** Lower `ip-ratelimit: 5000` to a smaller value.
3.  **Slow-Response Policy:** In `reflector/nameserver_delay.py`, reduce `HOLD_SECONDS` to simulate a resolver that returns responses as they arrive rather than waiting for a timeout.

**After any config change, rebuild the reflector:**
```bash
docker compose build reflector && docker compose up -d reflector
```

---

## 6. Teardown
To stop the simulation and remove containers:
```bash
docker compose down
```
