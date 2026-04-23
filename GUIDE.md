# DNSBOMB Simulation Guide

This guide explains how to operate the DNSBOMB (CVE-2024-25617) lab environment, execute the pulsing DoS attack, and extract the resulting metrics.

---

## 1. Prerequisites
- Docker and Docker Compose installed.

---

## 2. Lab Setup

Build and start the containers from the project root:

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
Run a small attack to verify all components are communicating:
```bash
docker exec dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py --queries 5 --rate 5
```

### Full Pulsing Attack
Run a higher intensity attack to observe the pulse effect:
```bash
docker exec dnsbomb-attacker python3 /usr/local/bin/dnsbomb.py --queries 100 --rate 50
```

---

## 4. Monitoring & Extracting Results

### Live Monitoring (Target)
To watch the pulse arrive at the victim in real-time:
```bash
docker exec -it dnsbomb-target tcpdump -i eth0 -n udp port 53
```

### Extracting PCAP for Analysis
The target container automatically captures traffic if you modify the `monitor.sh` script to write to a file, or you can capture manually:
```bash
docker exec dnsbomb-target tcpdump -i eth0 -n udp port 53 -w /tmp/capture.pcap
docker cp dnsbomb-target:/tmp/capture.pcap ./results.pcap
```

---

## 5. Teardown
To stop the simulation and remove containers:
```bash
cd dnsbomb-lab
docker compose down
```
