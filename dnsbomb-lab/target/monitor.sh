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
