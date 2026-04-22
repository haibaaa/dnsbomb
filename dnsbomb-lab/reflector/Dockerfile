# reflector/Dockerfile
FROM debian:trixie-slim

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
