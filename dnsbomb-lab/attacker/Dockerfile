# attacker/Dockerfile
FROM debian:trixie-slim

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
    && rm -rf /var/lib/apt/lists/*

# Install dnspython using pip. Debian trixie requires --break-system-packages or using a venv.
RUN pip3 install dnspython --break-system-packages

COPY dnsbomb.py /usr/local/bin/dnsbomb.py
RUN chmod +x /usr/local/bin/dnsbomb.py

CMD ["tail", "-f", "/dev/null"]
