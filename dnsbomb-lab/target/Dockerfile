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
