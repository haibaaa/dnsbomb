# target/Dockerfile
FROM alpine:3.19
RUN apk add --no-cache tcpdump bash
COPY monitor.sh /monitor.sh
RUN chmod +x /monitor.sh
CMD ["/bin/sh", "/monitor.sh"]
