#!/bin/sh
tcpdump -i eth0 -n udp port 53 -l
