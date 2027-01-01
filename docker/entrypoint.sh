#!/bin/sh
# Isolates the container network: nothing leaves, only loopback and replies
# to inbound connections. That keeps the honeypot passive for real, even if
# a bug or a payload tries to open a connection.
set -e

iptables -w -A OUTPUT -o lo -j ACCEPT
iptables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w -A OUTPUT -j DROP

# IPv6 is optional on Docker networks; continue without it if unsupported.
ip6tables -w -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true
ip6tables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
ip6tables -w -A OUTPUT -j DROP 2>/dev/null || true

DATA="${TRAP_DATA_DIR:-/data}"
mkdir -p "$DATA"
chown -R node:node "$DATA"

exec su-exec node "$@"
