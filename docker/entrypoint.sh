#!/bin/sh
# Isolates the container network: nothing leaves, only loopback and replies
# to inbound connections. That keeps the honeypot passive for real, even if
# a bug or a payload tries to open a connection.
set -e

iptables -w -A OUTPUT -o lo -j ACCEPT
iptables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w -A OUTPUT -j DROP

# IPv6 is optional on Docker networks; continue without it if unsupported.
# When it exists, a failed rule (above all the final DROP) must fail closed.
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -w -A OUTPUT -o lo -j ACCEPT
  ip6tables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip6tables -w -A OUTPUT -j DROP
fi

DATA="${TRAP_DATA_DIR:-/data}"
case "$DATA" in
  /app|/app/*)
    echo "TRAP_DATA_DIR must not be /app or inside it: $DATA" >&2
    exit 1
    ;;
esac
mkdir -p "$DATA"
chown -R node:node "$DATA"

exec su-exec node "$@"
