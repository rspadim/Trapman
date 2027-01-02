#!/bin/sh
# Isolates the container network: nothing leaves, only loopback and replies
# to inbound connections. That keeps the honeypot passive for real, even if
# a bug or a payload tries to open a connection.
set -e

iptables -w -A OUTPUT -o lo -j ACCEPT
iptables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -w -A OUTPUT -j DROP

# TFTP replies leave from a fresh ephemeral TID socket per transfer — a
# NEW conntrack flow the DROP above would eat (see docs/evidence/tftp.md).
# The kernel tftp helper creates a narrow expectation for exactly that
# reply flow, tied to the requesting client's addr:port (RELATED). It
# autoloads by alias on rule add where the module exists. Loopback is
# excluded (lo traffic is ACCEPTed both ways above anyway); only
# traffic arriving from a real interface gets an expectation. Residual,
# accepted: spoofed RRQs can squat expectations (bounded by the kernel
# expect_max and the app's per-IP transfer rate limit) — the same
# spoofing any UDP listener on this box faces.
if ! iptables -w -t raw -A PREROUTING -i ! lo -p udp --dport 69 -j CT --helper tftp 2>/dev/null; then
  echo "WARNING: tftp conntrack helper unavailable; TFTP transfer replies will be blocked" >&2
fi

# IPv6 is optional on Docker networks; continue without it if unsupported.
# When it exists, a failed rule (above all the final DROP) must fail closed.
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -w -A OUTPUT -o lo -j ACCEPT
  ip6tables -w -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip6tables -w -A OUTPUT -j DROP
  if ! ip6tables -w -t raw -A PREROUTING -i ! lo -p udp --dport 69 -j CT --helper tftp 2>/dev/null; then
    echo "WARNING: tftp conntrack helper unavailable (ipv6); TFTP replies will be blocked" >&2
  fi
fi

DATA="${TRAP_DATA_DIR:-/data}"
case "$DATA" in
  /*) ;;
  *) echo "TRAP_DATA_DIR must be an absolute path: $DATA" >&2; exit 1 ;;
esac
# Canonicalise (the dir itself, else its parent) before the /app guard
# so "/app/../data", a symlink into /app, or a not-yet-created dir
# under a symlinked parent cannot slip through as a string comparison.
# mkdir runs only after the guard passes. (A symlink swapped in after
# this check would need local root inside the container - already game
# over for this entrypoint, out of scope.)
if [ -d "$DATA" ]; then
  CANON="$(cd "$DATA" 2>/dev/null && pwd -P)" || CANON="$DATA"
else
  PARENT="$(dirname "$DATA")"; BASE="$(basename "$DATA")"
  if [ -d "$PARENT" ]; then
    CANON="$(cd "$PARENT" 2>/dev/null && pwd -P)/$BASE" || CANON="$DATA"
  else
    CANON="$DATA"
  fi
fi
case "$CANON" in
  /|/app|/app/*)
    echo "TRAP_DATA_DIR must not resolve to / or inside /app: $DATA" >&2
    exit 1
    ;;
esac
mkdir -p "$DATA"
# Chown only when needed. After the first boot the app (running as node)
# chmods its data dir 0700, and on some volume filesystems (Docker
# Desktop's) even root then gets EPERM on chown/chmod of that
# node-owned 0700 directory — re-chowning on every restart would brick
# the container. A dir already owned by the app user needs nothing.
NODE_UID="$(id -u node 2>/dev/null || echo 1000)"
if [ "$(stat -c %u "$CANON" 2>/dev/null)" != "$NODE_UID" ]; then
  chown -R node:node "$CANON"
fi

exec su-exec node "$@"
