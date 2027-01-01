FROM node:24-alpine

# iptables: blocks outbound network traffic in the container netns (see docker/entrypoint.sh).
# su-exec: drops to the node user after the firewall is applied.
RUN apk add --no-cache iptables su-exec

WORKDIR /app

COPY package.json LICENSE NOTICE ./
COPY src ./src
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 755 /usr/local/bin/entrypoint.sh \
 && mkdir -p /data \
 && chown node:node /data

ENV TRAP_HOST=0.0.0.0 \
    DASH_HOST=0.0.0.0 \
    TRAP_DATA_DIR=/data \
    TRAP_COMPACT=1 \
    TRAP_CONTENTSTORE=1 \
    HP_PROTOCOLS=all

VOLUME /data

# Maze HTTP, dashboard, and the native ports (not implemented yet in phases 1-3).
EXPOSE 8088 9091 22 23 53/tcp 53/udp 25 110 143 445 1433 3306 5432 6379 21 119 43 79 70 113 69/udp 389 1080 3128 11211 1883 161/udp 51820/udp

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["node", "src/main.js"]
