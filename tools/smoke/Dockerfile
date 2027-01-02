# Real-client smoke matrix image: the app plus the actual client binaries an
# attacker/operator would use (ssh, smbclient, mysql, psql, ldapsearch, dig,
# redis-cli, tsql, ...), so protocol interop gaps that hand-written raw test
# clients miss show up here.
#
# Package notes (verified against node:24-alpine's apk repos):
# - `redis` (not a redis-cli-only package) provides /usr/bin/redis-cli.
# - `freetds` provides tsql/isql (no sqlcmd in Alpine).
# - `bind-tools` provides dig; `postgresql-client` provides psql;
#   `mariadb-client` provides mysql; `samba-client` provides smbclient.
# - Extras beyond the core list: netcat-openbsd (nc), openssl, sshpass,
#   tftp-hpa (tftp), whois — used as primary or fallback real clients.
FROM node:24.11.1-alpine

RUN apk add --no-cache \
      openssh-client \
      sshpass \
      samba-client \
      mariadb-client \
      postgresql-client \
      openldap-clients \
      bind-tools \
      nmap \
      curl \
      openssl \
      netcat-openbsd \
      redis \
      freetds \
      whois \
      wireguard-tools \
      samba \
      tcpdump \
      tftp-hpa

WORKDIR /app

COPY package.json ./
COPY src ./src
COPY tools/smoke ./tools/smoke

# The app binds only ephemeral ports (run.mjs sets every HP_*_PORT=0 and
# TRAP_PORT/DASH_PORT=0); no data directory is persisted (persist:false).
ENTRYPOINT ["node", "tools/smoke/run.mjs"]
