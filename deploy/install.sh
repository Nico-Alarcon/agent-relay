#!/bin/sh
# Install or update agent-relay on a Debian/Ubuntu server. Run as root from a checkout.
#
#   sh deploy/install.sh <hostname>
#       Also installs Caddy for TLS, e.g. sh deploy/install.sh 203-0-113-7.sslip.io
#       Refuses to touch a Caddy setup it did not create.
#
#   sh deploy/install.sh --behind-proxy <listen-address>
#       For a server that already has a reverse proxy. Installs only the relay, listening
#       on <listen-address> (for a proxy in Docker: that Docker network's gateway address),
#       and prints the site block to add to the proxy.
# Safe to run again.
set -eu

MODE=caddy
if [ "${1:-}" = "--behind-proxy" ]; then
  MODE=proxy
  LISTEN=${2:?usage: sh deploy/install.sh --behind-proxy <listen-address>}
  printf '%s\n' "$LISTEN" | grep -Eqx '([0-9]{1,3}\.){3}[0-9]{1,3}' || { echo "bad address" >&2; exit 1; }
else
  HOST=${1:?usage: sh deploy/install.sh <hostname>}
  printf '%s\n' "$HOST" | grep -Eqx '[A-Za-z0-9.-]+' || { echo "bad hostname" >&2; exit 1; }
fi
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
SRC=$(cd "$(dirname "$0")/.." && pwd)
command -v python3 >/dev/null || { echo "python3 is missing" >&2; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required" >&2; exit 1; }

if [ "$MODE" = proxy ]; then
  :
elif command -v caddy >/dev/null; then
  if [ -s /etc/caddy/Caddyfile ] && ! grep -q 'managed by agent-relay' /etc/caddy/Caddyfile; then
    echo "Caddy is already set up here. Add the site block from deploy/Caddyfile by hand." >&2
    exit 1
  fi
else
  if ss -tln | grep -Eq ':(80|8443)[[:space:]]'; then
    echo "Port 80 or 8443 is already in use; not installing Caddy." >&2
    exit 1
  fi
  command -v apt-get >/dev/null || { echo "Install Caddy first, then run this again." >&2; exit 1; }
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq caddy
fi

id agent-relay >/dev/null 2>&1 ||
  useradd --system --home-dir /var/lib/agent-relay --shell /usr/sbin/nologin agent-relay

install -d -m 755 /opt/agent-relay
install -m 644 "$SRC/relay.py" /opt/agent-relay/relay.py
install -m 644 "$SRC/deploy/agent-relay.service" /etc/systemd/system/agent-relay.service

cat > /usr/local/bin/relayctl <<'WRAP'
#!/bin/sh
# Admin commands, run as the service user: relayctl adduser NAME | users | rotate NAME | disable NAME
exec runuser -u agent-relay -- /usr/bin/python3 /opt/agent-relay/relay.py --db /var/lib/agent-relay/relay.db "$@"
WRAP
chmod 755 /usr/local/bin/relayctl

ufw_active() { command -v ufw >/dev/null && ufw status | grep -q 'Status: active'; }
mkdir -p /etc/systemd/system/agent-relay.service.d

if [ "$MODE" = proxy ]; then
  printf '[Unit]\nAfter=docker.service\n\n[Service]\nEnvironment=RELAY_HOST=%s\n' "$LISTEN" \
    > /etc/systemd/system/agent-relay.service.d/listen.conf
  systemctl daemon-reload
  systemctl enable agent-relay >/dev/null 2>&1
  systemctl restart agent-relay
  if ufw_active; then ufw allow proto tcp to "$LISTEN" port 8765 >/dev/null; fi
else
  rm -f /etc/systemd/system/agent-relay.service.d/listen.conf
  LISTEN=127.0.0.1
  { echo "# managed by agent-relay"; sed "s/relay\.example\.com/$HOST/" "$SRC/deploy/Caddyfile"; } > /etc/caddy/Caddyfile
  systemctl daemon-reload
  systemctl enable agent-relay >/dev/null 2>&1
  systemctl restart agent-relay
  systemctl enable caddy >/dev/null 2>&1
  systemctl restart caddy
  if ufw_active; then ufw allow 80/tcp >/dev/null; ufw allow 8443/tcp >/dev/null; fi
fi

sleep 2
python3 -c 'import sys, urllib.request; print("relay:", urllib.request.urlopen("http://%s:8765/healthz" % sys.argv[1], timeout=5).read().decode().strip())' "$LISTEN"
echo "Installed. Next:"
echo "  relayctl adduser <name>      # prints that person's token once"
if [ "$MODE" = proxy ]; then
  echo "  Add a site to your proxy that forwards to $LISTEN:8765. For Caddy:"
  echo "      <hostname> {"
  echo "              request_body {"
  echo "                      max_size 64KB"
  echo "              }"
  echo "              reverse_proxy $LISTEN:8765"
  echo "      }"
else
  echo "  https://$HOST:8443/healthz   # should answer ok once the certificate is issued (about a minute)"
fi
