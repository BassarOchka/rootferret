#!/bin/sh
# Install or re-configure:  sudo ./install.sh <server_url> <token>
# Remove:                   sudo ./install.sh uninstall
set -e
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0 ..."; exit 1; }
cd "$(dirname "$0")"
CONF=/etc/rootferret/agent.conf
ENVF=/etc/rootferret/agent.env
BIN=/usr/local/bin/rootferret-agent
systemd() { [ -d /run/systemd/system ]; }

if [ "$1" = uninstall ]; then
  if systemd; then systemctl disable --now rootferret-agent rootferret-clamav.path 2>/dev/null || true; systemctl stop rootferret-clamav 2>/dev/null || true
  elif command -v rc-service >/dev/null; then rc-service rootferret-agent stop || true; rc-update del rootferret-agent || true; fi
  rm -rf /var/cache/rootferret; rm -f "$BIN" /etc/systemd/system/rootferret-agent.service /etc/systemd/system/rootferret-clamav.* /etc/init.d/rootferret-agent "$CONF" "$ENVF"
  systemd && systemctl daemon-reload
  echo "removed"; exit 0
fi
[ $# -eq 2 ] || { echo "usage: sudo $0 <server_url> <token> | uninstall"; exit 1; }
case "$1" in http://*|https://*) ;; *) echo "server_url must start with http:// or https://"; exit 1;; esac

case "$(uname -m)" in
  x86_64|amd64) A=amd64;; aarch64|arm64) A=arm64;;
  *) echo "unsupported CPU: $(uname -m)"; exit 1;;
esac

# Take over an agent installed under the project's old name.
if [ -d /etc/update-guard ]; then
  if systemd; then systemctl disable --now update-guard-agent 2>/dev/null || true
  elif command -v rc-service >/dev/null; then rc-service update-guard-agent stop || true; rc-update del update-guard-agent || true; fi
  [ -d /etc/rootferret ] || { mkdir /etc/rootferret; [ -f /etc/update-guard/agent.conf ] && cp /etc/update-guard/agent.conf /etc/rootferret/; }
  rm -f /usr/local/bin/update-guard-agent /etc/systemd/system/update-guard-agent.service /etc/init.d/update-guard-agent /etc/update-guard/agent.conf /etc/update-guard/agent.env
  rmdir /etc/update-guard 2>/dev/null || true
fi

mkdir -p /etc/rootferret /usr/local/bin
# replace via rename: a running binary can't be overwritten in place
cp "dist/rootferret-agent-linux-$A" "$BIN.new"; chmod 755 "$BIN.new"; mv -f "$BIN.new" "$BIN"

# Always apply the URL and token given now; keep any other settings.
[ -f "$CONF" ] || cp dist/agent.conf.example "$CONF"
grep -v '^[[:space:]]*server_url[[:space:]]*=' "$CONF" > "$CONF.new" || true
printf 'server_url = %s\n' "$1" >> "$CONF.new"
chmod 644 "$CONF.new"; mv -f "$CONF.new" "$CONF"
(umask 077; printf 'ROOTFERRET_ENROLL_TOKEN=%s\n' "$2" > "$ENVF.new"); mv -f "$ENVF.new" "$ENVF"

if systemd; then
  for u in rootferret-agent.service rootferret-clamav.service rootferret-clamav.path; do
    cp "systemd/$u" /etc/systemd/system/; chmod 644 "/etc/systemd/system/$u"
  done
  systemctl daemon-reload
  systemctl enable rootferret-agent rootferret-clamav.path
  systemctl restart rootferret-clamav.path
  systemctl restart rootferret-agent
elif command -v rc-service >/dev/null; then
  cp openrc/rootferret-agent /etc/init.d/; chmod 755 /etc/init.d/rootferret-agent
  rc-update add rootferret-agent default
  rc-service rootferret-agent restart
else
  echo "no systemd or OpenRC found; start it yourself: $BIN"
fi
echo
if "$BIN" -check; then
  echo "The first scan has started. Watch it on this server's page in the dashboard."
else
  echo "The agent is installed and keeps trying. After fixing the cause, check again: sudo $BIN -check"
  exit 1
fi
