#!/bin/bash
# Lock down a py-kms host: loopback-only Flask, nginx on port 80, systemd sandbox, firewall.
# Run on the server from a checkout of this repo:
#   sudo ./resources/harden-ubuntu.sh
set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    echo "Run as root: sudo $0" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
WEB_USER="${PYKMS_WEB_USER:-pykms}"
PASS_FILE="/root/pykms-web-password"
HTPASSWD="/etc/nginx/pykms.htpasswd"

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y nginx apache2-utils

install -o pykms -g pykms -m 0755 "$ROOT/py-kms/pykms_Server.py" /opt/py-kms/pykms_Server.py
install -o pykms -g pykms -m 0644 "$ROOT/py-kms/pykms_WebGui.py" /opt/py-kms/pykms_WebGui.py
install -o pykms -g pykms -m 0644 "$ROOT/py-kms/pykms_config.py" /opt/py-kms/pykms_config.py

# The GUI used to write /opt/py-kms/config.yaml, which the server loads ahead of /etc/py-kms.
if [[ -f /opt/py-kms/config.yaml && ! -f /opt/py-kms/web-gui-settings.yaml ]]; then
    mv /opt/py-kms/config.yaml /opt/py-kms/web-gui-settings.yaml
    chown pykms:pykms /opt/py-kms/web-gui-settings.yaml
    chmod 0640 /opt/py-kms/web-gui-settings.yaml
fi

install -o root -g root -m 0644 "$ROOT/resources/kms-server-ubuntu" /lib/systemd/system/kms-server.service
install -o root -g root -m 0644 "$ROOT/resources/nginx/pykms.conf" /etc/nginx/sites-available/pykms
ln -sfn /etc/nginx/sites-available/pykms /etc/nginx/sites-enabled/pykms
rm -f /etc/nginx/sites-enabled/default
install -o root -g root -m 0644 "$ROOT/resources/logrotate/pykms" /etc/logrotate.d/pykms

if [[ ! -f "$HTPASSWD" ]]; then
    if [[ -n "${PYKMS_WEB_PASSWORD:-}" ]]; then
        PASSWORD="$PYKMS_WEB_PASSWORD"
    else
        PASSWORD="$(openssl rand -base64 18)"
    fi
    htpasswd -bc "$HTPASSWD" "$WEB_USER" "$PASSWORD"
    umask 077
    printf 'user=%s\npassword=%s\n' "$WEB_USER" "$PASSWORD" > "$PASS_FILE"
    chmod 0600 "$PASS_FILE"
    echo "Web login written to $PASS_FILE"
fi
chown root:www-data "$HTPASSWD"
chmod 0640 "$HTPASSWD"

# Activation records and the log were world-readable.
chmod 0640 /opt/py-kms/pykms_database.db /opt/py-kms/pykms_server.log /opt/py-kms/pykms_logserver.log 2>/dev/null || true
chown pykms:pykms /opt/py-kms/pykms_database.db /opt/py-kms/pykms_server.log /opt/py-kms/pykms_logserver.log 2>/dev/null || true

nginx -t
systemctl daemon-reload
systemctl enable nginx
systemctl restart kms-server
systemctl reload nginx

if command -v ufw >/dev/null; then
    ufw allow OpenSSH
    ufw allow 80/tcp comment 'py-kms web via nginx'
    ufw allow 1688/tcp comment 'py-kms activation'
    ufw deny 8080/tcp comment 'flask stays on loopback'
    ufw default deny incoming
    ufw default allow outgoing
    ufw --force enable
fi

if ! systemctl is-active --quiet kms-server; then
    echo "kms-server failed to start" >&2
    systemctl status kms-server --no-pager || true
    exit 1
fi
if ! systemctl is-active --quiet nginx; then
    echo "nginx failed to start" >&2
    systemctl status nginx --no-pager || true
    exit 1
fi

echo "py-kms web GUI is on http://$(hostname -f)/ via nginx. Flask is bound to 127.0.0.1:8080."
