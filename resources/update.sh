#!/bin/bash
set -euo pipefail

echo "Updating OS"
sudo apt-get update
sudo apt-get -y dist-upgrade
sudo apt-get -y autoremove
sudo apt-get -y clean

echo "Updating KMS"
cd "$(dirname "$(readlink -f "$0")")/.."

if ! git diff-index --quiet HEAD --; then
    echo "Error: You have uncommitted changes. Please commit or stash them first."
    exit 1
fi

CURRENT_BRANCH=$(git rev-parse --abbrev-ref HEAD)
if [ "$CURRENT_BRANCH" != "master" ]; then
    echo "Switching to master branch from $CURRENT_BRANCH"
    git checkout master
fi

git pull

VENV=/opt/py-kms/venv
SYS_PY=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
VENV_PY=""
if [ -x "$VENV/bin/python" ]; then
    VENV_PY=$("$VENV/bin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])' || true)
fi
if [ ! -x "$VENV/bin/python" ] || [ "$VENV_PY" != "$SYS_PY" ]; then
    echo "Recreating venv (venv python '${VENV_PY:-missing}' != system python '${SYS_PY}')"
    sudo systemctl stop kms-server || true
    TS=$(date +%Y%m%d-%H%M%S)
    if [ -d "$VENV" ]; then
        sudo mv "$VENV" "${VENV}.bak-${TS}"
    fi
    sudo -u pykms python3 -m venv "$VENV"
fi

echo "Stopping KMS service"
sudo systemctl stop kms-server

echo "Copying files"
sudo cp -r py-kms/* /opt/py-kms
sudo cp requirements* /opt/py-kms
sudo chown -R pykms:pykms /opt/py-kms

echo "Installing Python dependencies"
cd /opt/py-kms
sudo -u pykms "$VENV/bin/pip" install --only-binary=:all: -r /opt/py-kms/requirements.txt

echo "Starting KMS service"
sudo systemctl reset-failed kms-server
sudo systemctl start kms-server

if ! systemctl is-active --quiet kms-server; then
    echo "Error: KMS service failed to start"
    exit 1
fi

echo "Update completed successfully"
