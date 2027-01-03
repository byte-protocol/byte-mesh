#!/usr/bin/env bash
# Provision ONE BYTE relay device (Raspberry Pi OS Lite 64-bit) from the PC over SSH, task c5a4.
# UNTESTED (no device yet). Run as: bash provision.sh <wg-ip> <device-name>   after the base image is on the card.
# Variant B (Pi 5 / CM4 / Pi 4 with secure boot + LUKS) uses Raspberry Pi's rpi-sb-provisioner BEFORE this script:
#   https://www.raspberrypi.com/documentation/security/secure-boot-provisioner.html  (signs the EEPROM + boot image with the
#   fleet RSA key, burns the key hash into OTP, encrypts the root file system; the Zero 2 W cannot do this).
set -euo pipefail
IP="${1:?wg ip}"; NAME="${2:?device name}"
SSH="ssh byte@$IP"

$SSH 'sudo apt-get update && sudo apt-get install -y --no-install-recommends python3 python3-venv python3-dev build-essential cmake git nftables wireguard-tools i2c-tools libffi-dev'
# the node + cryptoauthlib (I2C HAL) in /opt/byte-mesh
$SSH 'sudo mkdir -p /opt/byte-mesh /var/lib/byte/node && sudo chown -R byte:byte /opt/byte-mesh /var/lib/byte'
rsync -a --delete --exclude .git --exclude tests --exclude __pycache__ ../../ "byte@$IP:/opt/byte-mesh/"
$SSH 'cd /opt/byte-mesh && python3 -m venv venv && venv/bin/pip install -q -r requirements.txt && venv/bin/pip install -q cryptoauthlib'
# enable I2C, name the device, firewall, sshd on wg0 only, services
$SSH "sudo raspi-config nonint do_i2c 0 && sudo hostnamectl set-hostname $NAME"
scp nftables.conf "byte@$IP:/tmp/" && $SSH 'sudo install -m 0644 /tmp/nftables.conf /etc/nftables.conf && sudo systemctl enable --now nftables'
scp sshd_hardening.conf "byte@$IP:/tmp/" && $SSH "sudo sed -i 's/^ListenAddress .*/ListenAddress $IP/' /tmp/sshd_hardening.conf && sudo install -m 0644 /tmp/sshd_hardening.conf /etc/ssh/sshd_config.d/10-byte-fleet.conf && sudo systemctl reload ssh"
scp byte-node.service byte-se-place.service "byte@$IP:/tmp/" && $SSH 'sudo install -m 0644 /tmp/byte-*.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now byte-node'
# first start makes the node's config.json with its token; the chip binds the place
$SSH 'sleep 8 && echo BYTE_TOKEN=$(python3 -c "import json;print(json.load(open(\"/var/lib/byte/node/config.json\"))[\"token\"])") | sudo tee /var/lib/byte/node/token.env >/dev/null'
$SSH 'cd /opt/byte-mesh && set -a && . /var/lib/byte/node/token.env && set +a && venv/bin/python tools/se_place.py enroll && sudo systemctl enable --now byte-se-place'
echo "done: $NAME at $IP. Now: join the own-devices group from the PC (byte://own link), add the device to fleet.json."
