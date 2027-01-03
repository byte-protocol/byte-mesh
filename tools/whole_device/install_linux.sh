#!/bin/sh
# BYTE network adapter helper («Whole device over BYTE»), Linux: one-time setup, run with sudo (asks the password once).
# See docs/WHOLE-DEVICE.md.
#
#   sudo sh install_linux.sh <user> <dir with tun2proxy-bin>
#
# 1. /usr/local/lib/byte-vpn: the helper, tun2proxy (0.8.7, built from crates.io) and a wrapper, owned by root.
# 2. /var/lib/byte-vpn (root, readable) with req/ owned by the user (request files), state.json written only by root.
# 3. /etc/sudoers.d/byte-vpn: the user may start exactly this wrapper without a password (nothing else).
# 4. Self-test: the helper with --cleanup (undoes a leftover of an unfinished run, writes state.json).
set -e
U=${1:?user}
BIN=${2:?folder with tun2proxy-bin}
SRC=$(dirname "$0")
D=/usr/local/lib/byte-vpn
S=/var/lib/byte-vpn
command -v resolvectl >/dev/null || { echo "RESULT FAIL systemd-resolved (resolvectl) is needed to pin DNS"; exit 1; }
install -d -o root -g root -m 0755 "$D"
install -o root -g root -m 0644 "$SRC/byte_vpn_helper.py" "$D/byte_vpn_helper.py"
install -o root -g root -m 0755 "$BIN/tun2proxy-bin" "$D/tun2proxy-bin"
cat > "$D/byte-vpn-helper" <<W
#!/bin/sh
exec /usr/bin/python3 -I -S $D/byte_vpn_helper.py "\$@"
W
chown root:root "$D/byte-vpn-helper"; chmod 0755 "$D/byte-vpn-helper"
install -d -o root -g root -m 0755 "$S"
install -d -o "$U" -g root -m 0700 "$S/req"
echo "$U ALL=(root) NOPASSWD: $D/byte-vpn-helper" > /tmp/byte-vpn.sudoers
visudo -cf /tmp/byte-vpn.sudoers >/dev/null
install -o root -g root -m 0440 /tmp/byte-vpn.sudoers /etc/sudoers.d/byte-vpn
rm -f /tmp/byte-vpn.sudoers
/usr/bin/python3 -I -S "$D/byte_vpn_helper.py" --cleanup
sleep 1
echo "self-test: $(cat $S/state.json)"
echo "RESULT OK"
