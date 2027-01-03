#!/bin/sh
# Make this machine's BYTE node a start node: its listener as a Tor v3 onion service (docs/START-NODES.md).
# Debian / Ubuntu, run as a user with sudo. Idempotent. Prints the onion address at the end.
#
#   sh tools/start_node_onion.sh [NODE_CONFIG]        default: ~/.local/share/byte/node/config.json
#
# What it does: installs tor, adds a HiddenService block to /etc/tor/torrc (public port 8481 -> 127.0.0.1:8482),
# adds the listener {"host": "127.0.0.1", "port": 8482, "kind": "internet"} to the node config, restarts tor.
# The node must be restarted by its owner (the desktop app restarts a killed node itself).
# The keys in /var/lib/tor/byte_start/ ARE the start node: back them up off the machine, never into a repository.
set -e
CFG="${1:-$HOME/.local/share/byte/node/config.json}"
PUBLIC_PORT="${BYTE_ONION_PORT:-8481}"
LOCAL_PORT="${BYTE_ONION_LOCAL:-8482}"
export DEBIAN_FRONTEND=noninteractive
command -v tor >/dev/null 2>&1 || sudo apt-get install -y -q tor
if ! grep -q "byte_start" /etc/tor/torrc; then
  sudo tee -a /etc/tor/torrc >/dev/null <<T

# BYTE start node: this node's listener as a Tor v3 onion service (byte-mesh docs/START-NODES.md)
HiddenServiceDir /var/lib/tor/byte_start/
HiddenServiceVersion 3
HiddenServicePort $PUBLIC_PORT 127.0.0.1:$LOCAL_PORT
T
fi
sudo systemctl enable --now tor >/dev/null 2>&1 || true
sudo systemctl restart tor
python3 - "$CFG" "$LOCAL_PORT" <<'P'
import json, sys
p, port = sys.argv[1], int(sys.argv[2])
c = json.load(open(p, encoding="utf-8"))
ls = c.get("listen", [])
if not any(isinstance(h, dict) and h.get("port") == port for h in ls):
    ls.append({"host": "127.0.0.1", "port": port, "kind": "internet"})
    c["listen"] = ls
    json.dump(c, open(p, "w", encoding="utf-8"), indent=1)
    print("listener 127.0.0.1:%d (kind internet) added to %s: restart the node" % (port, p))
else:
    print("listener %d already in %s" % (port, p))
P
for i in 1 2 3 4 5 6 7 8 9 10; do
  if sudo test -s /var/lib/tor/byte_start/hostname; then break; fi
  sleep 1
done
echo "onion address: $(sudo cat /var/lib/tor/byte_start/hostname):$PUBLIC_PORT"
echo "keys: /var/lib/tor/byte_start/ (back up, keep secret)"
