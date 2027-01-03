# Start nodes: the first meeting place, as Tor onion services

*0.171, 31.12.2026 (task a03b). Code: `mesh/tor.py`, `mesh/start_peers.json`, `node.start_peers`, `node._connect`; tests
`tests/test_tor_start.py` (18).*

## Why

A device that has BYTE for the first time and stands alone somewhere on the internet (a phone on mobile data far from
every own device, a computer in another town) has nobody to talk to: Wi-Fi, Bluetooth and the own-device ways need a
neighbour, the meeting points of the internet way ([`INTERNET-P2P.md`](INTERNET-P2P.md)) are learned from neighbours.
Somebody has to be reachable from everywhere, with a published address.

That address must not tell who runs the node. BYTE's rule since the beginning is that nothing of it is online under
anybody's name: no server, no web page, no port at home. A **Tor onion service (v3)** gives exactly that: the node is
reached over Tor by its 56-character onion address, the address is the public key of the service, nobody learns where
the node stands or who pays its connection, and the dialing device shows its address to nobody either. No port is
opened at home, no name is registered, no certificate authority is involved.

## What a start node is

A normal BYTE node whose TCP listener is published as an onion service. It relays, it stakes, it has no special right
and no special knowledge: the link handshake ([`mesh/link.py`](../mesh/link.py)) is the same as over Wi-Fi (network
key, signed one-time keys, version check), so a stranger without BYTE gets nothing from the port. Once a device has one
link, everything else comes over it: devices, meeting points, rounds, pages.

Only the way to a start node is a Tor circuit. BYTE pages, calls and relaying are not routed through Tor.

## The start list

`mesh/start_peers.json` is data in the source tree, like the update start list `start_follow.json`
([`UPDATE.md`](UPDATE.md)): a fork edits the file, the build ships it, every rebuilder of the same source confirms the
same file. Entries:

```json
[{"host": "<56 chars>.onion", "port": 8481, "kind": "internet", "label": "BYTE start node 1 (Tor onion service)"}]
```

The node dials every entry like a fixed `connect` address (one dialer per address, the usual back-off up to one minute),
through Tor. Config `start_peers`: `true` (default) · `false` (dial no start node) · a list (replaces the file: tests,
forks, labs). An address the owner already has in `connect` is not dialed twice. `/api/status` carries `start_peers`
(with the dial state of each) and `tor`.

## Tor on the device

`mesh/tor.py` looks for a SOCKS5 proxy and sends the onion name to it (RFC 1928, address type «domain name»: the name
is resolved by Tor, never by the device, a DNS lookup of an .onion name would leak):

| Where | Proxy | What the owner does |
|---|---|---|
| Android | **Orbot** (Guardian Project, F-Droid / Play) on 127.0.0.1:9050 | installs Orbot and starts it; the app's Internet way says «the start nodes need Tor: start Orbot» until then |
| Windows / Linux / macOS | the **tor daemon** (9050) or the **Tor Browser** (9150) | starts one of them, or |
| any | the node's **own tor**: config `tor.run true` with `tor.path` (or `tor` on the PATH, `tor.exe` next to the app, `%LOCALAPPDATA%\Tor\tor.exe`) | nothing: the node starts tor with its own DataDirectory in `data_dir/tor` and a free SOCKS port |
| any | config `tor.socks "host:port"` | names another proxy |

A missing proxy is looked for again every 20 s; the node says once «Start node … needs Tor» and once «Tor found …:
dialing the start nodes». The app (byte-app `ui/connect.js`, Internet / Mobile data tile) shows the same in plain
words: «linked to a start node over Tor (name)», «Tor is starting», «Tor found … dialing 1 start node», «the start nodes
need Tor: start Orbot …».

Embedding Tor in the Android app (Arti or tor-android) is not done yet: Orbot is the way on a phone (open point).

## Running a start node

Any device with a steady connection. Two ways:

1. **System tor** (Debian/Ubuntu, `tools/start_node_onion.sh`): `apt install tor`, in `/etc/tor/torrc`
   `HiddenServiceDir /var/lib/tor/byte_start/`, `HiddenServiceVersion 3`, `HiddenServicePort 8481 127.0.0.1:8482`; the
   node gets a listener `{"host": "127.0.0.1", "port": 8482, "kind": "internet"}` (kind «internet», so the owner's Wi-Fi /
   cable switches never close it and the link counts as an internet link on both sides). The onion address is in
   `/var/lib/tor/byte_start/hostname`.
2. **The node's own tor**: config `"tor": {"onion": true, "path": "..."}`: the node writes a torrc with
   `HiddenServiceDir data_dir/tor/onion` and `HiddenServicePort 8481 <listener>` (the `internet` listener first, else the
   first TCP one) and reports the address in `/api/status` `tor.onion`.

**The onion keys** (`hs_ed25519_secret_key`) are the identity of the start node: whoever has them can take its place.
They live in the hidden service directory only (mode 700), are backed up off the device, and never go into a repository.
A start node's operator stays unknown as long as nothing else links the node to a person: run it on a machine whose
connection is not in your name, or at least behind Tor only (an onion service never shows its IP).

Where the first start node runs is not written here on purpose. Anyone can run one and propose its address for the list
with a pull request; the list of a build is what its rebuilders confirm.

## Real test 31.12.2026 (task a03b)

Start node: a laptop's node (0.168, nothing changed on it but the listener 8482 and the system tor 0.4.9.11) behind a home
connection with no open port. Dialer: a fresh test node on the owner's PC, **not** in the owner's WireGuard device net,
config `connect: []`, `tor.run true` with the Tor Expert Bundle 0.4.9.18 (Windows). Log:

```
17:34:45 tor: Tor started (tor.exe), SOCKS 127.0.0.1:55202
17:34:54 tor: Tor is up (bootstrapped 100 %)
17:35:10 tor: Tor found at 127.0.0.1:55202: dialing the start nodes
17:35:10 connected: connected to BYTE-PearlF9 over internet
```

25 s after the node start the link stood; `/api/status` `tor` = `{"socks": "127.0.0.1:55202", "available": true,
"own": true}`, `start_peers[0].dial` = `{"fails": 0}`, `mesh` = 5 devices (the laptop, the entry-point server, two
phones, a PC), `net` = `{"nodes": 5, "relays": 4, "exits": 3}`, rounds 299-304 settled from the network. The start node
saw a link from 127.0.0.1 (the onion service's local end) of kind «internet»; its dial-back list stayed empty
(`_dialback_host_ok` never keeps loopback).

## Open

- Tor inside the Android app (Arti / tor-android) instead of Orbot.
- A second and third start node on other operators' machines; a start node on a rented machine paid without a name.
- The link over Tor is slow (a circuit of three relays, 0.5-2 s round trip): fine for the first contact, not a way to
  relay pages; the node's internet way (meeting points, hole punching) takes over once a device knows others.
