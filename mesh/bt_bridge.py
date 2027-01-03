"""Bluetooth as a route for node links, without pairing: an RFCOMM channel carries the same TCP link stream as Wi-Fi.

  serve  (the device that is found):  RFCOMM channel -> the node's "bluetooth" listener (cfg listen, kind "bluetooth")
  dial   (the device that connects):  127.0.0.1:PORT -> RFCOMM to the peer; tells its own node every few seconds through
                                      /api/nearby/report that the peer is reachable over Bluetooth, the node dials it there

Both sides run unchanged node code: the link is a plain byte stream, the node only sees the kind "bluetooth", so the
owner's switch for Bluetooth (Ways to connect) decides, and Wi-Fi may be off. Python has AF_BLUETOOTH on Linux and Windows.

python -m mesh.bt_bridge serve --channel 23 --to 127.0.0.1:8489
python -m mesh.bt_bridge dial --peer AA:BB:CC:DD:EE:FF --channel 23 --listen 127.0.0.1:8490 --name Laptop --api http://127.0.0.1:8480/api --token T
"""
import argparse
import json
import socket
import threading
import time
import urllib.request


PIECE = 4096   # bytes per send: one big RFCOMM send (the 48 kB throughput probe) while the other side also sent
               # stalled the direction Laptop -> PC on Windows for good (11.12.2026, call test); 4 kB pieces flow both ways


def pipe(a, b):
    """Copy both directions until one side closes; then close both."""
    def one(src, dst):
        try:
            while True:
                d = src.recv(65536)
                if not d:
                    break
                for i in range(0, len(d), PIECE):
                    dst.sendall(d[i:i + PIECE])
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.close()
            except OSError:
                pass
    threading.Thread(target=one, args=(a, b), daemon=True).start()
    one(b, a)


def rfcomm():
    return socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)


def serve(channel, to, log=print):
    host, port = to.rsplit(":", 1)
    s = rfcomm()
    s.bind((socket.BDADDR_ANY if hasattr(socket, "BDADDR_ANY") else "00:00:00:00:00:00", channel))
    s.listen(4)
    log(f"bluetooth: waiting on RFCOMM channel {channel} -> {to}")
    while True:
        c, adr = s.accept()
        try:
            t = socket.create_connection((host, int(port)), timeout=6)
        except OSError as e:
            log(f"bluetooth: node not reachable ({e})")
            c.close()
            continue
        log(f"bluetooth: link from {adr[0]}")
        threading.Thread(target=pipe, args=(c, t), daemon=True).start()


def report(api, token, way_ok, peer_name, listen, peer_id=None):
    host, port = listen.rsplit(":", 1)
    found = [dict({"name": peer_name, "host": host, "port": int(port)}, **({"id": peer_id} if peer_id else {}))] if way_ok else []
    rq = urllib.request.Request(api.rstrip("/") + "/nearby/report", method="POST",
                                data=json.dumps({"way": "bluetooth", "present": True, "state": "ready", "found": found}).encode(),
                                headers={"Content-Type": "application/json", "X-Byte-Token": token})
    urllib.request.urlopen(rq, timeout=5).read()


def reachable(peer, channel):
    """One short RFCOMM connect: is the peer's bridge there (the answer tells the node whether to offer the route)."""
    s = rfcomm()
    s.settimeout(8)
    try:
        s.connect((peer, channel))
        return True
    except OSError:
        return False
    finally:
        s.close()


def dial(peer, channel, listen, api=None, token=None, name="Bluetooth device", log=print, peer_id=None):
    host, port = listen.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind((host, int(port)))
    srv.listen(4)
    log(f"bluetooth: {listen} -> {peer} channel {channel}")
    live = [0]   # open bridged links: while one runs the peer is reachable (Windows allows one RFCOMM link per peer and channel)

    def carry(c, b):
        live[0] += 1
        try:
            pipe(c, b)
        finally:
            live[0] -= 1

    def accept():
        while True:
            c, _ = srv.accept()
            b = rfcomm()
            b.settimeout(15)
            try:
                b.connect((peer, channel))
                b.settimeout(None)
            except OSError as e:
                log(f"bluetooth: {peer} not reachable ({e})")
                c.close()
                b.close()
                continue
            log(f"bluetooth: link to {peer}")
            threading.Thread(target=carry, args=(c, b), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    if not api:
        while True:
            time.sleep(60)
    ok, checked = False, 0
    while True:   # tell the own node, only while the peer answers (no stale "connected"); probe every 30 s
        if live[0]:
            ok, checked = True, time.time()
        elif time.time() - checked > 30:
            ok, checked = reachable(peer, channel), time.time()
        try:
            report(api, token, ok, name, listen, peer_id)
        except OSError as e:
            log(f"bluetooth: own node not reachable ({e})")
        time.sleep(5)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("serve")
    a.add_argument("--channel", type=int, default=23)
    a.add_argument("--to", default="127.0.0.1:8489")
    b = sub.add_parser("dial")
    b.add_argument("--peer", required=True)
    b.add_argument("--channel", type=int, default=23)
    b.add_argument("--listen", default="127.0.0.1:8490")
    b.add_argument("--name", default="Bluetooth device")
    b.add_argument("--api")
    b.add_argument("--token")
    b.add_argument("--peer-id", help="full node id of the peer: the node then knows the link it already has and dials no second one")
    o = p.parse_args(argv)
    log = lambda t: print(time.strftime("%H:%M:%S"), t, flush=True)   # noqa: E731
    if o.cmd == "serve":
        serve(o.channel, o.to, log)
    else:
        dial(o.peer, o.channel, o.listen, o.api, o.token, o.name, log, o.peer_id)


if __name__ == "__main__":
    main()
