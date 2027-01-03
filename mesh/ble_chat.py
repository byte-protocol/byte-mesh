"""Bluetooth LE bridge between the desktop chat and BYTE phones (Android BleLink), without pairing.

Why: the Android app speaks Bluetooth LE GATT (service 5e1b7e00-0001-..., BleLink.java), the PC route bt_bridge.py speaks
classic RFCOMM. The two never meet, so a phone and a PC could not talk over Bluetooth at all. This bridge is the PC half
of the phone's protocol, as a GATT client (central):

  scan      Bluetooth LE for the BYTE service; every phone heard is greeted once ({"hello": true}) -> its public key + name
  proxy     per phone one local TCP port 127.0.0.1:P: a request line that arrives there goes to the phone over GATT
            (write RX in pieces, reply as notifications on TX, framing = 4 bytes length + UTF-8, like BleFrame.java)
  beacon    every 3 s, while the phone is heard, a chat beacon to the own desktop chat on 127.0.0.1:47471
            {"byte_chat": 1, "pub": <phone key>, "port": P, "reply": true}: the desktop chat (chat.rs) sees the phone as
            a neighbor at 127.0.0.1:P and its normal deliver() round (every 3 s) exchanges letters both ways.

The letters stay sealed end to end (X25519 + ChaCha20-Poly1305): the bridge only carries ciphertext lines.
Needs `bleak` (Windows/Linux/macOS). The PC is only the central: the phone does not find the PC by scanning, the PC
asks the phone; since every exchange returns the phone's letters for the PC, that carries both directions.

python -m mesh.ble_chat                 # run (needs Bluetooth on); --once: scan once, greet, print what was found
"""
import argparse
import asyncio
import json
import socket
import time

SERVICE = "5e1b7e00-0001-4b17-a1c3-b17e00000001"
RX = "5e1b7e00-0002-4b17-a1c3-b17e00000001"    # we write the request
TX = "5e1b7e00-0003-4b17-a1c3-b17e00000001"    # the phone notifies the reply
CHAT_BEACON = ("127.0.0.1", 47471)
MAX = 256 * 1024
FRESH = 12            # seconds: a phone not heard for this long is no longer offered to the chat (chat.rs uses 12 s too)
FORGET = 60
GREET_RETRY = 10


# --- framing (same as BleFrame.java) -------------------------------------------------------------------------------
def chunks(message: str, piece: int):
    t = message.encode("utf-8")
    if len(t) > MAX:
        raise ValueError("message too large")
    a = len(t).to_bytes(4, "big") + t
    p = max(1, piece)
    return [a[i:i + p] for i in range(0, len(a), p)]


class Assembler:
    """Collects pieces until one message is complete; feed returns it, otherwise None."""

    def __init__(self):
        self.buf = b""

    def feed(self, piece: bytes):
        self.buf += bytes(piece)
        if len(self.buf) < 4:
            return None
        n = int.from_bytes(self.buf[:4], "big")
        if n > MAX:
            self.buf = b""
            raise ValueError("message too large")
        if len(self.buf) < 4 + n:
            return None
        m, self.buf = self.buf[4:4 + n], b""
        return m.decode("utf-8")

    def reset(self):
        self.buf = b""


def beacon(pub: str, name: str, port: int) -> bytes:
    """Chat beacon for the own desktop chat; reply=true so it does not answer to its own port; via=bluetooth so the desktop
    chat shows the phone as reachable over Bluetooth (not Wi-Fi) and keeps it while Wi-Fi/cable are off for BYTE."""
    return json.dumps({"byte_chat": 1, "pub": pub, "name": (name or "Phone")[:40], "port": port, "node": "",
                       "reply": True, "via": "bluetooth"}).encode()


# --- one phone -----------------------------------------------------------------------------------------------------
class Peer:
    def __init__(self, address):
        self.address = address
        self.pub = None
        self.name = None
        self.heard = 0.0
        self.greeted = 0.0
        self.port = None
        self.server = None
        self.ok = 0.0      # last good exchange
        self.lookup = False   # the phone said in its greeting that it asks this node (ByteSearch without a node, ble_lookup.py)
        self.answers = []     # answers waiting for the next lookup exchange
        self.lookups = 0
        self.asked = 0.0      # last time the phone asked something: then it is asked every second, else every 3 s


class Bridge:
    """Everything except the radio: `transport` does one exchange (address, request line) -> reply line."""

    def __init__(self, transport, log=print, clock=time.time, send_beacon=None, lookup=None):
        self.transport = transport
        self.lookup = lookup      # mesh/ble_lookup.Lookup of the own node, or None (then phones only get chat letters)
        self.log = log
        self.clock = clock
        self.peers = {}
        self.exchanges = 0   # request lines carried for the chat
        self.lock = asyncio.Lock()   # one GATT exchange at a time (Bluetooth chips are slow with several)
        self._sock = None
        self.send_beacon = send_beacon or self._udp

    def _udp(self, data):
        if self._sock is None:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.sendto(data, CHAT_BEACON)

    def heard(self, address):
        p = self.peers.get(address) or self.peers.setdefault(address, Peer(address))
        p.heard = self.clock()
        return p

    def newest(self, address):
        """Android changes its Bluetooth address (new advertisement, privacy): the same phone (same key) is asked at the
        address heard last; an old one is gone and would only wait for the connect timeout."""
        p = self.peers.get(address)
        if p is None or not p.pub:
            return address
        return max((q for q in self.peers.values() if q.pub == p.pub), key=lambda q: q.heard).address

    async def exchange(self, address, line):
        async with self.lock:
            address = self.newest(address)
            r = await self.transport(address, line)
        p = self.peers.get(address)
        if p:
            p.ok = self.clock()
        return r

    async def greet(self, p, my_name="PC"):
        """Learn who the phone is: hello -> {"pub", "name"}. Returns True when it answered as a BYTE device."""
        p.greeted = self.clock()
        try:
            a = json.loads(await self.exchange(p.address, json.dumps({"hello": True, "name": my_name})))
        except Exception as e:   # noqa: BLE001
            self.log(f"bluetooth LE: {p.address} did not answer the greeting ({e})")
            return False
        pub = a.get("pub") or ""
        if len(pub) != 64:
            return False
        if p.pub != pub:
            self.log(f"bluetooth LE: {a.get('name') or 'phone'} found ({p.address})")
        p.pub, p.name = pub, a.get("name") or "Phone"
        p.lookup = bool(a.get("lookup"))
        for q in self.peers.values():                     # Android changed its Bluetooth address: answers move to the new one
            if q is not p and q.pub == pub and q.answers:
                p.answers, q.answers = q.answers + p.answers, []
        return True

    async def lookup_round(self, max_rounds=8, every=True):
        """Carry the phones' ByteSearch asks to the own node and the answers back (mesh/ble_lookup.py). One exchange per
        phone when nothing is waiting; while the phone keeps asking (a site with several files), right away again."""
        if self.lookup is None:
            return 0
        t, done = self.clock(), 0
        newest = {}                                       # one phone, several addresses (Android rotates them): only the newest
        for p in self.peers.values():
            if p.pub and (p.pub not in newest or p.heard > newest[p.pub].heard):
                newest[p.pub] = p
        for p in list(newest.values()):
            if not (p.lookup and t - p.heard <= FRESH):
                continue
            if not every and not p.answers and t - p.asked > 60:
                continue                                  # quiet phone: the 3-s round is enough
            for _ in range(max_rounds):
                send, size = [], 0                        # one Bluetooth message stays below MAX
                while p.answers and (not send or size + len(p.answers[0]["text"]) < MAX // 2):
                    size += len(p.answers[0]["text"])
                    send.append(p.answers.pop(0))
                try:
                    a = json.loads(await self.exchange(p.address, json.dumps({"lookup": 1, "answers": send})))
                except Exception as e:   # noqa: BLE001
                    p.answers = send + p.answers          # try again next round
                    self.log(f"bluetooth LE: lookup with {p.name or p.address} failed ({e or type(e).__name__})")
                    break
                asks = [x for x in (a.get("asks") or []) if isinstance(x, dict)][:8]
                if asks:
                    p.asked = self.clock()
                for x in asks:
                    p.answers.append(await asyncio.to_thread(self.lookup.answer, x))
                    p.lookups += 1
                    done += 1
                if not p.answers and not asks:
                    break
        return done

    async def _serve(self, p):
        """Local TCP port for one phone: request line in -> over Bluetooth -> reply line out."""
        async def handle(r, w):
            try:
                line = (await asyncio.wait_for(r.readline(), 10)).decode("utf-8").strip()
                if line:
                    w.write((await asyncio.wait_for(self.exchange(p.address, line), 20)).encode("utf-8") + b"\n")
                    await w.drain()
            except Exception as e:   # noqa: BLE001
                self.log(f"bluetooth LE: exchange with {p.name or p.address} failed ({e or type(e).__name__})")
            finally:
                w.close()

        async def handle_logged(r, w):
            self.exchanges += 1
            await handle(r, w)
        p.server = await asyncio.start_server(handle_logged, "127.0.0.1", 0)
        p.port = p.server.sockets[0].getsockname()[1]

    async def tick(self, my_name="PC"):
        """One round: greet new phones, beacon the ones heard lately, forget the silent ones."""
        t = self.clock()
        for a, p in list(self.peers.items()):
            if t - p.heard > FORGET:
                if p.server:
                    p.server.close()
                del self.peers[a]
                continue
            if t - p.heard > FRESH:
                continue
            if p.pub is None:
                if t - p.greeted >= GREET_RETRY and not await self.greet(p, my_name):
                    continue
                if p.pub is None:
                    continue
            elif self.lookup is not None and not p.lookup and t - p.greeted >= 60:
                await self.greet(p, my_name)            # an app updated meanwhile may ask this node now (ble_lookup.py)
            if p.server is None:
                await self._serve(p)
            self.send_beacon(beacon(p.pub, p.name, p.port))

    def line(self):
        """(state, text) for the connect page: connected with whom, or honestly still looking."""
        t = self.clock()
        ok = [p.name or "Phone" for p in self.peers.values() if p.pub and p.ok and t - p.ok <= FRESH]
        if ok:
            more = f" +{len(ok) - 3}" if len(ok) > 3 else ""
            return "on", "Connected with " + ", ".join(ok[:3]) + more
        heard = [p for p in self.peers.values() if t - p.heard <= FRESH]
        if heard:
            return "wait", f"Looking for BYTE devices over Bluetooth · {len(heard)} heard, greeting …"
        return "wait", "Looking for BYTE devices over Bluetooth · none found yet"

    def state(self):
        t = self.clock()
        return [{"address": p.address, "exchanges": self.exchanges, "name": p.name, "pub": p.pub, "port": p.port, "heard_s": round(t - p.heard, 1),
                 "ok_s": round(t - p.ok, 1) if p.ok else None, "lookup": p.lookup, "lookups": p.lookups} for p in self.peers.values()]


# --- the radio (bleak) ---------------------------------------------------------------------------------------------
class BleakTransport:
    """GATT client: keeps one connection per phone open between exchanges, reconnects when it dropped."""

    def __init__(self):
        from bleak import BleakClient   # noqa: F401  (fails early when bleak is missing)
        self.clients = {}

    async def _client(self, address):
        from bleak import BleakClient
        c = self.clients.get(address)
        if c is not None and c.is_connected:
            return c
        c = BleakClient(address, timeout=8)
        await c.connect()
        q = asyncio.Queue()
        await c.start_notify(TX, lambda _h, data: q.put_nowait(bytes(data)))
        c._byte_q = q
        self.clients[address] = c
        return c

    async def __call__(self, address, line):
        c = await self._client(address)
        q = c._byte_q
        while not q.empty():
            q.get_nowait()
        piece = max(20, (getattr(c, "mtu_size", 23) or 23) - 3)
        try:
            for part in chunks(line, piece):
                await c.write_gatt_char(RX, part, response=True)
            a = Assembler()
            while True:
                r = a.feed(await asyncio.wait_for(q.get(), 15))
                if r is not None:
                    return r
        except Exception:
            try:
                await c.disconnect()
            except Exception:   # noqa: BLE001
                pass
            self.clients.pop(address, None)
            raise


async def run(my_name="PC", once=False, log=print, holder=None, lookup=None):
    from bleak import BleakScanner
    bridge = Bridge(BleakTransport(), log, lookup=lookup)
    if holder is not None:      # mesh/ble_auto.py reads the bridge's state from here (/api/nearby "ble")
        holder["bridge"] = bridge

    def seen(dev, adv):
        if SERVICE in [u.lower() for u in (adv.service_uuids or [])]:
            bridge.heard(dev.address)
    scanner = BleakScanner(detection_callback=seen, service_uuids=[SERVICE])
    await scanner.start()
    log("bluetooth LE: looking for BYTE phones")
    try:
        if once:
            await asyncio.sleep(12)
            await scanner.stop()
            await bridge.tick(my_name)
            await asyncio.sleep(10)   # one deliver round of the desktop chat (every 3 s) goes through the bridge
            print(json.dumps(bridge.state(), indent=1))
            return bridge
        n = 0
        while True:
            if n % 3 == 0:
                await bridge.tick(my_name)
            n += 1
            await bridge.lookup_round(every=n % 3 == 1)   # a phone that is searching: every second, else every 3 s
            await asyncio.sleep(1)
    finally:
        try:
            await scanner.stop()
        except Exception:   # noqa: BLE001
            pass


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--name", default="BYTE")   # never the computer name (owner 12.12. 07:53)
    p.add_argument("--once", action="store_true", help="scan 12 s, greet every phone heard, print them, end")
    o = p.parse_args(argv)
    log = lambda t: print(time.strftime("%H:%M:%S"), t, flush=True)   # noqa: E731
    asyncio.run(run(o.name, o.once, log))


if __name__ == "__main__":
    main()
