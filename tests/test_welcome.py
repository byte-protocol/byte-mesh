"""Own hotspot switch (share) and its local welcome page: rule branches, the page offers the visitor's file first,
downloads only exact names from the folder, probes lead to the page, nothing listens on 0.0.0.0.

python -m unittest tests.test_welcome -v
"""
import os
import re
import shutil
import socket
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import hotspot as hs, welcome  # noqa: E402
from mesh.hotspot import FakeDriver, Hotspot, decide  # noqa: E402

E2F1 = "e2f1ecae6301"


def st(**kw):
    s = {"enabled": True, "connected": None, "peers": 0, "seen": [], "host_class": "fixed_parallel",
         "own_ssid": hs.ssid_for(E2F1), "node_id": E2F1, "search_s": 0, "hosting": False, "can_join": True}
    s.update(kw)
    return s


class ShareRule(unittest.TestCase):
    def test_on_opens_now(self):
        self.assertEqual(decide(st(share=True, connected="Home", peers=3))[0], "host")    # not "stay"
        self.assertEqual(decide(st(share=True, enabled=False))[0], "host")                 # automatic off: still opens
        self.assertEqual(decide(st(share=True, hosting=True, seen=[("BYTE-Mesh-0000", -30)]))[0], "host")  # keeps it

    def test_on_where_impossible(self):
        self.assertEqual(decide(st(share=True, host_class="none"))[0], "wait")
        self.assertEqual(decide(st(share=True, host_class="fixed_exclusive", connected="Home"))[0], "wait")
        self.assertEqual(decide(st(share=True, host_class="fixed_exclusive"))[0], "host")

    def test_off_never_opens(self):
        self.assertEqual(decide(st(share=False, hosting=True))[0], "stop_host")
        self.assertEqual(decide(st(share=False, search_s=10 ** 6))[0], "wait")
        self.assertEqual(decide(st(share=False, seen=[("BYTE-Mesh-0000", -40)]))[:2], ("join", "BYTE-Mesh-0000"))  # may still join

    def test_unset_is_automatic(self):
        self.assertEqual(decide(st(search_s=10 ** 6))[0], "host")


class ShareState(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def node(self):
        return types.SimpleNamespace(data_dir=self.dir, signing_key=types.SimpleNamespace(id=E2F1), running=True, links={},
                                     nearby=types.SimpleNamespace(drivers={}), event=lambda *a, **k: None, cfg={}, name="PC")

    def test_switch_and_own_state(self):
        h = Hotspot(self.node(), FakeDriver({}, host_class="fixed_parallel", connected="Home"))
        h.tick()
        self.assertFalse(h.state()["own"]["on"])
        s = h.set_share(True)
        self.assertTrue(s["own"]["on"]); self.assertEqual(s["own"]["ssid"], "BYTE-Mesh-E2F1"); self.assertTrue(s["own"]["byte"])
        s = h.set_share(False)
        self.assertFalse(s["own"]["on"]); self.assertEqual(s["own"]["line"], "Closed")
        self.assertFalse(Hotspot(self.node(), FakeDriver({})).share)   # kept in hotspot.json

    def test_foreign_hotspot_is_shown_not_touched(self):
        d = FakeDriver({}, host_class="none", can_join=False)
        d.foreign = lambda: "Hotspot-24"
        h = Hotspot(self.node(), d)
        s = h.set_share(True)
        self.assertTrue(s["own"]["on"]); self.assertFalse(s["own"]["byte"]); self.assertEqual(s["own"]["ssid"], "Hotspot-24")
        self.assertFalse(d.hosting())


class Page(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        for n, size in (("byte-app-0.6-abc.apk", 10), ("byte-app.exe", 20), ("byte-app-x86_64", 30), ("byte-app-armv7", 40), (".hidden", 1)):
            with open(os.path.join(self.dir, n), "wb") as f:
                f.write(b"x" * size)
        node = types.SimpleNamespace(data_dir=self.dir, cfg={"welcome_dir": self.dir, "welcome_addrs": ["127.0.0.1"], "welcome_ports": [0]},
                                     name="PC", event=lambda *a, **k: None)
        self.w = welcome.Welcome(node)

    def tearDown(self):
        self.w.sync(False)
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_files_and_order(self):
        f = welcome.files_in(self.dir)
        self.assertEqual(len(f), 4)
        big = lambda ua: welcome.page(f, ua).split('class="big"')[1][:400]
        self.assertIn("Get for Android", big("Mozilla/5.0 (Linux; Android 10)"))
        self.assertIn("Get for Windows", big("Mozilla/5.0 (Windows NT 10.0)"))
        self.assertIn("Get for Linux ARM", big("Mozilla/5.0 (X11; Linux armv7l)"))
        self.assertIn("Get for Linux", big("Mozilla/5.0 (X11; Linux x86_64)"))
        p = welcome.page(f, "Mozilla/5.0 (Linux; Android 10)")
        self.assertEqual(p.count('class="big"'), 1); self.assertEqual(p.count('class="s"'), 3)   # one big, the others small
        ios = welcome.page(f, "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)")
        self.assertNotIn('class="big"', ios); self.assertIn("No iPhone app yet", ios); self.assertEqual(ios.count('class="s"'), 4)
        self.assertIn("No app on this device yet", welcome.page([], ""))

    def test_newest_per_platform(self):
        for n in ("byte-app-0.7-045f133.apk", "byte-app-0.10-1a2b3c4.apk", "byte-app-0.9-windows.exe", "notes.txt"):
            with open(os.path.join(self.dir, n), "wb") as f:
                f.write(b"y" * 5)
        f = welcome.newest(welcome.files_in(self.dir))
        self.assertEqual([x[0] for x in f], ["byte-app-0.10-1a2b3c4.apk", "byte-app-0.9-windows.exe", "byte-app-x86_64", "byte-app-armv7"])
        self.assertEqual(welcome.version_of("byte-app-0.10-1a2b3c4.apk"), "0.10")
        self.assertEqual(welcome.version_of("byte-app-0.10.apk"), "0.10"); self.assertEqual(welcome.version_of("byte-app-1.2.3"), "")
        self.assertEqual(welcome.version_of("byte-app-x86_64"), "")
        p = welcome.page(f, "Mozilla/5.0 (Linux; Android 10)")
        self.assertIn("0.10 · 0.0 MB", p); self.assertNotIn("0.7", p.split("<ul>")[0]); self.assertNotIn("notes.txt", p)

    def test_relay_text_follows_the_code(self):
        """Factory default off (relayways.DEFAULT_ON = False): the app asks at its first start (owner 08:41); on: "On from the start"."""
        f = welcome.files_in(self.dir)
        old = getattr(welcome.relayways, "DEFAULT_ON", None)
        try:
            welcome.relayways.DEFAULT_ON = False
            self.assertIn("At the first start the app asks if you pass data on and earn BYTE", welcome.page(f, ""))
            welcome.relayways.DEFAULT_ON = True
            self.assertIn("On from the start", welcome.page(f, ""))
        finally:
            if old is None:
                del welcome.relayways.DEFAULT_ON
            else:
                welcome.relayways.DEFAULT_ON = old

    def test_release_files_of_the_node(self):
        rel = os.path.join(self.dir, "rel")
        os.mkdir(rel)
        apk = os.path.join(rel, "byte-android-0.11.apk")
        with open(apk, "wb") as f:
            f.write(b"z" * 7)
        upd = types.SimpleNamespace(body={"latest_app": 11}, local_file=lambda p: apk if p == "android" else None)
        self.w.node.updates = upd
        f = self.w.files()
        self.assertEqual(f[0][0], "byte-android-0.11.apk"); self.assertEqual(f[0][4], "0.11")   # newer than 0.6 in the folder
        self.w.sync(True)
        port = self.w.server.server_address[1]
        self.assertEqual(len(urllib.request.urlopen(f"http://127.0.0.1:{port}/dl/byte-android-0.11.apk", timeout=5).read()), 7)
        with self.assertRaises(urllib.error.HTTPError):   # the older file is no longer offered
            urllib.request.urlopen(f"http://127.0.0.1:{port}/dl/byte-app-0.6-abc.apk", timeout=5)

    def test_release_files_fall_back_to_the_newest_held(self):
        """Phone B right after the 0.114 release (task 5b74): the node knows 0.114 but holds only 0.113 -> the page offers
        0.113, not «No app on this device yet»; once the 0.114 file is here, that one."""
        rel = os.path.join(self.dir, "rel")
        os.mkdir(rel)
        old = os.path.join(rel, "byte-android-0.113.apk")
        with open(old, "wb") as f:
            f.write(b"o" * 9)
        held = {("android", 113): old}
        upd = types.SimpleNamespace(body={"latest_app": 114}, target=114,
                                    versions={114: {"b": {"latest_app": 114}}, 113: {"b": {"latest_app": 113}}, 112: {"b": {"latest_app": 112}}},
                                    local_file=lambda p, vid=114: held.get((p, vid)))
        self.w.node.updates = upd
        f = self.w.files()
        self.assertEqual([x[0] for x in f if x[3] == "android"], ["byte-android-0.113.apk"]); self.assertEqual(f[0][4], "0.113")
        new = os.path.join(rel, "byte-android-0.114.apk")
        with open(new, "wb") as f2:
            f2.write(b"n" * 5)
        held[("android", 114)] = new
        f = self.w.files()
        self.assertEqual([x[0] for x in f if x[3] == "android"], ["byte-android-0.114.apk"]); self.assertEqual(f[0][4], "0.114")

    def test_release_files_held_without_a_manifest(self):
        """Phone B for real (task 5b74): the node keeps only the newest manifest (update._forget), so `local_file` finds
        nothing for 0.113; the complete download byte-android-113.apk in <data_dir>/update is offered anyway (its final
        name exists only after the SHA check), the highest code per platform, parts and odd names never."""
        data = os.path.join(self.dir, "data")
        os.makedirs(os.path.join(data, "update"))
        for n, body in (("byte-android-112.apk", b"a" * 3), ("byte-android-113.apk", b"b" * 4), ("byte-android-114.apk.mesh.part", b"c" * 5),
                        ("byte-linux-armv7-113.zip", b"d" * 6), ("byte-linux-armv7-113.apk", b"x"), ("notes.txt", b"n")):
            with open(os.path.join(data, "update", n), "wb") as f:
                f.write(body)
        upd = types.SimpleNamespace(body={"latest_app": 114}, target=114, versions={114: {"b": {"latest_app": 114}}}, data_dir=data,
                                    local_file=lambda p, vid=114: None)
        self.w.node.updates = upd
        f = [x for x in self.w.files() if x[3] in ("android", "arm")]
        self.assertEqual([(x[0], x[4], x[1]) for x in f], [("byte-android-113.apk", "0.113", 4), ("byte-linux-armv7-113.zip", "0.113", 6)])
        self.w.sync(True)
        port = self.w.server.server_address[1]
        self.assertEqual(urllib.request.urlopen(f"http://127.0.0.1:{port}/dl/byte-android-113.apk", timeout=5).read(), b"b" * 4)
        self.assertIn("byte-android-113.apk", urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5).read().decode())

    def test_words(self):
        """owner 12.12.: no money units, no "free", no internet talk, no device or network names; works offline."""
        raw = welcome.page(welcome.files_in(self.dir), "Mozilla/5.0 (Linux; Android 10)")
        p = re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", "", raw, flags=re.S)).lower()   # the visible text
        for bad in ("cent", "franc", "chf", "dollar", "$", "free", "online", "node", " pc", "genesis"):
            self.assertNotIn(bad, p, bad)
        # owner 21.12.2026 18:39: the page says how the internet comes after the app (only through BYTE, paid), never direct
        self.assertIn(welcome.INTERNET_TEXT.lower(), p); self.assertIn("internet through byte", p)
        for bad in ("http://", "https://", "@import", "<link", "<script", "url("):   # nothing from outside: works offline
            self.assertNotIn(bad, raw, bad)
        self.assertIn(welcome.RELAY_TEXT[welcome.relay_default_on()].lower(), p)   # says what the code does
        for good in ("messages, calls, files, pages", "you decide", "private", "byte", "wi-fi, bluetooth or cable"):
            self.assertIn(good, p)

    def test_server_lifecycle_and_safety(self):
        self.w.sync(True)
        self.assertTrue(self.w.state()["on"])
        port = self.w.server.server_address[1]
        self.assertEqual(self.w.server.server_address[0], "127.0.0.1")
        base = f"http://127.0.0.1:{port}"
        body = urllib.request.urlopen(base + "/", timeout=5).read().decode()
        self.assertIn("Get BYTE", body); self.assertIn("byte-app.exe", body); self.assertNotIn(".hidden", body)
        self.assertEqual(len(urllib.request.urlopen(base + "/dl/byte-app.exe", timeout=5).read()), 20)
        for bad in ("/dl/..%2F..%2Fsecret", "/dl/.hidden", "/dl/nope.apk"):
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(base + bad, timeout=5)
            self.assertEqual(e.exception.code, 404)
        r = urllib.request.urlopen(base + "/generate_204", timeout=5)   # follows the redirect to the page
        self.assertIn("Get BYTE", r.read().decode())
        self.w.sync(False)
        self.assertFalse(self.w.state()["on"])

    def test_off_in_config(self):
        self.w.on_cfg = False
        self.w.sync(True)
        self.assertFalse(self.w.state()["on"])


def dns_query(name, qtype=1, qid=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return qid.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q + qtype.to_bytes(2, "big") + b"\x00\x01"


class CaptiveDnsAnswers(unittest.TestCase):
    """Pure answers: every A name -> the hotspot address, AAAA empty, junk ignored."""

    def test_answers(self):
        r = welcome.dns_answer(dns_query("connectivitycheck.gstatic.com"), "192.168.72.1")
        self.assertEqual(r[:2], b"\x12\x34")
        self.assertTrue(r[2] & 0x80)                                   # a response
        self.assertEqual(r[3] & 0x0F, 0)                               # NOERROR
        self.assertEqual(int.from_bytes(r[6:8], "big"), 1)             # one answer
        self.assertEqual(r[-4:], bytes([192, 168, 72, 1]))
        r6 = welcome.dns_answer(dns_query("captive.apple.com", qtype=28), "192.168.72.1")
        self.assertEqual(int.from_bytes(r6[6:8], "big"), 0)            # AAAA: empty, phones fall back to IPv4
        self.assertIsNone(welcome.dns_answer(b"\x00" * 5, "198.51.100.4"))
        self.assertIsNone(welcome.dns_answer(r, "198.51.100.4"))             # a response is never answered
        self.assertIsNone(welcome.dns_answer(dns_query("x")[:-3], "198.51.100.4"))

    def test_never_on_all_addresses(self):
        with self.assertRaises(ValueError):
            welcome.CaptiveDns("0.0.0.0", 0)


class CaptivePortal(unittest.TestCase):
    """Fake hotspot address 127.0.0.1, free ports (never the real port 53)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        with open(os.path.join(self.dir, "byte-app-0.6.apk"), "wb") as f:
            f.write(b"x" * 10)
        self.node = types.SimpleNamespace(data_dir=self.dir, name="PC", event=lambda *a, **k: None,
                                          cfg={"welcome_dir": self.dir, "welcome_addrs": ["127.0.0.1"],
                                               "welcome_ports": [0], "welcome_dns_port": 0})
        self.w = welcome.Welcome(self.node)

    def tearDown(self):
        self.w.sync(False)
        shutil.rmtree(self.dir, ignore_errors=True)

    def ask(self, name, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        try:
            s.sendto(dns_query(name), ("127.0.0.1", port))
            return s.recvfrom(1500)[0]
        finally:
            s.close()

    def test_dns_runs_only_on_the_open_byte_hotspot(self):
        self.w.sync(True, captive=False)                     # e.g. Windows Mobile Hotspot "Hotspot-24": page yes, DNS no
        st = self.w.state()
        self.assertTrue(st["on"]); self.assertFalse(st["captive"]); self.assertIn("Only on a BYTE hotspot", st["captive_reason"])
        self.w.sync(True, captive=True)
        st = self.w.state()
        self.assertTrue(st["captive"])
        # the page sits on a free port here, not on 80: the DNS catches the names, but the systems' probes (port 80) miss
        # the page, so it does not open by itself, and the reason says so (the PC 31.12.2026: Caddy and http.sys held 80)
        self.assertFalse(st["self_opening"]); self.assertEqual(st["port"], self.w.server.server_address[1])
        self.assertIn("port 80", st["captive_reason"]); self.assertIn(str(st["port"]), st["captive_reason"]); self.assertIn(st["url"], st["captive_reason"])
        port = self.w.dns.port
        self.assertEqual(self.w.dns.addr, "127.0.0.1")
        self.assertEqual(self.ask("www.google.com", port)[-4:], bytes([127, 0, 0, 1]))
        self.w.sync(False)
        self.assertFalse(self.w.state()["captive"]); self.assertIsNone(self.w.dns)

    def test_port_taken_is_honest(self):
        busy = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        busy.bind(("127.0.0.1", 0))
        try:
            self.node.cfg["welcome_dns_port"] = busy.getsockname()[1]
            self.w = welcome.Welcome(self.node)
            self.w.sync(True, captive=True)
            st = self.w.state()
            self.assertTrue(st["on"])
            self.assertFalse(st["captive"])
            self.assertIn("cannot be bound", st["captive_reason"])
            # Android with root: the app redirects the guests' UDP 53 itself, so the fallback port is good enough
            self.w.sync(True, captive=True, addr="127.0.0.1", captive_external=True)
            st = self.w.state()
            self.assertTrue(st["captive"]); self.assertEqual(st["dns_port"], welcome.DNS_FALLBACK_PORT)
            self.assertTrue(st["self_opening"]); self.assertEqual(st["captive_reason"], "")   # the app's firewall brings port 80 here
            self.assertEqual(self.ask("example.org", welcome.DNS_FALLBACK_PORT)[-4:], bytes([127, 0, 0, 1]))
        finally:
            busy.close()

    def test_a_forwarder_on_port_80_makes_the_page_self_opening(self):
        """The PC 31.12.2026 (task 7078): Windows' portproxy holds 0.0.0.0:80 for another site, the page sits on 8480; a
        second portproxy rule 192.168.137.1:80 -> 8480 brings the probes to the page. The node sees that for itself (a probe
        to port 80 of its address comes back as its own page, header X-BYTE-Welcome) and says self_opening; the moment
        the forwarder is gone, the honest reason is back."""
        self.w.sync(True, captive=True)
        self.assertFalse(self.w.state()["self_opening"])
        page_port = self.w.server.server_address[1]
        fwd = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        fwd.bind(("127.0.0.1", 0)); fwd.listen(5); fwd.settimeout(0.5)
        stop = threading.Event()

        def relay(c):
            with c:
                c.settimeout(3)
                req = b""
                while b"\r\n\r\n" not in req:
                    chunk = c.recv(2048)
                    if not chunk:
                        return
                    req += chunk
                with socket.create_connection(("127.0.0.1", page_port), timeout=3) as up:
                    up.sendall(req)
                    while True:
                        chunk = up.recv(4096)
                        if not chunk:
                            break
                        c.sendall(chunk)

        def serve():
            while not stop.is_set():
                try:
                    c, _ = fwd.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                threading.Thread(target=relay, args=(c,), daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()
        try:
            self.w.probe_port = fwd.getsockname()[1]
            self.w._port80 = (0.0, False)
            st = self.w.state()
            self.assertTrue(st["self_opening"]); self.assertTrue(st["probe_port_ours"]); self.assertEqual(st["captive_reason"], "")
            # the answer the systems see through the forwarder: 302 to the page, marked as BYTE's
            c = socket.create_connection(("127.0.0.1", self.w.probe_port), timeout=3)
            c.sendall(b"GET /generate_204 HTTP/1.0\r\nHost: connectivitycheck.gstatic.com\r\n\r\n")
            head = b""
            while b"\r\n\r\n" not in head:
                head += c.recv(4096)
            c.close()
            self.assertIn(b" 302 ", head.split(b"\r\n")[0]); self.assertIn(b"X-BYTE-Welcome: portal", head)
            self.assertIn(("Location: " + st["url"]).encode(), head)
        finally:
            stop.set(); fwd.close()
        self.w._port80 = (0.0, False)
        st = self.w.state()
        self.assertFalse(st["self_opening"]); self.assertFalse(st["probe_port_ours"]); self.assertIn("forward it to port", st["captive_reason"])

    def test_probes_trigger_the_portal(self):
        """Android expects 204, iPhone the "Success" page, Windows "Microsoft Connect Test": none of them comes back."""
        self.w.sync(True, captive=True)
        port = self.w.server.server_address[1]

        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        op = urllib.request.build_opener(NoFollow)
        for path, host in (("/generate_204", "connectivitycheck.gstatic.com"), ("/hotspot-detect.html", "captive.apple.com"),
                           ("/connecttest.txt", "www.msftconnecttest.com"), ("/ncsi.txt", "www.msftncsi.com"),
                           ("/generate_204", "connect.rom.miui.com"), ("/generate_204", "connectivitycheck.platform.hicloud.com"),
                           ("/success.txt", "detectportal.firefox.com"), ("/check_network_status.txt", "nmcheck.gnome.org")):
            rq = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": host})
            with self.assertRaises(urllib.error.HTTPError) as e:
                op.open(rq, timeout=5)
            self.assertEqual(e.exception.code, 302, path)            # not 204, not "Success", not "Microsoft Connect Test"
            self.assertEqual(e.exception.headers["Location"], self.w.url)
        rq = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Host": "example.com"})
        with self.assertRaises(urllib.error.HTTPError) as e:        # any other name: to our own address
            op.open(rq, timeout=5)
        self.assertEqual(e.exception.headers["Location"], self.w.url)
        # NetworkManager (Ubuntu, GNOME): GET / on connectivity-check.ubuntu.com expects «X-NetworkManager-Status: online»
        rq = urllib.request.Request(f"http://127.0.0.1:{port}/", headers={"Host": "connectivity-check.ubuntu.com"})
        with self.assertRaises(urllib.error.HTTPError) as e:
            op.open(rq, timeout=5)
        self.assertEqual(e.exception.code, 302); self.assertIsNone(e.exception.headers.get("X-NetworkManager-Status"))
        rs = urllib.request.urlopen(self.w.url, timeout=5)
        self.assertIsNone(rs.headers.get("X-NetworkManager-Status"))
        body = urllib.request.urlopen(self.w.url, timeout=5).read().decode()
        self.assertIn("You decide", body); self.assertIn("byte-app-0.6.apk", body)
        self.assertNotIn("Success", body); self.assertNotIn("Microsoft Connect Test", body)


class OwnersHotspotPortal(unittest.TestCase):
    """The owner's own hotspot (Windows Mobile Hotspot «Hotspot-24») with the portal switched on: a guest without the app
    gets the hotspot address for every name, a known device (the app, linked to this node) gets the real answer of this
    device's own DNS server, forwarded unchanged; when no server answers it gets SERVFAIL, never the portal address."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)   # a fake upstream DNS server: every A name -> 9.9.9.9
        self.up.bind(("127.0.0.1", 0)); self.up.settimeout(3)
        self.up_port = self.up.getsockname()[1]
        self.up_seen = []
        self.up_on = True

        def serve():
            while self.up_on:
                try:
                    q, src = self.up.recvfrom(1500)
                except (socket.timeout, OSError):
                    continue
                self.up_seen.append(q)
                self.up.sendto(welcome.dns_answer(q, "9.9.9.9"), src)
        self.t = threading.Thread(target=serve, daemon=True); self.t.start()
        self.known = set()
        self.node = types.SimpleNamespace(data_dir=self.dir, name="PC", event=lambda *a, **k: None,
                                          cfg={"welcome_dir": self.dir, "welcome_addrs": ["127.0.0.1"], "welcome_ports": [0],
                                               "welcome_dns_port": 0, "welcome_dns_upstream": [("127.0.0.1", self.up_port)]})
        self.w = welcome.Welcome(self.node)

    def tearDown(self):
        self.w.sync(False)
        self.up_on = False
        self.up.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def ask(self, name, port, qid=0x4242):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(4)
        try:
            s.sendto(dns_query(name, qid=qid), ("127.0.0.1", port))
            return s.recvfrom(1500)[0]
        finally:
            s.close()

    def test_guest_sees_the_portal_known_device_keeps_its_names(self):
        self.w.sync(True, captive=True, forward=lambda ip: ip in self.known)
        st = self.w.state()
        self.assertTrue(st["captive"]); self.assertTrue(st["forwarding"]); self.assertEqual(st["upstream"], ["127.0.0.1"])
        port = self.w.dns.port
        self.assertEqual(self.ask("www.google.com", port)[-4:], bytes([127, 0, 0, 1]))     # a guest: the portal
        self.assertEqual(self.up_seen, [])                                                 # nothing forwarded for a guest
        self.known.add("127.0.0.1")                                                        # now a device with the app
        r = self.ask("www.google.com", port, qid=0x3131)
        self.assertEqual(r[:2], b"\x31\x31"); self.assertEqual(r[-4:], bytes([9, 9, 9, 9]))   # the upstream's answer, same id
        self.assertEqual(len(self.up_seen), 1)
        self.assertEqual(self.w.state()["forwarded"], 1); self.assertEqual(self.w.state()["answered"], 1)
        self.known.clear()
        self.assertEqual(self.ask("www.google.com", port)[-4:], bytes([127, 0, 0, 1]))     # a guest again

    def test_no_upstream_answer_is_servfail_not_the_portal(self):
        self.up_on = False
        self.up.close()                       # the device's DNS server is gone
        self.w.sync(True, captive=True, forward=lambda ip: True)
        r = self.ask("example.org", self.w.dns.port)
        self.assertEqual(r[3] & 0x0F, 2)      # SERVFAIL: the known device asks again, never lands on the portal by mistake
        self.assertEqual(int.from_bytes(r[6:8], "big"), 0)

    def test_without_the_switch_the_dns_does_not_run_and_a_byte_hotspot_reopens_it_plain(self):
        self.w.sync(True, captive=False, forward=lambda ip: True)   # the owner's hotspot, portal switch off: page yes, DNS no
        st = self.w.state()
        self.assertTrue(st["on"]); self.assertFalse(st["captive"]); self.assertFalse(st["forwarding"])
        self.w.sync(True, captive=True, forward=lambda ip: True)    # switched on
        self.assertTrue(self.w.state()["forwarding"])
        self.w.sync(True, captive=True)                             # BYTE's own hotspot: nobody is forwarded, the DNS reopens plain
        st = self.w.state()
        self.assertTrue(st["captive"]); self.assertFalse(st["forwarding"])
        self.assertEqual(self.ask("x.example", self.w.dns.port)[-4:], bytes([127, 0, 0, 1]))

    def test_system_dns_names_this_devices_servers(self):
        servers = welcome.system_dns()
        for s in servers:
            socket.inet_aton(s)
            self.assertNotIn(s, ("0.0.0.0",))
        self.assertLessEqual(len(servers), 4)
        if servers:
            self.assertNotIn(servers[0], welcome.system_dns(exclude=(servers[0],)))
        self.assertEqual(welcome.dns_servfail(b"\x00" * 5), None)


class OpenHotspot(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def node(self):
        return types.SimpleNamespace(data_dir=self.dir, signing_key=types.SimpleNamespace(id=E2F1), running=True, links={},
                                     nearby=types.SimpleNamespace(drivers={}), event=lambda *a, **k: None, cfg={}, name="PC")

    def test_open_without_password_and_qr(self):
        d = FakeDriver({}, host_class="fixed_parallel", connected="Home")
        h = Hotspot(self.node(), d)
        o = h.set_share(True)["own"]
        self.assertTrue(o["on"]); self.assertTrue(o["open"]); self.assertIsNone(o["passphrase"])
        self.assertEqual(o["qr"], "WIFI:T:nopass;S:BYTE-Mesh-E2F1;;")
        self.assertIsNone(d.air["BYTE-Mesh-E2F1"]["pw"])               # really hosted without a password

    def test_joiner_uses_no_password_for_open(self):
        air = {}
        host = Hotspot(self.node(), FakeDriver(air, host_class="fixed_parallel"))
        host.set_share(True)
        j_dir = tempfile.mkdtemp()
        try:
            jn = types.SimpleNamespace(data_dir=j_dir, signing_key=types.SimpleNamespace(id="0000aaaa"), running=True, links={},
                                       nearby=types.SimpleNamespace(drivers={}), event=lambda *a, **k: None, cfg={}, name="J")
            jd = FakeDriver(air, host_class="none")
            j = Hotspot(jn, jd)
            j.tick()
            self.assertEqual(jd.conn, "BYTE-Mesh-E2F1")
        finally:
            shutil.rmtree(j_dir, ignore_errors=True)

    def test_name_changeable_always_byte(self):
        d = FakeDriver({}, host_class="fixed_parallel")
        h = Hotspot(self.node(), d)
        h.set_share(True)
        o = h.set_name("Cafe Luna")["own"]
        self.assertEqual(o["ssid"], "BYTE-Cafe Luna"); self.assertIn("BYTE-Cafe Luna", d.air)
        self.assertNotIn("BYTE-Mesh-E2F1", d.air)                       # reopened under the new name
        self.assertEqual(Hotspot(self.node(), FakeDriver({})).own_ssid, "BYTE-Cafe Luna")   # kept in hotspot.json
        self.assertEqual(hs.clean_name("BYTE-x" + "y" * 40).encode().__len__(), 32)
        with self.assertRaises(ValueError):
            hs.clean_name("  ")

    def test_windows_needs_wpa2_and_shows_owner_password(self):
        st = {"ok": True, "state": "On", "ssid": "Hotspot-24", "pass": "secret-pass-1"}
        d = hs.WindowsDriver()
        d.status = lambda max_age=4: st
        d.scan = lambda: []
        d.connected = lambda: "Home"
        h = Hotspot(self.node(), d)
        h.tick()
        o = h.state()["own"]
        self.assertEqual((o["ssid"], o["open"], o["passphrase"]), ("Hotspot-24", False, "secret-pass-1"))
        self.assertEqual(o["qr"], "WIFI:T:WPA;S:Hotspot-24;P:secret-pass-1;;")
        self.assertIn("WPA2", o["note"]); self.assertIn("not switched by BYTE", o["note"])
        # Windows: a BYTE hotspot needs WPA2, so its name carries the password (owner 21.12.2026 18:38; 1.1.2027 15:38 «BYTE @name 12345678»)
        self.assertEqual(h.own_ssid, hs.hotspot_name_for(h.nick())); self.assertEqual(h.own_ssid, "BYTE 12345678")   # this fake node holds no handle
        self.assertEqual(h.host_pw(), "12345678")
        self.assertEqual(hs.wifi_qr(h.own_ssid, h.host_pw()), "WIFI:T:WPA;S:BYTE 12345678;P:12345678;;")

    def test_wifi_scan_and_join(self):
        air = {"BYTE-Mesh-0000": {"pw": None, "dbm": -40}, "Cafe": {"pw": "cafe-pass-9", "dbm": -70},
               "Home": {"pw": "home-pass-1", "dbm": -55}}
        d = FakeDriver(air, host_class="none", connected="Home")
        h = Hotspot(self.node(), d)
        nets = h.wifi_scan()["networks"]
        self.assertEqual([n["ssid"] for n in nets], ["Home", "BYTE-Mesh-0000", "Cafe"])   # connected, BYTE, then signal
        self.assertEqual(nets[1], {"ssid": "BYTE-Mesh-0000", "signal": 100, "secure": False, "byte": True, "connected": False})
        self.assertTrue(nets[2]["secure"]); self.assertFalse(nets[2]["byte"])
        self.assertEqual(h.wifi_join("Cafe", "short"), {"ok": False, "error": "A Wi-Fi password has 8 to 63 characters."})
        self.assertFalse(h.wifi_join("Cafe", "wrong-pass-0")["ok"])
        self.assertEqual(h.wifi_join("Cafe", "cafe-pass-9"), {"ok": True})
        self.assertEqual(h.wifi_join("BYTE-Mesh-0000"), {"ok": True})   # open: no password
        self.assertEqual(d.conn, "BYTE-Mesh-0000")


class NetshParse(unittest.TestCase):
    DE = ("SSID 1 : Offen-Cafe\n    Netzwerktyp             : Infrastruktur\n    Authentifizierung       : Offen\n"
          "    Verschl\u00fcsselung         : Keine\n    BSSID 1                 : aa:bb:cc:00:00:05\n         Signal             : 50%  \n"
          "SSID 2 : Phone A\n    Authentifizierung       : WPA2-Personal\n    Verschl\u00fcsselung         : CCMP\n"
          "    BSSID 1  : 72:7a\n         Signal             : 90%\n    BSSID 2  : 72:7b\n         Signal             : 40%\n")
    EN = "SSID 1 : BYTE-Mesh-C937\n    Authentication          : Open\n    Encryption              : None\n         Signal   : 77%\n"

    def test_german_and_english(self):
        self.assertEqual(hs.parse_netsh_full(self.DE), [{"ssid": "Offen-Cafe", "signal": 50, "secure": False},
                                                        {"ssid": "Phone A", "signal": 90, "secure": True}])
        self.assertEqual(hs.parse_netsh_full(self.EN), [{"ssid": "BYTE-Mesh-C937", "signal": 77, "secure": False}])

    def test_profile_xml(self):
        x = hs.windows_profile_xml("A&B")
        self.assertIn("<authentication>open</authentication>", x); self.assertIn("A&amp;B", x)
        self.assertIn("<hex>412642</hex>", x); self.assertNotIn("sharedKey", x)
        x = hs.windows_profile_xml("Cafe", "pa<ss>word")
        self.assertIn("WPA2PSK", x); self.assertIn("pa&lt;ss&gt;word", x); self.assertIn("<connectionMode>manual", x)


if __name__ == "__main__":
    unittest.main()


class DeadAddress(unittest.TestCase):
    """Task 5194 (24.12.2026): phone B's welcome server spun on a listening socket whose address had gone (accept() EINVAL,
    5'600 syscalls a second for 13 hours). A dead listening socket must end the server within seconds, and sync() must
    open the page again on an address that exists; the captive DNS alike."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        node = types.SimpleNamespace(data_dir=self.dir, cfg={"welcome_dir": self.dir, "welcome_addrs": ["127.0.0.1"], "welcome_ports": [0],
                                                             "welcome_dns_port": 0},
                                     name="PC", event=lambda *a, **k: None)
        self.w = welcome.Welcome(node)
        self.pause = welcome.ERROR_PAUSE_S
        welcome.ERROR_PAUSE_S = 0.01

    def tearDown(self):
        welcome.ERROR_PAUSE_S = self.pause
        self.w.sync(False)
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_a_dead_listening_socket_ends_the_server_and_sync_reopens_the_page(self):
        import time as _t
        self.w.sync(True)
        srv = self.w.server
        self.assertIsNotNone(srv)
        port = srv.server_address[1]

        class Gone:
            """The phone's situation (Linux reports POLLERR|POLLHUP on the listening socket whose address went, and
            accept() fails with EINVAL for ever): here a client in the backlog keeps the socket readable and accept fails."""

            def __init__(self, real):
                self.real = real

            def accept(self):
                raise OSError(22, "Invalid argument")

            def __getattr__(self, n):
                return getattr(self.real, n)

        srv.socket = Gone(srv.socket)
        c = socket.create_connection(("127.0.0.1", port), timeout=5)   # readable from now on, never accepted
        self.addCleanup(c.close)
        t0 = _t.time()
        while not srv.dead and _t.time() - t0 < 5:
            _t.sleep(0.05)
        self.assertTrue(srv.dead, "the server notices the dead socket within seconds")
        self.assertLess(srv.errors, welcome.DEAD_ERRORS + 5, "no hot loop: it stopped right after the limit")
        self.w.sync(True)                # the hotspot tick: the dead server goes, the page opens again
        self.assertIsNot(self.w.server, srv)
        self.assertTrue(self.w.state()["on"])
        self.assertEqual(self.w.server.server_address[0], "127.0.0.1")
        self.assertNotEqual(self.w.server.server_address[1], port)
        self.assertIn("Get BYTE", urllib.request.urlopen(f"http://127.0.0.1:{self.w.server.server_address[1]}/", timeout=5).read().decode())

    def test_an_address_that_left_the_device_closes_the_page(self):
        self.w.sync(True)
        self.assertTrue(self.w.state()["on"])
        self.w.addr = "203.0.113.7"      # as if the hotspot address the page listens on had vanished (TEST-NET, never here)
        self.w.sync(True)
        self.assertTrue(self.w.state()["on"])
        self.assertEqual(self.w.server.server_address[0], "127.0.0.1")   # reopened on an address that exists

    def test_captive_dns_gives_up_a_dead_socket(self):
        import time as _t
        self.w.sync(True, captive=True)
        dns = self.w.dns
        self.assertIsNotNone(dns)
        dns.sock.close()
        t0 = _t.time()
        while not dns.dead and _t.time() - t0 < 5:
            _t.sleep(0.05)
        self.assertTrue(dns.dead)
        self.w.sync(True, captive=True)
        self.assertIsNot(self.w.dns, dns)
        self.assertTrue(self.w.state()["captive"])

    def test_addr_present(self):
        self.assertTrue(welcome.addr_present("127.0.0.1"))
        self.assertFalse(welcome.addr_present("203.0.113.7"))
