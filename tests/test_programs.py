"""Hosted programs (mesh/programs, docs/PROGRAMS.md): the sandbox holds, the rights are enforced, and a program is
reachable through the BYTE network like a hosted site.

Security (hand-written wasm modules, no toolchain needed):
- endless loop -> stopped by the fuel budget within the event; the node keeps running
- memory eater -> the memory ceiling holds (pages never above the limit)
- deadline -> a loop with a huge fuel budget is stopped by the wall clock
- a module that imports WASI / anything but byte.call+byte.log is refused at install; missing exports too
- pay without a grant, above the per-call limit, above the daily limit -> refused, nothing leaves the balance
- net to a host the owner did not list -> refused; the node's master switch off -> refused
- store beyond its quota -> refused, old value kept
- unknown host call -> error, counted as denied
- answer larger than response_max -> cut
- log flood -> bounded
- a pointer outside the module's memory -> trap, no crash of the node
- 5 traps in a row -> status «crashed», program stopped
- too many requests per minute -> 429
- ZIP with ../ paths -> those files are ignored, nothing written outside the program folder

Network (three real nodes Visitor -Wi-Fi- Relay -Wi-Fi- Host on 127.0.0.1):
- Host runs hello-api (the Rust example, byte/examples/programs/dist); Visitor gets the dynamic page and a POST answer
  over the relay, pays for the bytes (host rate + relay)
- Host runs exchange-bot in test mode with a pay grant; Visitor registers an order; a simulated transfer pays
  Visitor BYTE through the network; the same tx again pays nothing; an amount above the per-call limit is refused

python -m unittest tests.test_programs -v
"""
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import programs  # noqa: E402
from mesh.programs import rights, sandbox  # noqa: E402
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh import pricing  # noqa: E402
from tests.test_mesh import make_config  # noqa: E402

DIST = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "byte", "examples", "programs", "dist")

ALLOC = """
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const HEAP))
  (func $grow_to (param $need i32)
    (block $ok
      (loop $l
        (br_if $ok (i32.le_u (local.get $need) (i32.mul (memory.size) (i32.const 65536))))
        (br_if $ok (i32.eq (memory.grow (i32.const 1)) (i32.const -1)))
        (br $l))))
  (func (export "byte_alloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $heap))
    (global.set $heap (i32.add (global.get $heap) (local.get $n)))
    (call $grow_to (global.get $heap))
    (local.get $p))
"""


def wat(body, imports=True, heap=4096):
    head = '(import "byte" "call" (func $call (param i32 i32) (result i64)))\n(import "byte" "log" (func $log (param i32 i32)))' if imports else ""
    return sandbox.wasmtime.wat2wasm(f"(module {head} {ALLOC.replace('HEAP', str(heap))} {body})")


def wat_const(text):
    """byte_handle answers with a constant JSON text."""
    data = json.dumps(text) if isinstance(text, dict) else text
    enc = data.encode().decode("latin-1").replace("\\", "\\\\").replace('"', '\\"')
    return wat(f'''
  (data (i32.const 1024) "{enc}")
  (func (export "byte_handle") (param i32 i32) (result i64)
    (i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const {len(data.encode())})))''', heap=1024 + len(data.encode()) + 64)


def wat_call(op):
    """byte_handle makes one host call with `op` and hands the host's answer back as its answer."""
    data = json.dumps(op)
    enc = data.replace("\\", "\\\\").replace('"', '\\"')
    return wat(f'''
  (data (i32.const 1024) "{enc}")
  (func (export "byte_handle") (param i32 i32) (result i64)
    (call $call (i32.const 1024) (i32.const {len(data.encode())})))''')


SPIN = wat('(func (export "byte_handle") (param i32 i32) (result i64) (loop $l (br $l)) (i64.const 0))')
EAT = wat('''(func (export "byte_handle") (param i32 i32) (result i64)
    (loop $l (drop (memory.grow (i32.const 4))) (br $l)) (i64.const 0))''')
UNREACHABLE = wat('(func (export "byte_handle") (param i32 i32) (result i64) (unreachable))')
BADPTR = wat('(func (export "byte_handle") (param i32 i32) (result i64) (i64.const 0x7fff000000000010))')
LOGFLOOD = wat('''
  (data (i32.const 1024) "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
  (data (i32.const 2048) "{}")
  (func (export "byte_handle") (param i32 i32) (result i64)
    (local $i i32)
    (loop $l (call $log (i32.const 1024) (i32.const 250)) (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const 20000))))
    (i64.or (i64.shl (i64.const 2048) (i64.const 32)) (i64.const 2)))''')


def zip_of(wasm, manifest=None, extra=None):
    m = {"abi": 1, "name": "t-prog", "title": "T", "version": "1", "wasm": "main.wasm"}
    m.update(manifest or {})
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("program.json", json.dumps(m))
        z.writestr("main.wasm", wasm)
        for n, d in (extra or {}).items():
            z.writestr(n, d)
    return b.getvalue()


def wait(cond, secs=30):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(0.2)
    return False


class FakeNode:
    """Enough of a node for the sandbox and rights tests (no network)."""

    def __init__(self, folder):
        self.data_dir = folder
        self.cfg = {}
        self.events = []
        self.running = True
        self.ledger = None
        self.topo = {}
        self.paid = []

        class K:
            id = "ab" * 32
        self.signing_key = K()
        self.account = K()

    def event(self, kind, text, **kw):
        self.events.append((kind, text))

    def pay(self, to, amount, gift=False):
        self.paid.append((to, amount))
        return {"head": {"accepted": True}, "stat": {"route": ["me", to[:6]]}}

    def names_resolve(self, text):
        return {"status": "free", "targets": []}


@unittest.skipUnless(sandbox.available(), "wasmtime is not installed")
class Sandbox(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.node = FakeNode(self.folder)
        self.pr = programs.Programs(self.node)
        self.pr.start()

    def tearDown(self):
        self.pr.running = False
        for p in list(self.pr.items.values()):
            p.stop()
        shutil.rmtree(self.folder, ignore_errors=True)

    def install(self, wasm, grants=None, manifest=None, extra=None, **kw):
        s = self.pr.install(zip_of(wasm, manifest, extra), grants, **kw)
        p = self.pr.get(s["pid"])
        # the test modules do the same thing for every event, also for «start»: let that one pass, then count from zero
        wait(lambda: p.counters["events"] >= 1, 10)
        p.counters.update(events=0, traps=0, denied=0, paid=0, http=0, net_bytes=0)
        p.trap_times = []
        p.allow.s.update(pay=0, net=0)
        p.store.clear()
        self.node.paid.clear()
        return p

    def test_endless_loop_is_stopped_by_fuel(self):
        p = self.install(SPIN, {"cpu": {"fuel_per_event": 5_000_000, "ms_per_event": 5000}})
        t0 = time.time()
        with self.assertRaises(programs.ProgramError) as cm:
            p.ask({"kind": "test"})
        self.assertIn("fuel", str(cm.exception))
        self.assertLess(time.time() - t0, 3)
        self.assertEqual(p.counters["traps"], 1)
        self.assertTrue(p.running)   # one trap does not stop the program

    def test_memory_eater_hits_the_ceiling(self):
        p = self.install(EAT, {"cpu": {"memory_mb": 2, "fuel_per_event": 2_000_000}})
        with self.assertRaises(programs.ProgramError):
            p.ask({"kind": "test"})
        # the ceiling: never more than 2 MB = 32 pages (grow refused), then fuel ends the loop
        self.assertLessEqual(p.summary()["memory_pages"], 32)

    def test_deadline_stops_a_long_event(self):
        p = self.install(SPIN, {"cpu": {"fuel_per_event": 5_000_000_000, "ms_per_event": 300}})
        t0 = time.time()
        with self.assertRaises(programs.ProgramError) as cm:
            p.ask({"kind": "test"})
        self.assertIn("deadline", str(cm.exception))
        self.assertLess(time.time() - t0, 3)

    def test_wasi_and_other_imports_are_refused(self):
        bad = sandbox.wasmtime.wat2wasm('(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))'
                                        + ALLOC.replace("HEAP", "4096") + '(func (export "byte_handle") (param i32 i32) (result i64) (i64.const 0)))')
        with self.assertRaises(sandbox.SandboxError) as cm:
            self.pr.install(zip_of(bad))
        self.assertIn("wasi_snapshot_preview1.fd_write", str(cm.exception))
        self.assertEqual(self.pr.items, {})
        noexp = sandbox.wasmtime.wat2wasm('(module (memory (export "memory") 1))')
        with self.assertRaises(sandbox.SandboxError) as cm:
            self.pr.install(zip_of(noexp))
        self.assertIn("byte_alloc", str(cm.exception))
        with self.assertRaises(sandbox.SandboxError):
            self.pr.install(zip_of(b"not wasm at all"))

    def test_pay_without_grant_and_above_limits(self):
        p = self.install(wat_call({"op": "pay", "to": "cd" * 32, "amount": 5}))
        r = p.ask({"kind": "test"})
        self.assertIn("not allowed to send BYTE", r["error"])
        self.assertEqual(self.node.paid, [])
        self.assertEqual(p.counters["denied"], 1)
        # granted 10 per call, 12 per day: 5 ok, 5 ok, third 5 refused (daily), 11 refused (per call)
        p2 = self.install(wat_call({"op": "pay", "to": "cd" * 32, "amount": 5}), {"pay": {"on": True, "per_day": 12, "per_call": 10}}, {"name": "payer"})
        self.assertNotIn("error", p2.ask({"kind": "test"}))
        self.assertNotIn("error", p2.ask({"kind": "test"}))
        self.assertIn("daily limit", p2.ask({"kind": "test"})["error"])
        self.assertEqual(self.node.paid, [("cd" * 32, 5), ("cd" * 32, 5)])
        p3 = self.install(wat_call({"op": "pay", "to": "cd" * 32, "amount": 11}), {"pay": {"on": True, "per_day": 1000, "per_call": 10}}, {"name": "payer3"})
        self.assertIn("limit per payment", p3.ask({"kind": "test"})["error"])
        # a payment the network refuses gives the quota back
        self.node.pay = lambda to, amount, gift=False: {"head": {"accepted": False, "text": "no route"}, "stat": {}}
        p4 = self.install(wat_call({"op": "pay", "to": "cd" * 32, "amount": 7}), {"pay": {"on": True, "per_day": 7, "per_call": 7}}, {"name": "payer4"})
        self.assertIn("not accepted", p4.ask({"kind": "test"})["error"])
        self.assertEqual(p4.allow.today()["pay"], 0)
        self.assertEqual(p4.counters["paid"], 0)

    def test_net_only_to_listed_hosts(self):
        p = self.install(wat_call({"op": "net", "url": "https://example.com/x"}), {"net": {"on": True, "hosts": ["example.org"]}})
        r = p.ask({"kind": "test"})
        self.assertIn("not allowed by the owner", r["error"])
        self.assertIn("example.org", r["error"])
        p2 = self.install(wat_call({"op": "net", "url": "https://example.com/x"}), {"net": {"on": False, "hosts": ["example.com"]}}, {"name": "nonet"})
        self.assertIn("not allowed", p2.ask({"kind": "test"})["error"])
        self.pr.cfg()["net"] = False   # the owner's master switch
        p3 = self.install(wat_call({"op": "net", "url": "https://example.com/x"}), {"net": {"on": True, "hosts": ["example.com"]}}, {"name": "sw"})
        self.assertIn("switched internet access for programs off", p3.ask({"kind": "test"})["error"])
        self.pr.cfg()["net"] = True
        p4 = self.install(wat_call({"op": "net", "url": "http://127.0.0.1:8480/api/status"}), {"net": {"on": True, "hosts": ["127.0.0.1"]}}, {"name": "loop"})
        self.assertIn("only public internet hosts", p4.ask({"kind": "test"})["error"])
        self.assertEqual(p.counters["net_bytes"] + p2.counters["net_bytes"] + p3.counters["net_bytes"], 0)

    def test_store_quota(self):
        big = "x" * 900
        p = self.install(wat_call({"op": "store_set", "key": "k", "value": big}), {"store": {"bytes": 1000}})
        self.assertEqual(p.ask({"kind": "test"}), {"ok": True})
        p2 = self.install(wat_call({"op": "store_set", "key": "k2", "value": big}), {"store": {"bytes": 1000}}, {"name": "same"})
        self.assertEqual(p2.ask({"kind": "test"}), {"ok": True})
        p3 = self.install(wat_call({"op": "store_set", "key": "k3", "value": big * 2}), {"store": {"bytes": 1000}}, {"name": "full"})
        self.assertIn("store is full", p3.ask({"kind": "test"})["error"])
        self.assertEqual(p3.store, {})
        self.assertEqual(p3.counters["denied"], 1)

    def test_unknown_call_and_bad_pointer(self):
        p = self.install(wat_call({"op": "open_file", "path": "/etc/passwd"}))
        self.assertIn("unknown host call", p.ask({"kind": "test"})["error"])
        self.assertEqual(p.counters["denied"], 1)
        p2 = self.install(BADPTR, manifest={"name": "badptr"})
        with self.assertRaises(programs.ProgramError) as cm:
            p2.ask({"kind": "test"})
        self.assertIn("outside its memory", str(cm.exception))
        self.assertTrue(self.node.running)

    def test_big_answer_is_cut_and_log_is_bounded(self):
        body = "A" * 50000
        p = self.install(wat_const({"status": 200, "body": body}), {"http": {"response_max": 2048}})
        st, hd, out = p.serve("GET", "/", frm="network")
        self.assertEqual((st, len(out), hd.get("x-byte-truncated")), (200, 2048, "1"))
        p2 = self.install(LOGFLOOD, manifest={"name": "flood"}, grants={"cpu": {"fuel_per_event": 2_000_000_000, "ms_per_event": 20000}})
        p2.ask({"kind": "test"})
        self.assertLessEqual(len(p2.log_lines), programs.LOG_KEEP)
        self.assertLessEqual(os.path.getsize(os.path.join(p2.folder, "log.txt")), programs.LOG_FILE_MAX + 300 * 1024)

    def test_five_traps_crash_the_program(self):
        p = self.install(UNREACHABLE)
        for _ in range(programs.TRAPS_TO_CRASH):
            with self.assertRaises(programs.ProgramError):
                p.ask({"kind": "test"})
        self.assertEqual(p.state["status"], "crashed")
        self.assertFalse(p.running)
        self.assertIn("stopped after", p.state["last_error"])
        p.start()   # the owner can start it again
        self.assertTrue(p.running)

    def test_requests_per_minute(self):
        p = self.install(wat_const({"status": 200, "body": "ok"}), {"cpu": {"events_per_minute": 3}})
        codes = [p.serve("GET", "/", frm="network")[0] for _ in range(5)]
        self.assertEqual(codes, [200, 200, 200, 429, 429])

    def test_zip_traversal_and_static_files(self):
        z = zip_of(wat_const({"status": 200, "body": "dyn"}), extra={"www/index.html": b"<h1>static</h1>", "www/../../evil.txt": b"x",
                                                                   "../evil2.txt": b"y", "www/sub/a.css": b"a{}"})
        s = self.pr.install(z)
        p = self.pr.get(s["pid"])
        self.assertEqual(sorted(p.manifest["www"]), ["index.html", "sub/a.css"])
        self.assertFalse(os.path.exists(os.path.join(self.folder, "evil.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.folder, "programs", "evil2.txt")))
        self.assertEqual(p.serve("GET", "/")[2], b"<h1>static</h1>")          # static first
        self.assertEqual(p.serve("GET", "/sub/a.css")[1]["content-type"], "text/css")
        self.assertEqual(p.serve("GET", "/api")[2], b"dyn")                   # the program for the rest
        self.assertIsNone(p.www_file("../state.json"))
        self.assertIsNone(p.www_file("sub/../../state.json"))

    def test_grants_are_bounded_and_explained(self):
        g = rights.clean({"pay": {"on": True, "per_day": 10 ** 20, "per_call": 5}, "cpu": {"memory_mb": 100000, "ms_per_event": 1},
                          "net": {"on": True, "hosts": ["https://RPC.Example.org:443/x", "bad host!", "a.b"]}, "tick_seconds": 1})
        self.assertEqual(g["pay"]["per_day"], rights.CEILING["pay"]["per_day"])
        self.assertEqual(g["cpu"]["memory_mb"], rights.CEILING["cpu"]["memory_mb"])
        self.assertEqual(g["cpu"]["ms_per_event"], 100)
        self.assertEqual(g["net"]["hosts"], ["rpc.example.org", "a.b"])
        self.assertEqual(g["tick_seconds"], rights.MIN_TICK)
        self.assertFalse(rights.clean({"pay": {"on": True}})["pay"]["on"])       # no limits = no pay
        self.assertFalse(rights.clean({"net": {"on": True}})["net"]["on"])       # no hosts = no net
        lines = rights.sentences(g)
        self.assertTrue(any("May send up to" in x for x in lines))
        self.assertTrue(any("rpc.example.org" in x for x in lines))
        self.assertTrue(rights.host_allowed(g, "sub.rpc.example.org"))
        self.assertFalse(rights.host_allowed(g, "rpc.example.org.evil.com"))

    def test_state_survives_restart(self):
        p = self.install(wat_call({"op": "store_set", "key": "n", "value": 1}))
        p.ask({"kind": "test"})
        pid = p.pid
        self.pr.stop_all()
        pr2 = programs.Programs(self.node)
        pr2.start()
        try:
            p2 = pr2.get(pid)
            self.assertTrue(p2.running)   # was running: runs again
            self.assertEqual(p2.store, {"n": 1})
        finally:
            pr2.running = False
            for x in pr2.items.values():
                x.stop()


@unittest.skipUnless(sandbox.available() and os.path.isfile(os.path.join(DIST, "hello-api.zip")), "wasmtime or the example packages are missing")
class Network(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.mkdtemp()
        o = cls.folder
        off = {"on": False, "allowed": ["wifi", "lan"]}
        crawl = {"first_s": 3600}
        h = make_config(o, "Host", 18950, price=100, listen=[{"host": "127.0.0.1", "port": 18951, "kind": "wifi"}], nearby=off, crawler=crawl,
                        host={"markup": 0})
        r = make_config(o, "Relay", 18952, price=100, connect=[{"host": "127.0.0.1", "port": 18951, "kind": "wifi"}],
                        listen=[{"host": "127.0.0.1", "port": 18953, "kind": "wifi"}], nearby=off, crawler=crawl)
        v = make_config(o, "Visitor", 18954, price=100, connect=[{"host": "127.0.0.1", "port": 18953, "kind": "wifi"}], nearby=off, crawler=crawl)
        cls.k = {n: Node(p) for n, p in (("Host", h), ("Relay", r), ("Visitor", v))}
        # 5,000,000 BYTE each (units, 1 BYTE = 100): a program answer promises up to 1 MiB at 1 BYTE per byte and hop (0.36)
        g = create_genesis("BYTE-programs-test", [[x.account.id, 500_000_000] for x in cls.k.values()])
        for x in cls.k.values():
            x.set_genesis(g)
            pricing.sync(x.cfg)   # the offer prices follow the unit of this genesis (no tag = 1 BYTE = 100 units)
            x.online = True
            x.start()
        V = cls.k["Visitor"]
        assert wait(lambda: len(V.topo) >= 3 and all(l.kbit for l in V.links.values()), 40), "topology"

    @classmethod
    def tearDownClass(cls):
        for x in cls.k.values():
            x.running = False
            x.programs.running = False
            for p in list(x.programs.items.values()):
                p.stop()
            for l in list(x.links.values()):
                l.close()
        shutil.rmtree(cls.folder, ignore_errors=True)

    def test_dynamic_page_over_the_relay_is_paid(self):
        H, V = self.k["Host"], self.k["Visitor"]
        with open(os.path.join(DIST, "hello-api.zip"), "rb") as f:
            s = H.programs.install(f.read())
        pid = s["pid"]
        self.assertTrue(wait(lambda: pid[:16] in ((V.topo.get(H.signing_key.id) or {}).get("host") or {}).get("apps", []), 30),
                        "the host's offer announces the program")
        r = V.programs.fetch({"pid": pid, "path": "/"})
        self.assertEqual(r["status"], 200)
        self.assertIn("<title>Hello API</title>", r["body"])
        self.assertFalse(r["where"]["own"])
        self.assertEqual(len(r["where"]["route"]), 3, r["where"])   # Visitor -> Relay -> Host
        self.assertGreater(r["where"]["cost"], 0)                   # host rate + relay, like a hosted site
        r2 = V.programs.fetch({"pid": pid, "method": "POST", "path": "/greet", "body": "name=Visitor",
                               "headers": {"content-type": "application/x-www-form-urlencoded"}})
        self.assertEqual(r2["status"], 200)
        self.assertIn("Hello, Visitor!", r2["body"])
        r3 = V.programs.fetch({"pid": pid, "path": "/api/time"})
        self.assertEqual(json.loads(r3["body"])["visits"], 3)   # every request counts, this one too
        # over a relay the sender is hidden (node.browse hide_sender, since 0.123): the program sees the relay that handed the request on
        self.assertEqual(json.loads(r3["body"])["from"], self.k["Relay"].signing_key.id)
        r4 = V.programs.fetch({"pid": pid, "path": "/style.css"})
        self.assertEqual(r4["headers"]["content-type"], "text/css")
        self.assertGreater(H.programs.get(pid).counters["http"], 2)
        # the receipt side: Host is owed by the Relay, the Relay by the Visitor (counted like every delivery)
        self.assertGreater(sum(H.receivable.values()), 0)

    def test_exchange_bot_pays_a_registered_buyer(self):
        H, V = self.k["Host"], self.k["Visitor"]
        with open(os.path.join(DIST, "exchange-bot.zip"), "rb") as f:
            s = H.programs.install(f.read(), grants={"pay": {"on": True, "per_day": 10_000_000, "per_call": 1_000_000}, "store": {"bytes": 1048576},
                                                      "http": {"on": True}}, config={"test_mode": True, "bytes_per_usdt": 1_000_000, "decimals": 6,
                                                                                      "token": "", "merchant": "0x" + "11" * 20, "rpc": ""})
        pid = s["pid"]
        p = H.programs.get(pid)
        self.assertTrue(wait(lambda: pid[:16] in ((V.topo.get(H.signing_key.id) or {}).get("host") or {}).get("apps", []), 30))
        buyer = "0x" + "ab" * 20
        r = V.programs.fetch({"pid": pid, "method": "POST", "path": "/order", "body": f"to={V.signing_key.id}&from={buyer}"})
        self.assertEqual(r["status"], 200)
        self.assertIn("Registered", r["body"])
        before = V.ledger.balance()
        got_before = V.ledger.incoming.get(V.account.id, 0)
        # the owner's test event: 0.5 token -> 500'000 BYTE to the Visitor through the network
        res = H.programs.api("POST", "/api/programs/event", {"pid": pid, "event": {"kind": "test", "from": buyer, "value": "500000", "tx": "0xt1"}})["result"]
        self.assertEqual(res.get("paid"), 500_000, res)
        # the Visitor's own invoices for the fetches settle in the background: count the payment that came in, not the balance
        self.assertTrue(wait(lambda: V.counters["payments_in"] >= 500_000, 20), (before, V.ledger.balance(), V.counters["payments_in"]))
        # what came in grew by the payment (the balance alone also moves by the Visitor's own fetch invoices, 0.36 units)
        self.assertGreaterEqual(V.ledger.incoming.get(V.account.id, 0) - got_before, 500_000)
        self.assertEqual(p.counters["paid"], 500_000)
        # the same transfer again: nothing
        res2 = H.programs.api("POST", "/api/programs/event", {"pid": pid, "event": {"kind": "test", "from": buyer, "value": "500000", "tx": "0xt1"}})["result"]
        self.assertEqual(res2.get("skipped"), "already settled")
        # 5 tokens = 5'000'000 BYTE > per_call 1'000'000: refused by the node, kept as open for a retry, nothing paid
        res3 = H.programs.api("POST", "/api/programs/event", {"pid": pid, "event": {"kind": "test", "from": buyer, "value": "5000000", "tx": "0xt2"}})["result"]
        self.assertIn("limit per payment", res3.get("error", ""), res3)
        self.assertEqual(V.counters["payments_in"], 500_000)
        st = json.loads(V.programs.fetch({"pid": pid, "path": "/status"})["body"])
        self.assertEqual((st["paid"], st["orders"], st["open"]), (500_000, 1, 1))
        # an unknown sender: kept as unmatched, nothing paid
        res4 = H.programs.api("POST", "/api/programs/event", {"pid": pid, "event": {"kind": "test", "from": "0x" + "cd" * 20, "value": "1000", "tx": "0xt3"}})["result"]
        self.assertTrue(res4.get("unmatched"))
        self.assertTrue(any("paid 500000 BYTE" in x for x in p.log_lines), list(p.log_lines)[-5:])


if __name__ == "__main__":
    unittest.main()
