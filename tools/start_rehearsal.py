"""Dress rehearsal of the main-network start in the lab (task 06ed, owner 15.12.2026 23:27 «wie ein echter Start»;
extended 16.12.2026 13:13, task 0e32: «as if it were the real start»).

Six fresh nodes (new data folders = first installation, new keys) on this machine, linked like the own devices
(PC in the middle, Phone B behind the Phone C, Ultrabook behind the Phone B as the internet gateway, so that a page from the Phone A
crosses three relays), a developer block with the main-network rules (nothing to anyone, circulation 0, every BYTE minted
by the round reward up to the cap of the rule, 1.585 ZB since 0.125, task 85c1) and lab rounds, the genesis moment a few seconds after the start like
3.1.2027 18:15:05. Then, without any hand: rounds and reward, contact request with fee, chat, payment over a relay,
internet over BYTE through three relays, an update served over BYTE, stake in several lots and confirmers, the round
reward really split 20 % stakers / 80 % relays, a certified online payment, an offline payment whose confirmation
arrives later, one lot unlocked alone (21 days checked in time lapse), a chosen name whose fee the next round pays out again, agreement of
all nodes on the reward, the circulation = minted - paid into the rule account, never above the cap, and the explorer
numbers (whole counts, text twins, answer below 300 ms).

    python tools/start_rehearsal.py --out REPORT.json [--round-s 20] [--base-port 18700] [--timeout 900]

Exit 0 = every step green. Nothing goes online (127.0.0.1 only, hotspot off, nearby off; the «internet» of the lab is a
local web server, the exit treats 127.0.0.1 as public only inside that step).
"""
import argparse
import hashlib
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import traceback
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("BYTE_LAB_NAMES", "1")
from mesh import fairnet, internet_exit, lottery, nameprice, names, network, notary, reward, units, update  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402

DEVICES = ("PC", "Phone C", "Phone B", "Phone A", "Phone F", "Ultrabook")
LINKS = {"Phone C": ["PC"], "Phone B": ["Phone C"], "Phone A": ["PC"], "Phone F": ["PC"], "Ultrabook": ["Phone B"]}   # who dials whom
PLATFORM = {"PC": "windows", "Phone C": "android", "Phone A": "android", "Phone F": "android", "Phone B": "linux", "Ultrabook": "linux"}
GATEWAY = "Ultrabook"          # shares its (lab) internet: Phone A -> PC -> Phone C -> Phone B -> Ultrabook = 3 relays
NO_CHIP = "Phone B"             # the lab device without a verified chip: relays and earns fees, no relay round reward (13:52)
REQUESTER = "Phone A"
GIFT = 10 ** 8 * units.UNITS_PER_BYTE   # 100 MB BYTE from the first earner to every contact: a relay advances the price of the
                                       # next hops for the whole possible reply (8 MB page x 3 hops) from its own balance
API_MS = 300                  # owner 16.12.2026: every page below 300 ms, here the node's answers behind the pages
LAB_EPOCH_S = 120             # lab epochs (confirmer committee, fee payout boundary) instead of 600 s: all nodes in one process


def config(folder, name, port, ports, release_key, release_dir):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "64" * 32, "token": "t", "app_port": 0,
         "pause_relay": False, "price": 100, "privacy": {"relays": 0}, "witnesses": 2,
         "listen": [{"host": "127.0.0.1", "port": port, "kind": "wifi"}],
         "connect": [{"host": "127.0.0.1", "port": ports[o], "kind": "wifi"} for o in LINKS.get(name, [])],
         "nearby": {"allowed": ["wifi", "lan"], "on": False}, "lab_loopback": True,
         "update_pub": release_key.id, "update_start": {release_key.id: "lab release"}, "update_platform": PLATFORM[name], "update_part_wait_s": 5}
    if name == GATEWAY:
        c["exit"] = {"active": True, "price": 101, "direct_only": False}   # relayed requests allowed (free = direct only by default)
    if name == "PC":
        c["update_dir"] = release_dir   # the release holder (the PC of the real network)
    os.makedirs(c["data_dir"], exist_ok=True)
    with open(os.path.join(c["data_dir"], "hotspot.json"), "w") as f:   # never a hotspot from a lab node (PC lock rule)
        json.dump({"enabled": False, "share": False, "lock": "lab node of the start rehearsal"}, f)
    p = os.path.join(folder, name + ".json")
    with open(p, "w") as f:
        json.dump(c, f)
    return p


def make_release(folder, key):
    """A signed release one version above the running one: a Linux bundle and an APK of random bytes (the lab checks the
    way over BYTE, not the files)."""
    rel = os.path.join(folder, "release")
    os.makedirs(rel)
    zp = os.path.join(rel, "byte-linux-lab.zip")
    with zipfile.ZipFile(zp, "w") as z:
        z.writestr("byte-app", os.urandom(update.PART + 4321))
        z.writestr("mesh-code/mesh/node.py", b"print('lab release')")
    ap = os.path.join(rel, "byte-app-lab.apk")
    with open(ap, "wb") as f:
        f.write(os.urandom(update.PART + 77))
    files = {p: {"url": os.path.basename(f), "sha256": hashlib.sha256(open(f, "rb").read()).hexdigest(),
                 "size": os.path.getsize(f)} for p, f in (("linux", zp), ("android", ap))}
    latest = update.APP_VERSION + 1
    with open(os.path.join(rel, "byte-update.json"), "w") as f:
        json.dump(update.sign_manifest(key, int(time.time()) % 10 ** 9, 1, 1, latest, files=files, name="lab"), f)
    return rel, latest, files


class LabInternet:
    """The «internet» of the lab: one local page behind the gateway."""

    def __init__(self):
        self.nonce = os.urandom(6).hex()
        body = (f"<html><head><title>BYTE lab internet</title></head><body><h1>Lab page {self.nonce}</h1>"
                f"<p>Served to the gateway of the dress rehearsal.</p></body></html>").encode()

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(s):
                s.send_response(200)
                s.send_header("Content-Type", "text/html; charset=utf-8")
                s.send_header("Content-Length", str(len(body)))
                s.end_headers()
                s.wfile.write(body)

            def log_message(s, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/lab"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class Rehearsal:
    def __init__(self, round_s, base_port, timeout):
        notary.EPOCH_S = LAB_EPOCH_S   # every lab node lives in this process: one shorter epoch for all of them
        self.round_s, self.base, self.timeout = round_s, base_port, timeout
        self.steps, self.t0 = [], time.time()
        self.dir = tempfile.mkdtemp(prefix="byte-start-")
        self.k = {}
        self.release_key = SigningKey()
        self.net = None

    def step(self, name, fn):
        t = time.time()
        try:
            detail = fn()
            ok = True
        except Exception as e:   # noqa: BLE001
            detail, ok = f"{type(e).__name__}: {e} | {traceback.format_exc(limit=3)[-600:]}", False
        self.steps.append({"step": name, "ok": ok, "secs": round(time.time() - t, 1), "detail": detail})
        print(f"[{'ok' if ok else 'RED':3s}] {name} ({time.time() - t:.0f} s): {str(detail)[:300]}", flush=True)
        return ok

    def wait(self, cond, secs, what):
        t = time.time()
        while time.time() - t < secs:
            v = cond()
            if v:
                return v
            time.sleep(0.5)
        raise TimeoutError(f"{what} not reached in {secs} s")

    def hub_name(self):
        return getattr(self, "hub", None) or self.rich()

    # ---------- steps ----------
    def start(self):
        g = fairnet.make("Generalprobe im Labor", int(time.time()) + 12, round_s=self.round_s, dev=True,
                         payout=getattr(self, "payout", None))
        self.g = g
        self.release_dir, self.release_latest, self.release_files = make_release(self.dir, self.release_key)
        ports = {n: self.base + i for i, n in enumerate(DEVICES)}
        for n in DEVICES:
            p = config(self.dir, n, ports[n], ports, self.release_key, self.release_dir)
            with open(os.path.join(self.dir, n, "genesis.json"), "w") as f:
                json.dump(g, f)
            self.k[n] = Node(p)
        # places (owner 16.12.2026 13:52: relay reward only for devices with a verified chip): the lab has no TPM and no
        # phone keystore, so every node names the same lab places; the Phone B stays without one on purpose
        self.lab_places = {x.account.id: f"L:lab-{n}" for n, x in self.k.items() if n != NO_CHIP}
        for x in self.k.values():
            x.cfg["lab_places"] = dict(self.lab_places)
            # the name price is a DAY of a relay place's wage (owner 16.12.2026 15:33, mesh/nameprice.py): in ten lab
            # minutes nobody earns a day, so the lab scales the wage behind the price to 1 BYTE per round and place
            # (the same function on every node = the same price everywhere; the rule itself is untouched)
            x.names.wage_fn = lambda r0, r1: (units.UNITS_PER_BYTE * max(0, r1 - r0), 1)
            x.online = True
            x.start()
        accounts = {x.account.id for x in self.k.values()}
        assert len(accounts) == len(DEVICES), "keys not fresh"
        for n, x in self.k.items():
            assert x.ledger.balance() == 0, f"{n} does not start at 0"
            assert x.ledger.total_supply() == 0, f"{n}: circulation does not start at 0"
            assert x.ledger.max_supply() == reward.TOTAL, f"{n}: cap is not the rule's total ({units.fmt_amount(reward.TOTAL)})"
            assert network.marker(x.data_dir)["network"] == g["network"]
            assert not network.is_main(g) and g["kind"] == "fair"
        places = {n: x.place_state() for n, x in self.k.items()}
        assert all(places[n]["own_place"] for n in DEVICES if n != NO_CHIP) and not places[NO_CHIP]["own_place"], places
        return {"network": g["network"][:16], "genesis_in_s": g["start"] - int(time.time()), "accounts": len(accounts),
                "circulation": units.fmt(self.k["PC"].ledger.total_supply()),
                "max_supply": units.fmt(self.k["PC"].ledger.max_supply()), "app_version": update.APP_VERSION_NAME,
                "places": {n: (p["place"] if p["own_place"] else None) for n, p in places.items()}}

    def links(self):
        self.wait(lambda: all(len(x.topo) >= len(DEVICES) for x in self.k.values()), 60, "full topology")
        return {n: sorted(x.links[l].peer["name"] for l in list(x.links)) for n, x in self.k.items()}

    def first_reward(self):
        r0 = self.k["PC"].rounds
        self.wait(lambda: min(x.rounds.done() for x in self.k.values()) >= 1, 12 + 5 * self.round_s, "rounds 0-1 settled")
        paid = {n: x.ledger.available() for n, x in self.k.items()}
        assert sum(paid.values()) > 0, "nobody was paid"
        self.supply0 = self.k["PC"].ledger.total_supply()
        assert self.supply0 > 0, "circulation still 0 after the first reward"
        return {"round_now": r0.now(), "settled": {n: x.rounds.done() for n, x in self.k.items()},
                "balances": {n: units.fmt(v) for n, v in paid.items()}, "circulation": units.fmt(self.supply0)}

    def rich(self):
        return max(self.k, key=lambda n: self.k[n].ledger.available())

    def agree(self):
        upto = min(x.rounds.done() for x in self.k.values())
        rule = {n: sorted((q["to"], q["amount"], q["counter"]) for q in x.ledger.entries()
                          if reward.is_rule(q) and q["counter"] >> reward.COUNTER_SHIFT <= upto) for n, x in self.k.items()}
        first = rule["PC"]
        diff = [n for n, v in rule.items() if v != first]
        if diff:   # which round, what each node saw
            for r in range(upto + 1):
                per = {n: [(t[:6], amt) for t, amt, c in v if c >> reward.COUNTER_SHIFT == r] for n, v in rule.items()}
                if len({json.dumps(x) for x in per.values()}) > 1:
                    print("DIFF round", r, json.dumps(per), json.dumps({n: self.k[n].rounds.inputs.get(r) for n in DEVICES}), flush=True)
        assert not diff, f"nodes derived other reward receipts: {diff} (inputs {[self.k[n].rounds.inputs.get(upto) for n in DEVICES]})"
        roles = {}
        for q in self.k["PC"].ledger.entries():
            if reward.is_rule(q):
                roles[q["chip"]["role"]] = roles.get(q["chip"]["role"], 0) + 1
        return {"rounds_compared": upto + 1, "rule_receipts": len(first), "roles": roles}

    def contacts(self):
        a = self.hub = self.rich()
        ka = self.k[a]
        out = {}
        before = {n: x.ledger.balance() for n, x in self.k.items()}
        for n, x in self.k.items():
            if n == a:
                continue
            price = ka.contacts_price(dev=x.signing_key.id)
            ka.contacts_request(dev=x.signing_key.id, pay=price["fee"])
            out[n] = price["fee"]
        for n, x in self.k.items():
            if n == a:
                continue
            self.wait(lambda x=x: x.contact_book.state(ka.signing_key.id) == "pending_in", 60, f"request at {n}")
            x.contacts_action("accept", ka.signing_key.id)
        self.wait(lambda: all(ka.contact_book.is_accepted(x.signing_key.id) for n, x in self.k.items() if n != a), 60,
                  "contacts accepted")
        # owner 16.12.2026 15:00: the request fee goes to the RECEIVER (it has a natural receiver), it is not burned
        for n, x in self.k.items():
            if n != a:
                self.wait(lambda x=x, n=n: x.ledger.balance() >= before[n] + out[n], 60, f"request fee arrived at {n}")
        burned = sum(q["amount"] for q in ka.ledger.entries() if q.get("to") == reward.RULE_ACCOUNT
                     and str(q.get("reference", "")).startswith("contact:"))
        assert burned == 0, f"a request fee went to the rule account: {burned}"
        return {"from": a, "fees_units": out, "fee_to_receiver": {n: units.fmt(self.k[n].ledger.balance() - before[n]) for n in out}}

    def chat(self):
        a = self.hub_name()
        res = {}
        for n, x in self.k.items():
            if n != a:
                r = self.k[a].send_chat(x.signing_key.id, f"Hallo {n}, Generalprobe")
                res[n] = r["state"]
                self.wait(lambda x=x, n=n: any(e.get("text") == f"Hallo {n}, Generalprobe" for e in x.chat), 30, f"chat at {n}")
        return res

    def pay_over_relay(self):
        a = self.hub_name()
        res = {}
        for n, x in self.k.items():
            if n == a:
                continue
            r = self.k[a].pay(x.signing_key.id, GIFT)
            res[n] = {"accepted": r.get("accepted"), "route": r.get("route"), "state": (r.get("stat") or {}).get("state")}
        for n, x in self.k.items():
            if n != a:
                self.wait(lambda x=x: x.ledger.balance() >= GIFT, 60, f"payment at {n}")
        relayed = {n: x.counters.get("relayed_requests", 0) for n, x in self.k.items()}
        return {"payments": res, "relayed_requests": relayed}

    def relay_earned(self):
        # every payment of the hub to a device that is not its neighbour crosses a relay (the Phone B sits behind the Phone C,
        # the Phone A and Phone F behind the PC, the Ultrabook behind the Phone B): that relay counted the request and earned its fee
        hub = self.hub_name()
        c = {n: dict(x.counters) for n, x in self.k.items() if n != hub}
        relays = {n: v.get("relayed_requests", 0) for n, v in c.items() if v.get("relayed_requests", 0) > 0}
        assert relays, f"no relay counted a request: {c}"
        return {"hub": hub, "relayed_requests": relays, "earned_units": {n: c[n].get("earned") for n in relays}}

    def internet_over_byte(self):
        """A page from the lab internet, fetched by the Phone A through exactly three relays to the gateway (owner 16.12.:
        «Internet over BYTE with 3 relays from Phone A»). The exit treats 127.0.0.1 as public only for this step."""
        web = LabInternet()
        req, gw = self.k[REQUESTER], self.k[GATEWAY]
        try:
            self.wait(lambda: req.gateway_state()["reachable"], 60, "gateway known to the requester")
            before = {n: x.counters.get("relayed_requests", 0) for n, x in self.k.items()}
            with mock.patch.object(internet_exit, "public_ip", lambda ip: ip == "127.0.0.1"):
                res = req.browse({"type": "web", "bytes": 3000}, web.url, "full", None, 3)
        finally:
            web.close()
        html, stat = res["html"], res["stat"]
        assert web.nonce in html, f"page did not arrive: {html[:200]!r}"
        hops = list((stat.get("choice") or {}).get("chosen", {}).get("hops") or [])
        relays = [h for h in hops if h != gw.signing_key.id]
        assert len(relays) == 3, f"not three relays: hops {hops}, route {stat.get('route')}"
        assert hops[-1] == gw.signing_key.id, f"the route does not end at the gateway: {stat.get('route')}"
        after = {n: x.counters.get("relayed_requests", 0) for n, x in self.k.items()}
        counted = [n for n in DEVICES if after[n] > before[n]]
        assert len(counted) >= 3, f"fewer than three relays counted the request: {counted}"
        return {"from": REQUESTER, "gateway": GATEWAY, "route": stat.get("route"), "relays": len(relays),
                "bytes": stat.get("bytes"), "cost_units": stat.get("cost"), "ms": stat.get("duration_ms"), "counted": counted}

    def update_over_byte(self):
        """The PC holds a signed release one version above the running one; the phones next to it download the checked
        APK, the Linux devices the bundle, all over BYTE links, nothing installs without a tap (owner 15.12. 18:23)."""
        pc = self.k["PC"]
        self.wait(lambda: pc.updates.manifest and pc.updates.body.get("latest_app") == self.release_latest, 30, "holder loaded its release")
        want = [n for n in DEVICES if n != "PC"]
        got = {}

        def done(n):
            st = self.k[n].updates.state()
            if PLATFORM[n] == "android":
                return bool(st.get("downloaded"))
            return bool(self.k[n].updates.loaded)
        self.wait(lambda: all(done(n) for n in ("Phone C", "Phone A", "Phone F")), 120, "the phones next to the PC downloaded the APK")
        t = time.time()
        while time.time() - t < 90 and not all(done(n) for n in want):
            time.sleep(1)
        for n in want:
            x = self.k[n]
            got[n] = {"platform": PLATFORM[n], "got": done(n), "installed": bool(x.updates.ready)}
            assert not x.updates.ready, f"{n} installed without a tap"
        apk_sha = self.release_files["android"]["sha256"]
        for n in ("Phone C", "Phone A", "Phone F"):
            assert update.UpdateState._sha(self.k[n].updates.apk_path) == apk_sha, f"{n}: APK differs from the manifest"
        return {"latest": self.release_latest, "running": update.APP_VERSION, "devices": got,
                "all_got": all(v["got"] for v in got.values())}

    def stake(self):
        """Everybody stakes a tenth (one lot); the hub locks two more lots (owner 16.12. 12:16: several lots side by
        side), then the committee of the next 10-minute epoch is active."""
        res = {}
        for n, x in self.k.items():
            amount = min(x.ledger.available() // 10, 10 ** 6 * units.UNITS_PER_BYTE)
            if amount >= units.UNITS_PER_BYTE:
                x.stake_set(amount)
                res[n] = units.fmt(amount)
        assert res, "nobody could stake"
        hub = self.k[self.hub_name()]
        more = [2500 * units.UNITS_PER_BYTE, 1500 * units.UNITS_PER_BYTE]
        for m in more:
            hub.stake_set(m)
        lots = hub.ledger.my_lots()
        assert len(lots) == 3 and all(x["state"] == "active" for x in lots), f"hub lots: {lots}"
        self.lots = {"hub": self.hub_name(), "ids": [x["id"] for x in lots], "amounts": [x["amount"] for x in lots]}
        other = next(x for n, x in self.k.items() if n != self.hub_name())
        self.wait(lambda: len(notary.lots_of((other.ledger.stakes.get(hub.account.id) or [None])[-1])) == 3, 30,
                  "the hub's three lots known at another node")
        self.wait(lambda: all(x.ledger.committee_active() for x in self.k.values()), LAB_EPOCH_S + 60, "committee active (next epoch)")
        return {"staked": res, "hub_lots": [units.fmt(a) for a in self.lots["amounts"]],
                "committee": self.k["PC"].ledger.committee().state()}

    def split_20_80(self):
        """A round settled with confirmers: the rule minted 20 % of the round reward to the stakers by stake and 80 % to
        the relays by wage traffic (reward.pots), remainder of the integer division unminted."""
        pc = self.k["PC"]

        def rounds_with_both():
            per = {}
            for q in pc.ledger.entries():
                if reward.is_mint(q):
                    per.setdefault(q["chip"]["round"], {}).setdefault(q["chip"]["role"], []).append(q["amount"])
            return [r for r, v in per.items() if "confirm" in v and "relay" in v and r <= pc.rounds.done()], per
        self.wait(lambda: rounds_with_both()[0], 8 * self.round_s, "a round paid to stakers and relays")
        both, per = rounds_with_both()
        r = max(both)
        relay_pot, stake_pot = reward.pots(r)
        rs, ss = sum(per[r]["relay"]), sum(per[r]["confirm"])
        # 20 % to the stakers (floored), the rest to the relays: a power-of-two reward (2^80 units a round since 0.125, task 0a10;
        # 2^82 in 0.122-0.124) is not divisible by 5, so the relay pot is one unit above 80 % (reward.pots, task 44bc)
        assert stake_pot == reward.reward(r) * 200 // 1000 and relay_pot + stake_pot == reward.reward(r), "pots are not 20:80"
        assert relay_pot - len(per[r]["relay"]) <= rs <= relay_pot, f"relay side {rs} != pot {relay_pot}"
        assert stake_pot - len(per[r]["confirm"]) <= ss <= stake_pot, f"staker side {ss} != pot {stake_pot}"
        assert "start" not in per[r], "the start rule still paid although weights exist"
        self.wait(lambda: min(x.rounds.done() for x in self.k.values()) >= r, 3 * self.round_s, "round settled everywhere")
        same = all(sorted(q["amount"] for q in x.ledger.entries() if reward.is_mint(q) and q["chip"]["round"] == r)
                   == sorted(per[r]["relay"] + per[r]["confirm"]) for x in self.k.values())
        assert same, "not every node derived the same split"
        return {"round": r, "reward": units.fmt(reward.reward(r)), "to_relays": units.fmt(rs), "to_stakers": units.fmt(ss),
                "relays_paid": len(per[r]["relay"]), "stakers_paid": len(per[r]["confirm"]),
                "share_stakers": round(ss / reward.reward(r), 4)}

    def secure_payment(self):
        a = self.hub_name()
        b = next(n for n in DEVICES if n != a)
        ka, kb = self.k[a], self.k[b]
        r = ka.pay(kb.signing_key.id, 100 * units.UNITS_PER_BYTE)
        q = max((q for q in ka.ledger.entries() if q.get("from") == ka.account.id and q.get("to") == kb.account.id),
                key=lambda q: q["counter"])
        rid = f"{q['from']}:{q['counter']}"
        cert = self.wait(lambda: ka.ledger.certs.get(rid), 120, "certificate of the confirmers for this payment")
        self.wait(lambda: rid in kb.ledger.certs, 60, "certificate at the recipient")
        return {"from": a, "to": b, "receipt": rid[:20], "votes": len(cert.get("votes", {})),
                "state": (r.get("stat") or {}).get("state")}

    def offline_payment(self):
        """The recipient is offline (no witnesses) when the payment arrives: it is an offline payment (unconfirmed, not
        spendable); back online, the confirmers' certificate arrives and it turns secure (owner 14.12. 18:14, 16.12.)."""
        a = self.hub_name()
        b = next(n for n in ("Phone F", "Phone A", "Phone C") if n != a)
        ka, kb = self.k[a], self.k[b]
        kb.online = False
        real_collect, real_collect_a = kb.collect_cert, ka.collect_cert
        # offline for both (two phones in the field): no confirmer reachable, so the payer cannot send a certificate
        # with the receipt and the recipient cannot collect one; with a certificate the payment would be secure at once
        kb.collect_cert = ka.collect_cert = lambda *a, **kw: None
        try:
            avail0 = kb.ledger.available()
            r = ka.pay(kb.signing_key.id, 77 * units.UNITS_PER_BYTE)
            q = max((q for q in ka.ledger.entries() if q.get("from") == ka.account.id and q.get("to") == kb.account.id),
                    key=lambda q: q["counter"])
            rid = f"{q['from']}:{q['counter']}"
            pend = self.wait(lambda: [p for p in kb.ledger.pending_in() if p["id"] == rid] or None, 60, "offline payment listed at the recipient")
            assert kb.ledger.available() == avail0, "an unconfirmed payment became spendable"
            state_off = (r.get("stat") or {}).get("state")
        finally:
            kb.collect_cert, ka.collect_cert = real_collect, real_collect_a
            kb.online = True
        self.wait(lambda: rid in kb.ledger.certs and not [p for p in kb.ledger.pending_in() if p["id"] == rid], 150,
                  "confirmation arrived at the recipient after going online")
        # spendable now: at least the 77 BYTE more (minus a wage ticket or two the node bought meanwhile, plus whatever a
        # round paid it in the same seconds), and the receipt is final at the recipient
        assert rid in kb.ledger.final_ids, "confirmed payment not final at the recipient"
        gain = kb.ledger.available() - avail0
        assert gain >= 77 * units.UNITS_PER_BYTE - 5 * units.UNITS_PER_BYTE, f"confirmed payment not spendable: {gain} units more"
        return {"from": a, "to": b, "receipt": rid[:20], "state_while_offline": state_off, "pending_why": pend[0]["why"],
                "votes": len(kb.ledger.certs[rid].get("votes", {})), "spendable_gain": units.fmt(gain)}

    def unstake_one(self):
        """One lot of the hub is unlocked alone: it is «unlocking», the other two stay active, nothing is spendable yet;
        21 days later (time lapse on the ledger clock, under its lock) the lot is free and its money spendable."""
        hub = self.k[self.lots["hub"]]
        lid = self.lots["ids"][1]
        amount = self.lots["amounts"][1]
        avail0, locked0 = hub.ledger.available(), hub.ledger.locked()
        hub.stake_unlock(lid)
        lots = {x["id"]: x for x in hub.ledger.my_lots()}
        assert lots[lid]["state"] == "unlocking", lots
        assert [lots[i]["state"] for i in self.lots["ids"] if i != lid] == ["active", "active"], lots
        left = lots[lid]["until"] - time.time()   # 21 days from the unlock statement, not from the lot's own lock time
        assert notary.UNBOND_S - 60 <= left <= notary.UNBOND_S + 60, f"unlock date {left / 86400:.2f} days away, expected 21"
        assert hub.ledger.available() == avail0 and hub.ledger.locked() == locked0, "unlocking money is spendable too early"
        other = next(x for n, x in self.k.items() if n != self.lots["hub"])
        self.wait(lambda: any(x["id"] == lid and x["until"] for x in
                              notary.lots_of((other.ledger.stakes.get(hub.account.id) or [None])[-1])), 30,
                  "the unlock statement reached another node")
        with hub.ledger.lock:   # time lapse: nobody else touches the ledger meanwhile
            real = hub.ledger.clock
            try:
                hub.ledger.clock = lambda: real() + notary.UNBOND_S + 5
                late = {x["id"]: x["state"] for x in hub.ledger.my_lots()}
                avail_late, locked_late = hub.ledger.available(), hub.ledger.locked()
            finally:
                hub.ledger.clock = real
        assert late[lid] == "free" and all(v == "active" for i, v in late.items() if i != lid), late
        assert avail_late == avail0 + amount and locked_late == locked0 - amount, (avail_late, avail0, amount)
        assert hub.ledger.available() == avail0, "back in the present the lot is locked again"
        return {"hub": self.lots["hub"], "lot": lid, "amount": units.fmt(amount), "free_on": lots[lid]["until"],
                "days": round(left / 86400, 2), "states_now": {i: x["state"] for i, x in lots.items()},
                "states_after_21_days": late, "spendable_after": units.fmt(avail_late)}

    def name(self):
        a = self.hub_name()
        word = "probe" + self.k[a].account.id[:6]
        ka = self.k[a]
        quote = ka.names_check(word)
        claim = ka.names_claim(word)
        # commit-reveal (owner 16.12.2026 15:33): the commit is certified now, the name is revealed one epoch later by the
        # node's online tick, then certified and paid; the price is the price shown before the claim
        assert claim["stage"] in ("reserved", "confirmed"), claim
        self.wait(lambda: not [p for p in ka.names.pending(ka.account.id) if p["name"].lstrip("@") == word]
                  and any(b.get("fee_cert") for b in ka.names.certs.get("@" + word, {}).values()), LAB_EPOCH_S + 240,
                  "name revealed after its commit, name and fee certified by the confirmers")
        self.wait(lambda: all(x.names.resolve(word + ".byte") or x.names.resolve(word) for x in self.k.values()), 60,
                  "name known everywhere")
        pot = [q for q in ka.ledger.entries() if q.get("to") == names.FEE_TO and q.get("from") == ka.account.id
               and q.get("reference", "").startswith(("name", names.FEE_REF))]
        assert pot, "no name fee paid to the rule account"
        self.name_fee = sum(q["amount"] for q in pot)
        assert self.name_fee == quote["price"], f"price shown {quote['price']} != charged {self.name_fee}"
        assert quote["seconds"] == nameprice.SECONDS_LONG and quote["price"] == nameprice.of_wage(quote["wage"], word), quote   # 11 characters: 10^5 s of a relay place
        return {"name": word, "claim": str(claim)[:200], "fee_units": self.name_fee, "quote": {k: str(v) for k, v in quote.items()}}

    def fees_to_reward(self):
        """owner 16.12.2026 15:07: the name fee is not burned, the first round that opens after the epoch of its
        certificate pays it out on top of its reward, split 20/80 like the reward, the same on every node."""
        pc = self.k["PC"]
        fee = self.name_fee

        def paid():
            per = {}
            for q in pc.ledger.entries():
                if reward.is_mint(q) and q["chip"].get("fees"):
                    per.setdefault(q["chip"]["round"], []).append(q)
            return per
        self.wait(lambda: paid(), LAB_EPOCH_S + 4 * self.round_s, "a round that pays the fee out again")
        per = paid()
        r = min(per)
        qs = per[r]
        assert all(q["chip"]["fees"] == fee for q in qs), f"chips name other fees: {[q['chip']['fees'] for q in qs]}"
        relay_pot, stake_pot = reward.pots(r, fee)
        total = sum(q["amount"] for q in qs)
        assert relay_pot + stake_pot == reward.reward(r) + fee
        assert reward.reward(r) < total <= reward.reward(r) + fee, f"round {r} paid {total}, reward {reward.reward(r)} + fee {fee}"
        self.wait(lambda: min(x.rounds.done() for x in self.k.values()) >= r, 3 * self.round_s, "fee round settled everywhere")
        same = all(sorted((q["to"], q["amount"]) for q in x.ledger.entries() if reward.is_mint(q) and q["chip"]["round"] == r)
                   == sorted((q["to"], q["amount"]) for q in qs) for x in self.k.values())
        assert same, "nodes paid the fee round differently"
        return {"round": r, "fee": units.fmt(fee), "paid": units.fmt(total), "reward": units.fmt(reward.reward(r)),
                "to_stakers": units.fmt(sum(q["amount"] for q in qs if q["chip"]["role"] == "confirm")),
                "to_relays": units.fmt(sum(q["amount"] for q in qs if q["chip"]["role"] == "relay"))}

    def supply(self):
        """Every node: circulation = everything the rule account paid out - everything paid into it (wage tickets, the
        burned name fee); never more than the schedule allows up to the settled round; every round still on the list
        minted at most its reward; the accounts together hold exactly the circulation; never above the cap of the rule (1.585 ZB since 0.125, 21 YB in old networks). (A checkpoint
        of an epoch compacts old receipts into base balances, so the list alone is not the whole history.)"""
        out = {}
        for n, x in self.k.items():
            led = x.ledger
            with led.lock:
                entries = list(led.redeemed.values())
                into = led.incoming.get(reward.RULE_ACCOUNT, 0)
                outof = led.outgoing.get(reward.RULE_ACCOUNT, 0)
                base = {a: list(v) for a, v in led.base.items()}
            per_round, routed, fees_r = {}, 0, {}
            for q in entries:
                if reward.is_mint(q):
                    r = q["chip"]["round"]
                    per_round[r] = per_round.get(r, 0) + q["amount"]
                    fees_r[r] = max(fees_r.get(r, 0), int(q["chip"].get("fees") or 0))
                elif reward.is_rule(q):
                    routed += q["amount"]
            over = {r: v for r, v in per_round.items() if v > reward.reward(r) + fees_r.get(r, 0)}
            assert not over, f"{n}: a round minted more than its reward: {over}"
            if fairnet.payout_whole(led.g):   # «payout:whole» (task 4de8): every minting round pays out reward + fees exactly
                short = {r: v for r, v in per_round.items() if v != reward.reward(r) + fees_r.get(r, 0)}
                assert not short, f"{n}: a round of a whole-payout network minted less than reward + fees: {short}"
            supply = led.total_supply()
            assert supply == outof - into, f"{n}: circulation {supply} != out {outof} - in {into} of the rule account"
            assert supply <= reward.emitted(x.rounds.done() + 1), f"{n}: circulation {supply} above the schedule {reward.emitted(x.rounds.done() + 1)}"
            assert 0 < supply <= led.max_supply() == reward.TOTAL, f"{n}: circulation {supply} outside (0, cap]"
            held = sum(led.balance(a) for a in set(led.incoming) | set(led.outgoing) | set(base) if a != reward.RULE_ACCOUNT)
            assert held == supply, f"{n}: the accounts hold {held}, circulation says {supply}"
            tickets = sum(q["amount"] for q in entries if q["to"] == reward.RULE_ACCOUNT
                          and q.get("reference", "").startswith(lottery.ROUTE_PREFIX))
            fees_in = sum(q["amount"] for q in entries if q["to"] == reward.RULE_ACCOUNT
                          and not q.get("reference", "").startswith(lottery.ROUTE_PREFIX))
            out[n] = {"circulation": units.fmt(supply), "minted_on_list": units.fmt(sum(per_round.values())),
                      "rounds_on_list": len(per_round), "checkpoint_base": len(base), "fees_in_on_list": units.fmt(fees_in),
                      "fees_paid_out_on_list": units.fmt(sum(fees_r.values())),
                      "paid_in": units.fmt(into), "tickets_on_list": units.fmt(tickets)}
        if not getattr(self, "quick", False):   # the quick plan has no name, so no fee
            assert (any(v["fees_in_on_list"] != units.fmt(0) for v in out.values())
                    or all(self.k[n].ledger.incoming.get(reward.RULE_ACCOUNT, 0) > 0 for n in self.k)), "no fee paid in anywhere"
        return out

    def explorer(self):
        """The explorer of every node: circulation grew since the first reward, counts are whole numbers, every big
        number has its text twin (the app cannot hold 10^27 in a JS number), nothing above the cap, status and explorer
        answer below 300 ms (owner 16.12.: every page below 300 ms)."""
        out = {}
        for n, x in self.k.items():
            # best of three, as measured on the real devices (task 0e32): the six lab nodes share one process, so a single
            # call can land in another node's round settlement (run 2 of task e6fa: 466 ms once, 9-40 ms otherwise)
            ms_x = ms_s = float("inf")
            for _ in range(3):
                t = time.perf_counter()
                v = x.explorer.view()
                ms_x = min(ms_x, (time.perf_counter() - t) * 1000)
                t = time.perf_counter()
                st = x.status()
                ms_s = min(ms_s, (time.perf_counter() - t) * 1000)
            net = v["network"]
            assert net["supply"] > self.supply0, f"{n}: circulation did not grow ({net['supply']} <= {self.supply0})"
            assert net["supply_text"] == str(net["supply"]) and net["max_supply_text"] == str(reward.TOTAL), f"{n}: text twins"
            assert net["supply"] <= net["max_supply"] == reward.TOTAL
            for key in ("tx", "waiting", "accounts"):
                assert isinstance(net[key], int), f"{n}: network.{key} not whole"
            for key in ("nodes", "links", "relays", "exits"):
                assert isinstance(v["net"][key], int), f"{n}: net.{key} not whole"
            assert v["net"]["nodes"] == len(DEVICES), f"{n}: sees {v['net']['nodes']} nodes"
            rule_rows = []
            for acc in v["accounts"]:
                assert isinstance(acc["tx"], int), f"{n}: tx count not whole: {acc}"
                assert acc["balance_text"] == str(acc["balance"]), f"{n}: text twin differs: {acc}"
                if acc["account"] == reward.RULE_ACCOUNT:   # mints from nothing: in - out is negative by definition
                    rule_rows.append(acc["balance"])
                    continue
                assert 0 <= acc["balance"] <= reward.TOTAL, f"{n}: balance outside [0, cap]: {acc}"
            for tx in v["tx"]:
                assert tx["amount_text"] == str(tx["amount"])
            assert st["build"] or st["version"], "status without version"
            assert ms_x < API_MS and ms_s < API_MS, f"{n}: explorer {ms_x:.0f} ms, status {ms_s:.0f} ms"
            out[n] = {"explorer_ms": round(ms_x), "status_ms": round(ms_s), "tx": net["tx"], "accounts": net["accounts"],
                      "nodes": v["net"]["nodes"], "relays": v["net"]["relays"], "circulation": units.fmt(net["supply"]),
                      "rule_account_rows": [units.fmt(b) for b in rule_rows]}
        return out

    def chip_rule(self):
        """owner 16.12.2026 13:52: relay reward ONLY for devices with a verified chip. The Phone B (no lab place) relayed
        requests and earned its fees, yet the rule paid it nothing as a relay; the devices with a place were paid."""
        phone_b = self.k[NO_CHIP]
        paid_phone_b = [q for q in self.k["PC"].ledger.entries() if reward.is_rule(q) and q["to"] == phone_b.account.id]
        assert not paid_phone_b, f"the device without a chip got a reward: {[(q['chip']['role'], q['amount']) for q in paid_phone_b]}"
        roles = {}
        for q in self.k["PC"].ledger.entries():
            if reward.is_rule(q):
                roles.setdefault(q["chip"]["role"], set()).add(q["to"])
        paid = {n for n, x in self.k.items() if x.account.id in roles.get("relay", set()) | roles.get("route", set()) | roles.get("start", set())}
        assert NO_CHIP not in paid and len(paid) >= 2, f"paid devices: {paid}"
        fees = phone_b.counters.get("earned", 0)
        assert phone_b.counters.get("relayed_requests", 0) > 0 and fees > 0, "the device without a chip did not relay/earn fees"
        st = phone_b.place_state()
        assert st["reward"] is False and not st["own_place"]
        return {"no_chip": NO_CHIP, "relayed_requests": phone_b.counters.get("relayed_requests"), "fees_units": fees,
                "reward_receipts_to_it": 0, "devices_paid": sorted(paid), "place_state": {k: st.get(k) for k in ("own_place", "reward", "kind", "why")}}

    def later_rounds(self):
        s0 = min(x.rounds.done() for x in self.k.values())
        self.wait(lambda: min(x.rounds.done() for x in self.k.values()) >= s0 + 2, 6 * self.round_s, "two more rounds")
        roles = {}
        for q in self.k["PC"].ledger.entries():
            if reward.is_rule(q):
                roles[q["chip"]["role"]] = roles.get(q["chip"]["role"], 0) + 1
        assert roles.get("route"), "no wage ticket was paid out"
        return {"roles": roles, "tickets": {n: len(x.rounds.tickets) for n, x in self.k.items()}}

    def stop(self):
        for x in self.k.values():
            x.running = False
            for l in list(x.links.values()):
                l.close()

    def run(self):
        plan = [("fresh start: new keys, balance 0, developer block with main rules", self.start),
                ("links between the six devices", self.links),
                ("genesis + first rounds pay the round reward", self.first_reward),
                ("all nodes derive the same reward", self.agree),
                ("contact request with fee, accepted", self.contacts),
                ("chat to every contact", self.chat),
                ("payment to every contact (over a relay where they are not neighbours)", self.pay_over_relay),
                ("relay earned its fee", self.relay_earned),
                ("internet over BYTE: a page through three relays to the gateway", self.internet_over_byte),
                ("update over BYTE: signed release from the PC, nothing installs without a tap", self.update_over_byte),
                ("wage tickets paid out to drawn relays", self.later_rounds),
                ("relay reward only for devices with a verified chip: the Phone B relays, earns fees, gets no reward", self.chip_rule),
                ("stake in several lots: confirmers active from the next epoch", self.stake),
                ("round reward split 20 % stakers / 80 % relays, paid", self.split_20_80),
                ("online payment certified (secure)", self.secure_payment),
                ("offline payment: unconfirmed first, confirmation arrives once online", self.offline_payment),
                ("one lot unlocked alone, 21-day lock checked in time lapse", self.unstake_one),
                ("chosen name confirmed, fee paid to the rule account", self.name),
                ("fees join the next round's reward (20/80, same everywhere)", self.fees_to_reward),
                ("all nodes derive the same reward (end)", self.agree),
                ("circulation from 0: minted by the round reward only, fees paid out again, below the cap of the rule", self.supply),
                ("explorer: circulation grows, whole counts, text twins, answers below 300 ms", self.explorer)]
        if getattr(self, "quick", False):
            plan = [p for p in plan if p[1] not in (self.stake, self.split_20_80, self.secure_payment, self.offline_payment,
                                                    self.unstake_one, self.name, self.fees_to_reward)]
        try:
            for name, fn in plan:
                if not self.step(name, fn) and name.startswith(("fresh", "links", "genesis")):
                    break
        finally:
            self.stop()
        return all(s["ok"] for s in self.steps) and len(self.steps) == len(plan)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--round-s", type=int, default=20)
    ap.add_argument("--base-port", type=int, default=18700)
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--quick", action="store_true", help="without stake, certified payment and name (no 10-min epoch wait)")
    ap.add_argument("--payout", choices=["whole"], help="a lab network with the rule tag «payout:whole» (task 4de8)")
    a = ap.parse_args()
    r = Rehearsal(a.round_s, a.base_port, a.timeout)
    r.quick = a.quick
    r.payout = a.payout
    ok = r.run()
    rep = {"ok": ok, "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r.t0)), "secs": round(time.time() - r.t0),
           "round_s": a.round_s, "dir": r.dir, "app_version": update.APP_VERSION_NAME, "payout": a.payout, "steps": r.steps}
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1, default=str)
    shutil.rmtree(r.dir, ignore_errors=True)
    print("REHEARSAL", "GREEN" if ok else "RED", f"{rep['secs']} s")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
