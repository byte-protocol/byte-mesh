"""Day 0 of a fresh network: what a chosen name costs before any wage is settled, and a name bought, revealed, certified and
paid out again on that first day (task b07f, owner 1.1.2027 15:49-15:54).

Four fresh nodes with lab chip places (new keys, balance 0, a developer block with the main-network rules, lab rounds),
NO test wage: the price is what every node really computes from its own receipts (mesh/nameprice.py, node._relay_wage,
node._relay_places).

 1. rounds 0-2 (nothing settled): the price on every node = 100,000 s of the EXPECTED wage of one place, the relay pot of a
    day divided by the verified places every node saw in the beacon (basis «places»); until 1.1.2027 the denominator was
    one (the whole pot, basis «pot»): measured both, on every node the same.
 2. once the first rounds are settled the price rests on the receipts (basis «receipts») and follows the real wage.
 3. the first node whose balance covers the price buys a name (commit -> reveal one epoch later -> certificate -> fee);
    price shown = price charged; the name resolves on every node.
 4. the fee is paid out again in exactly the round names.Names.pot_fees names (the first round that opens at or after the
    end of the fee certificate's epoch): round, amount, recipients, the same on every node.
 5. the app (byte-app ui/index.html in a headless browser, muted) shows the price on day 0 and the bought name as confirmed.

    python tools/lab_name_day0.py --out DIR [--round-s 10] [--base-port 18900] [--ui ../byte-app/ui/index.html]

Exit 0 = every step green. Nothing goes online (127.0.0.1 only, hotspot off, nearby off).
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("BYTE_LAB_NAMES", "1")
from mesh import fairnet, nameprice, names, notary, reward, units  # noqa: E402
from mesh.node import Node, app_server  # noqa: E402

DEVICES = ("PC", "phone C", "phone A", "Ultrabook")
LINKS = {"phone C": ["PC"], "phone A": ["PC"], "Ultrabook": ["phone C"]}
LAB_EPOCH_S = 120


def config(folder, name, port, ports, app_port):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "64" * 32, "token": "t", "app_port": app_port,
         "pause_relay": False, "price": 100, "privacy": {"relays": 0}, "witnesses": 2, "contacts_only": False,
         "listen": [{"host": "127.0.0.1", "port": port, "kind": "wifi"}],
         "connect": [{"host": "127.0.0.1", "port": ports[o], "kind": "wifi"} for o in LINKS.get(name, [])],
         "nearby": {"allowed": ["wifi", "lan"], "on": False}, "lab_loopback": True, "keys_at_rest": "plain",
         "crawler": {"first_s": 3600}}
    os.makedirs(c["data_dir"], exist_ok=True)
    with open(os.path.join(c["data_dir"], "hotspot.json"), "w") as f:
        json.dump({"enabled": False, "share": False, "offers": []}, f)
    p = os.path.join(folder, name + ".json")
    with open(p, "w") as f:
        json.dump(c, f)
    return p


class Lab:
    def __init__(self, round_s, base_port, out, ui):
        notary.EPOCH_S = LAB_EPOCH_S
        self.round_s, self.base, self.out, self.ui = round_s, base_port, out, ui
        self.dir = tempfile.mkdtemp(prefix="byte-day0-")
        self.k, self.srv, self.steps, self.t0 = {}, {}, [], time.time()
        self.pw = self.browser = self.page = None
        self.shots = []
        os.makedirs(out, exist_ok=True)

    # ---------- helpers ----------
    def step(self, name, fn):
        t = time.time()
        try:
            detail, ok = fn(), True
        except Exception as e:   # noqa: BLE001
            detail, ok = f"{type(e).__name__}: {e} | {traceback.format_exc(limit=4)[-900:]}", False
        self.steps.append({"step": name, "ok": ok, "secs": round(time.time() - t, 1), "detail": detail})
        print(f"[{'ok' if ok else 'RED':3s}] {name} ({time.time() - t:.0f} s): {json.dumps(detail, default=str)[:600]}", flush=True)
        return ok

    def wait(self, cond, secs, what):
        t = time.time()
        while time.time() - t < secs:
            v = cond()
            if v:
                return v
            time.sleep(0.5)
        raise TimeoutError(f"{what} not reached in {secs} s")

    def round_now(self):
        return self.k["PC"].rounds.now()

    def fmt(self, u):
        return units.fmt_amount(u)

    # ---------- steps ----------
    def start(self):
        # the rule tags of the main network (dress rehearsal 10): payout:whole, lot:place, seed:chip, stake:live, units:8,
        # supply:halving, commit:node, pay:traffic, fees:work, committee:body
        g = fairnet.make("Day-0 name lab", int(time.time()) + 30, round_s=self.round_s, dev=True, payout="whole",
                         pay="traffic", fees="work", committee="body")
        self.g = g
        ports = {n: self.base + i for i, n in enumerate(DEVICES)}
        for i, n in enumerate(DEVICES):
            p = config(self.dir, n, ports[n], ports, self.base + 50 + i)
            with open(os.path.join(self.dir, n, "genesis.json"), "w") as f:
                json.dump(g, f)
            self.k[n] = Node(p)
        self.lab_places = {x.account.id: f"L:lab-{n}" for n, x in self.k.items()}
        for x in self.k.values():
            x.cfg["lab_places"] = dict(self.lab_places)
            x.online = True
            x.start()
        for n, x in self.k.items():
            s = app_server(x)
            threading.Thread(target=s.serve_forever, daemon=True).start()
            self.srv[n] = s
        for n, x in self.k.items():
            assert x.ledger.balance() == 0, f"{n} does not start at 0"
            assert x.names.wage_fn == x._relay_wage and x.names.places_fn == x._relay_places, "the lab must use the real price path"
        self.wait(lambda: all(len(x.topo) >= len(DEVICES) for x in self.k.values()), 60, "full topology")
        return {"network": g["network"][:40], "genesis_in_s": g["start"] - int(time.time()), "round_s": self.round_s,
                "day_rounds": nameprice.DAY_ROUNDS, "epoch_s": notary.EPOCH_S, "reward_round_0": self.fmt(reward.reward(0)),
                "relay_pot_round_0": self.fmt(reward.pots(0)[0]), "places": len(self.lab_places),
                "links": {n: sorted(x.links[l].peer["name"] for l in list(x.links)) for n, x in self.k.items()}}

    def price_day0(self):
        """Rounds 0-2: nothing settled anywhere. Every node: the expected wage of one of the places it saw."""
        self.word = "probe" + self.k["PC"].account.id[:6]
        self.wait(lambda: self.round_now() >= 0, 60, "round 0")
        # the beacon of round 0 needs a moment to carry every node's reveal; the price must settle on the same number
        self.wait(lambda: all(x._relay_places(x.rounds.now()) == len(DEVICES) for x in self.k.values()), 2 * self.round_s,
                  f"every node sees {len(DEVICES)} verified places in the beacon")
        r = self.round_now()
        assert r <= nameprice.SETTLED_BACK, f"round {r}: the first rounds are already settled, raise --round-s"
        quotes = {n: x.names_check(self.word) for n, x in self.k.items()}
        q = quotes["PC"]
        pot_day = reward.pots(0)[0] * nameprice.DAY_ROUNDS
        assert all(v["known"] is False and v["basis"] == "places" and v["places"] == len(DEVICES) for v in quotes.values()), quotes
        assert len({v["price"] for v in quotes.values()}) == 1, "the nodes disagree on the day-0 price"
        assert q["price"] == nameprice.of_wage(pot_day // len(DEVICES), self.word), q
        old = nameprice.of_wage(pot_day, self.word)   # the rule until 1.1.2027: denominator one
        assert old // q["price"] in (len(DEVICES) - 1, len(DEVICES)), (old, q["price"])
        self.day0 = {"round": r, "price_units": q["price"], "price": self.fmt(q["price"]), "basis": q["basis"], "places": q["places"],
                     "wage_day_units": q["wage"], "wage_day": self.fmt(q["wage"]), "seconds": q["seconds"], "days_text": q["days_text"],
                     "before_1_1_2027_units": old, "before_1_1_2027": self.fmt(old), "relay_pot_day": self.fmt(pot_day),
                     "balances": {n: self.fmt(x.ledger.available()) for n, x in self.k.items()},
                     "short": {w: self.fmt(self.k["PC"].names_check(w)["price"]) for w in ("abcd", "ab")}}
        self.shot("1-day0-price", "nicknew", self.word)
        return self.day0

    def price_from_receipts(self):
        self.wait(lambda: min(x.rounds.done() for x in self.k.values()) >= 1, 12 + 6 * self.round_s, "rounds 0-1 settled everywhere")
        self.wait(lambda: all(x.names_check(self.word)["basis"] == "receipts" for x in self.k.values()), 3 * self.round_s,
                  "the price rests on receipts on every node")
        quotes = {n: x.names_check(self.word) for n, x in self.k.items()}
        q = quotes["PC"]
        assert q["known"] is True and q["places"] == len(DEVICES), q
        assert len({v["price"] for v in quotes.values()}) == 1, "the nodes disagree on the receipt price"
        # the expected wage of day 0 and the measured one are the same thing here: the pot shared among the same places
        ratio = q["price"] / self.day0["price_units"]
        return {"round": self.round_now(), "price": self.fmt(q["price"]), "basis": q["basis"], "places": q["places"],
                "wage_day": self.fmt(q["wage"]), "ratio_to_day0_estimate": round(ratio, 4),
                "paid_so_far": {n: self.fmt(x.ledger.available()) for n, x in self.k.items()}}

    def stake(self):
        """Three places lock half of what they earned: the confirmer committee exists from the next epoch on, and a paid name
        takes the confirmed form (commit, reveal, certificate, fee certificate) like in the main network."""
        stakers = [n for n in DEVICES if n != "phone C"]   # the phone C stays a relay only: the buyer with the fullest purse
        for n in stakers:
            x = self.k[n]
            x.stake_set(x.ledger.available() // 2)
        self.wait(lambda: all(len(y.ledger.stakes) >= len(stakers) for y in self.k.values()), 60, "the stakes reached every node")
        self.wait(lambda: all(y._names_chained() for y in self.k.values()), notary.EPOCH_S + 60, "the confirmer committee is active everywhere")
        return {"stakers": stakers, "locked": {n: self.fmt(self.k[n].ledger.locked()) for n in stakers},
                "committee": {n: y.ledger.committee().state()["n"] for n, y in self.k.items()}, "round": self.round_now()}

    def buy(self):
        """The first node that can pay buys: a place earns 1/len(DEVICES) of every relay pot, the name costs 100,000 s of that."""
        def rich():
            for n, x in self.k.items():
                if x.ledger.available() >= x.names_check(self.word)["price"]:
                    return n
            return None
        need_rounds = nameprice.SECONDS_LONG * nameprice.DAY_ROUNDS // 86400 + 3
        buyer = self.wait(rich, (need_rounds + 12) * self.round_s + 60, "a node whose balance covers the price")
        self.buyer = buyer
        x = self.k[buyer]
        assert x._names_chained(), "no confirmer committee: the claim would take the older form without a certificate"
        self.quote = x.names_check(self.word)
        bal0 = x.ledger.available()
        r_buy = self.round_now()
        claim = x.names_claim(self.word)
        assert claim["stage"] in ("reserved", "confirmed"), claim
        self.wait(lambda: not [p for p in x.names.pending(x.account.id) if p["name"].lstrip("@") == self.word]
                  and any(b.get("fee_cert") for b in x.names.certs.get("@" + self.word, {}).values()), LAB_EPOCH_S + 240,
                  "name revealed after its commit, name and fee certified by the confirmers")
        self.wait(lambda: all(y.names.resolve(self.word) for y in self.k.values()), 60, "name known everywhere")
        fees = [q for q in x.ledger.entries() if q.get("to") == names.FEE_TO and q.get("from") == x.account.id
                and q.get("reference", "").startswith(("name", names.FEE_REF))]
        assert fees, "no name fee paid to the rule account"
        self.fee = sum(q["amount"] for q in fees)
        b = next(b for b in x.names.certs["@" + self.word].values() if b.get("fee_cert"))
        self.fee_epoch = b["fee_cert"]["epoch"]
        # the fee is the price at the reference round of the fee certificate (the same on every node); the quote before the
        # claim is the price of the day, which moves once a day (here: the first complete day settled between quote and
        # certificate, run 2: 671.47 EB shown, 666.67 EB charged)
        due = x.names.fee_due(b["record"], b)
        assert self.fee == due, f"charged {self.fee} != due at the certificate's round {due}"
        assert all(y.names.fee_due(b["record"], b) == self.fee for y in self.k.values()), "the nodes compute different fees"
        drift = abs(self.fee - self.quote["price"]) / self.quote["price"]
        assert drift < 0.05, f"price shown {self.quote['price']} vs charged {self.fee}: more than 5 % apart"
        st = x.names.state("@" + self.word)
        assert st["owner"] == x.account.id and st["confirmed"], st
        return {"buyer": buyer, "round_bought": r_buy, "balance_before": self.fmt(bal0), "price_shown": self.fmt(self.quote["price"]),
                "fee_charged": self.fmt(self.fee), "shown_vs_charged": f"{drift * 100:.2f} %", "basis": self.quote["basis"], "days_text": self.quote["days_text"],
                "stage_first": claim["stage"], "fee_cert_epoch": self.fee_epoch, "confirmed": st["confirmed"],
                "balance_after": self.fmt(x.ledger.available()), "resolves_everywhere": True}

    def fee_paid_out(self):
        """owner 1.1.2027 15:53: is the fee paid out with the next round? names.pot_fees: the first round that opens at or
        after the end of the fee certificate's epoch. Measured: the round whose mint receipts carry the fee in their chip."""
        pc = self.k["PC"]
        start = self.g["start"]
        expected = reward.round_of((self.fee_epoch + 1) * notary.EPOCH_S + self.round_s - 1, start, self.round_s)
        assert pc.names.pot_fees(expected, start, self.round_s) == self.fee, "pot_fees names another round"

        def paid():
            per = {}
            for q in pc.ledger.entries():
                if reward.is_mint(q) and (q.get("chip") or {}).get("fees"):
                    per.setdefault(q["chip"]["round"], []).append(q)
            return per
        self.wait(lambda: self.round_now() > expected + nameprice.SETTLED_BACK and expected in paid(), LAB_EPOCH_S + 8 * self.round_s,
                  f"round {expected} pays the fee out")
        per = paid()
        assert min(per) == expected, f"the fee appears first in round {min(per)}, pot_fees said {expected}"
        qs = per[expected]
        assert all(q["chip"]["fees"] == self.fee for q in qs), [q["chip"]["fees"] for q in qs]
        total = sum(q["amount"] for q in qs)
        rr = reward.reward(expected)
        assert rr < total <= rr + self.fee, (total, rr, self.fee)
        self.wait(lambda: min(y.rounds.done() for y in self.k.values()) >= expected, 4 * self.round_s, "fee round settled everywhere")
        mine = sorted((q["to"], q["amount"]) for q in qs)
        same = all(sorted((q["to"], q["amount"]) for q in y.ledger.entries() if reward.is_mint(q) and q["chip"]["round"] == expected) == mine
                   for y in self.k.values())
        assert same, "nodes paid the fee round differently"
        who = {n: x.account.id for n, x in self.k.items()}
        name_of = {v: k for k, v in who.items()}
        return {"fee": self.fmt(self.fee), "fee_cert_epoch": self.fee_epoch, "epoch_end_unix": (self.fee_epoch + 1) * notary.EPOCH_S,
                "round_paid_out": expected, "round_opens_unix": reward.round_start(expected, start, self.round_s),
                "round_reward": self.fmt(rr), "paid_in_round": self.fmt(total), "fee_part": self.fmt(total - rr),
                "recipients": [{"node": name_of.get(q["to"], q["to"][:8]), "role": q["chip"]["role"], "amount": self.fmt(q["amount"]),
                                "fee_part": self.fmt(reward.fee_part(q))} for q in sorted(qs, key=lambda q: q["to"])],
                "same_on_every_node": same}

    # ---------- the app ----------
    def bridge(self, name):
        port = self.srv[name].server_address[1]

        def mesh(path, body):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api{path}", data=(body or "").encode() if body else None,
                                         headers={"X-Byte-Token": "t", "Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return r.read().decode()
            except urllib.error.HTTPError as e:
                return e.read().decode()
        return mesh

    STUB = """if (window.top === window) window.BYTEHost={call:()=>null,device:()=>JSON.stringify({platform:'Android 10',chip:{kind:'?',one_shot:false,attested:false,text:'x'},fingerprint:false}),
cellular:()=>'{"cellular":false}',chatNearby:()=>'[]',chatInbox:()=>'[]',chatState:()=>'{}',phoneBook:()=>'[]',chatSend:()=>'{"delivered":true}',
connection:()=>JSON.stringify({status:'good',repair:false,points:[{ok:true,text:'ok'}],missing:[]}),repair:()=>'{}',
permissions:()=>JSON.stringify({missing:[],permanent:false}),askPermissions:()=>{},fetch:()=>null,mesh:()=>null,
meshAsync:(id,path,body)=>{window.pyMesh(path,body).then((t)=>window.__mesh[id](t));}};"""

    def open_app(self, who):
        if not self.ui or not os.path.exists(self.ui):
            return None
        from playwright.sync_api import sync_playwright
        if self.pw is None:
            self.pw = sync_playwright().start()
            self.browser = self.pw.chromium.launch(args=["--mute-audio"])
        ctx = self.browser.new_context(viewport={"width": 390, "height": 820}, device_scale_factor=2, is_mobile=True, has_touch=True)
        ctx.add_init_script("Element.prototype.requestPointerLock=function(){return Promise.resolve()};")
        ctx.add_init_script(self.STUB)
        pg = ctx.new_page()
        pg.expose_function("pyMesh", self.bridge(who))
        pg.goto("file:///" + os.path.abspath(self.ui).replace(os.sep, "/"))
        pg.wait_for_timeout(1500)
        pg.evaluate("() => { S.settings.setUp = true; localStorage.setItem('byte.cn.relayAsked', '1'); }")
        return pg

    def shot(self, tag, page, word=None, who="PC"):
        """A screenshot of the app page on node `who`; the text of the page is kept next to it."""
        try:
            pg = self.open_app(who)
            if pg is None:
                return None
            pg.evaluate(f"go('{page}')")
            pg.wait_for_timeout(800)
            if word:
                pg.fill("#nk-in", word)
                pg.wait_for_timeout(1500)
            txt = pg.inner_text("#content")
            path = os.path.join(self.out, f"{tag}.png")
            pg.screenshot(path=path)
            with open(os.path.join(self.out, f"{tag}.txt"), "w", encoding="utf-8") as f:
                f.write(txt)
            pg.context.close()
            self.shots.append({"tag": tag, "page": page, "node": who, "text": txt[:700]})
            return txt
        except Exception as e:   # noqa: BLE001
            self.shots.append({"tag": tag, "error": f"{type(e).__name__}: {e}"})
            return None

    def app(self):
        txt = self.shot("2-my-names-confirmed", "names", who=self.buyer)
        assert txt is not None, "no app page (playwright or ui missing)"
        assert "@" + self.word in txt and ("Confirmed" in txt or "Active" in txt), txt[:600]
        day0 = next((s for s in self.shots if s["tag"] == "1-day0-price"), {})
        return {"day0_page": day0.get("text", day0.get("error", ""))[:500], "my_names_page": txt[:500]}

    def close(self):
        for x in self.k.values():
            x.running = False
            for l in list(x.links.values()):
                try:
                    l.close()
                except Exception:   # noqa: BLE001
                    pass
        for s in self.srv.values():
            try:
                s.shutdown()
            except Exception:   # noqa: BLE001
                pass
        if self.browser:
            try:
                self.browser.close()
                self.pw.stop()
            except Exception:   # noqa: BLE001
                pass
        time.sleep(0.5)
        shutil.rmtree(self.dir, ignore_errors=True)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--out", required=True)
    a.add_argument("--round-s", type=int, default=10)
    a.add_argument("--base-port", type=int, default=18900)
    a.add_argument("--ui", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "byte-app", "ui", "index.html"))
    a = a.parse_args()
    lab = Lab(a.round_s, a.base_port, a.out, a.ui)
    plan = [("fresh start: 4 nodes with lab places, balance 0, real price path", lab.start),
            ("day 0 (rounds 0-2): price = 100,000 s of the expected wage of one of the places", lab.price_day0),
            ("first rounds settled: price rests on the receipts", lab.price_from_receipts),
            ("three places stake: the confirmer committee exists (paid names take the confirmed form)", lab.stake),
            ("a place buys a name: commit, reveal, certificate, fee = price shown", lab.buy),
            ("the fee is paid out again in the round pot_fees names", lab.fee_paid_out),
            ("the app shows the day-0 price and the confirmed name", lab.app)]
    ok = True
    try:
        for name, fn in plan:
            if not lab.step(name, fn):
                ok = False
                if name.startswith(("fresh", "day 0")):
                    break
    finally:
        report = {"ok": ok, "secs": round(time.time() - lab.t0), "round_s": a.round_s, "steps": lab.steps, "shots": lab.shots}
        with open(os.path.join(a.out, "day0.json"), "w", encoding="utf-8") as f:
            json.dump(report, f, indent=1, default=str)
        lab.close()
    print("ALL OK" if ok else "RED", flush=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
