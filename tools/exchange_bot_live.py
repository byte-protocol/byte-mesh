"""exchange-bot against a REAL chain (test chain / testnet only, docs/PROGRAMS.md «Example: USDT to BYTE»).

Two real nodes on this computer: Merchant runs the exchange-bot program (byte/examples/programs/dist/exchange-bot.zip)
with a `net` grant for the RPC host and a `pay` grant; Buyer registers an order (its BYTE device id + its chain address)
on the program's page, then sends the ERC-20 token for real (a signed transaction over JSON-RPC). The program sees the
Transfer log on its next tick and pays the Buyer BYTE through the BYTE network. Nothing is simulated: test_mode is off.

Never a mainnet: the script refuses chain ids 1 and 56.

python tools/exchange_bot_live.py --rpc https://... --chain-id 97097 --token 0x... --merchant 0x... --amount 0.5 \
    --key-env BUYER_KEY --out REPORT.json
  BUYER_KEY (environment): hex private key of the chain account that holds the test token and pays gas (test funds only).
"""
import argparse
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mesh.balance import create_genesis  # noqa: E402
from mesh.node import Node  # noqa: E402

DIST = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "byte", "examples", "programs", "dist")
MAINNETS = {1, 56, 137, 42161, 10, 8453}


def rpc(url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        v = json.loads(r.read())
    if v.get("error"):
        raise RuntimeError(f"{method}: {v['error']}")
    return v["result"]


def erc20_transfer(url, chain_id, key_hex, token, to, units):
    """A real token transfer, signed here (eth_account), returns (tx hash, block number)."""
    from eth_account import Account
    acct = Account.from_key(key_hex)
    data = "0xa9059cbb" + to.lower().replace("0x", "").rjust(64, "0") + hex(units)[2:].rjust(64, "0")
    nonce = int(rpc(url, "eth_getTransactionCount", [acct.address, "pending"]), 16)
    gas_price = int(rpc(url, "eth_gasPrice", []), 16)
    tx = {"chainId": chain_id, "nonce": nonce, "to": token, "value": 0, "gas": 120000, "gasPrice": max(gas_price, 1), "data": data}
    signed = acct.sign_transaction(tx)
    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    h = rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex() if not raw.hex().startswith("0x") else raw.hex()])
    for _ in range(120):
        rec = rpc(url, "eth_getTransactionReceipt", [h])
        if rec:
            if int(rec.get("status", "0x1"), 16) != 1:
                raise RuntimeError("transfer reverted")
            return h, int(rec["blockNumber"], 16), acct.address
        time.sleep(1)
    raise RuntimeError("transfer not mined within 120 s")


def make_config(folder, name, app_port, **kw):
    c = {"name": name, "data_dir": os.path.join(folder, name), "join_key": "77" * 32, "token": "t", "pause_relay": False, "markup": 0,
         "app_port": app_port, "price": 0, "settings": {"profile": "cheapest"}, "contacts_only": False,
         "nearby": {"on": False, "allowed": ["wifi", "lan"]}, "crawler": {"first_s": 3600}}
    c.update(kw)
    p = os.path.join(folder, name + ".json")
    with open(p, "w") as f:
        json.dump(c, f)
    os.makedirs(c["data_dir"], exist_ok=True)
    with open(os.path.join(c["data_dir"], "hotspot.json"), "w") as f:   # test nodes never touch the Wi-Fi/hotspot of the PC
        json.dump({"enabled": False, "share": False}, f)
    return p


def wait(cond, secs, step=0.5):
    t0 = time.time()
    while time.time() - t0 < secs:
        if cond():
            return True
        time.sleep(step)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--chain-id", type=int, required=True)
    ap.add_argument("--token", required=True)
    ap.add_argument("--merchant", required=True)
    ap.add_argument("--decimals", type=int, default=6)
    ap.add_argument("--amount", default="0.5", help="whole tokens to send")
    ap.add_argument("--bytes-per-usdt", type=int, default=1_000_000)
    ap.add_argument("--key-env", default="BUYER_KEY")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.chain_id in MAINNETS:
        raise SystemExit("refusing a mainnet chain id: test chains only")
    key = os.environ.get(a.key_env)
    if not key:
        raise SystemExit(f"environment variable {a.key_env} with the buyer's test key is missing")
    host = urllib.parse.urlsplit(a.rpc).hostname
    units = int(round(float(a.amount) * 10 ** a.decimals))
    expect_bytes = units * a.bytes_per_usdt // 10 ** a.decimals
    rep = {"rpc": a.rpc, "chain_id": a.chain_id, "token": a.token, "merchant": a.merchant, "amount": a.amount, "units": units,
           "expected_bytes": expect_bytes, "steps": []}

    def step(text, **kw):
        line = {"t": time.strftime("%H:%M:%S"), "text": text, **kw}
        rep["steps"].append(line)
        print(f"[{line['t']}] {text}" + (f" {kw}" if kw else ""), flush=True)

    folder = tempfile.mkdtemp(prefix="byte-live-")
    m = make_config(folder, "Merchant", 18970, listen=[{"host": "127.0.0.1", "port": 18971, "kind": "wifi"}])
    b = make_config(folder, "Buyer", 18972, connect=[{"host": "127.0.0.1", "port": 18971, "kind": "wifi"}])
    M, B = Node(m), Node(b)
    g = create_genesis("BYTE-live-exchange", [[M.account.id, 50_000_000], [B.account.id, 5_000_000]])
    for x in (M, B):
        x.set_genesis(g)
        x.online = True
        x.start()
    try:
        assert wait(lambda: len(B.topo) >= 2 and all(l.kbit for l in B.links.values()), 40), "the two nodes did not link"
        step("two nodes linked", merchant=M.signing_key.id[:12], buyer=B.signing_key.id[:12])
        latest = int(rpc(a.rpc, "eth_blockNumber", []), 16)
        step("chain reachable", block=latest, chain_id=int(rpc(a.rpc, "eth_chainId", []), 16))
        with open(os.path.join(DIST, "exchange-bot.zip"), "rb") as f:
            s = M.programs.install(f.read(),
                                   grants={"pay": {"on": True, "per_day": 10_000_000, "per_call": 2_000_000}, "net": {"on": True, "hosts": [host]},
                                           "store": {"bytes": 1048576}, "http": {"on": True}, "tick_seconds": 5},
                                   config={"rpc": a.rpc, "chain_id": a.chain_id, "token": a.token, "merchant": a.merchant, "decimals": a.decimals,
                                           "bytes_per_usdt": a.bytes_per_usdt, "confirmations": 1, "max_blocks": 500, "start_block": latest,
                                           "test_mode": False})
        pid = s["pid"]
        p = M.programs.get(pid)
        step("exchange-bot installed and running on Merchant", pid=pid[:16], grants=s["grant_lines"])
        assert wait(lambda: pid[:16] in ((B.topo.get(M.signing_key.id) or {}).get("host") or {}).get("apps", []), 30), "offer"
        from eth_account import Account
        buyer_addr = Account.from_key(key).address
        r = B.programs.fetch({"pid": pid, "method": "POST", "path": "/order", "body": f"to={B.signing_key.id}&from={buyer_addr}"})
        assert r["status"] == 200 and "Registered" in r["body"], r
        step("Buyer registered its order on the program's page over the BYTE network", frm=buyer_addr, route=r["where"].get("route"))
        assert wait(lambda: "block" in (p.status_text or ""), 40), f"first tick: {p.status_text!r} {list(p.log_lines)[-3:]}"
        step("program scanned the chain", status=p.status_text)
        before = B.counters["payments_in"]
        t_tx = time.time()
        tx, blk, _ = erc20_transfer(a.rpc, a.chain_id, key, a.token, a.merchant, units)
        step("REAL token transfer mined", tx=tx, block=blk, units=units, seconds=round(time.time() - t_tx, 1))
        ok = wait(lambda: B.counters["payments_in"] - before >= expect_bytes, 150)
        step("Buyer received BYTE" if ok else "no payment within 150 s", paid=B.counters["payments_in"] - before, expected=expect_bytes,
             seconds_after_mining=round(time.time() - t_tx, 1), status=p.status_text)
        st = json.loads(B.programs.fetch({"pid": pid, "path": "/status"})["body"])
        rep.update(ok=bool(ok), tx=tx, block=blk, status=st, log=list(p.log_lines)[-25:], counters=p.counters,
                   buyer_balance=B.ledger.balance(), merchant_balance=M.ledger.balance())
        for line in rep["log"]:
            print("   ", line)
    finally:
        for x in (M, B):
            x.running = False
            x.programs.running = False
            for q in list(x.programs.items.values()):
                q.stop()
            for l in list(x.links.values()):
                l.close()
        if a.out:
            with open(a.out, "w", encoding="utf-8") as f:
                json.dump(rep, f, indent=1, ensure_ascii=False)
        shutil.rmtree(folder, ignore_errors=True)
    sys.exit(0 if rep.get("ok") else 1)


if __name__ == "__main__":
    main()
