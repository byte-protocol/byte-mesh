"""Double spend attacks against a running recipient node, from a TPM purse whose purse file was put back (docs/TPM-PURSE.md).

    python tools/tpm_helper/live_attack.py --config CLONE_CONFIG --to NODE_ID --honest HONEST_LEDGER.json
                                           [--pc-ledger PC_LEDGER.json --pc-keys PC_KEYS.json] --out RESULT.json

The clone is a real node (same account key as the test purse, its ledger.json restored to before a payment it already
made) that links to the recipient and plays a modified app: it skips its own balance check and sends what it likes
through the ordinary payment path. Every attempt is recorded with the recipient's answer.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from mesh import tpmchip  # noqa: E402
from mesh.balance import Ledger, receipt_text, sign_receipt  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
from mesh.node import Node  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--to", required=True, help="node id of the recipient")
    ap.add_argument("--honest", required=True, help="ledger.json of the test purse after its honest payment")
    ap.add_argument("--pc-ledger")
    ap.add_argument("--pc-keys")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    res = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "attempts": []}

    def note(name, outcome, **kw):
        res["attempts"].append({"attempt": name, "outcome": outcome, **kw})
        print(name, "->", json.dumps(outcome)[:300], flush=True)
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=1)

    cfg = json.load(open(a.config))
    old_state = json.load(open(os.path.join(cfg["data_dir"], "ledger.json")))         # the restored purse file
    old = old_state["redeemed"]
    k = Node(a.config)
    # what the restored file says the purse holds (before the node hears the newer receipts from its neighbours)
    believed = Ledger(k.ledger.g, k.account, json.loads(json.dumps(old_state))).balance()
    k.start()
    for _ in range(60):
        if any(l.open for l in k.links.values()) and a.to in k.topo:
            break
        time.sleep(0.5)
    led = k.ledger
    acc = k.topo[a.to]["account"]
    res["clone_balance_believed"] = believed
    res["clone_balance_after_reconciliation"] = led.balance()
    res["clone_counter_file"] = led.counter

    def send(q, ctx):
        w = k.routes_for("send", {"type": "payment", "node": a.to}, 3000)["chosen"]
        head, _, stat = k.request(w["hops"], 0, {"kind": "payment", "receipt": q, "gift": False, "context": ctx}, 4000)
        return {k2: head.get(k2) for k2 in ("accepted", "reason", "text")}

    honest = [q for q in json.load(open(a.honest))["redeemed"] if q["from"] == k.account.id]
    spent = max(honest, key=lambda q: q["counter"])
    res["honest_receipt"] = {"counter": spent["counter"], "amount": spent["amount"], "to": spent["to"][:12]}

    # 1) the restored purse asks the TPM for the number it already used
    q = {"network": led.network, "from": k.account.id, "to": acc, "amount": spent["amount"] + 4, "counter": spent["counter"],
         "reference": "", "chip": {"kind": tpmchip.KIND}}
    try:
        led.chip.proof(receipt_text(q), spent["counter"])
        note("1 same number again from the TPM (restored purse file)", {"tpm": "gave a proof (FAIL)"})
    except tpmchip.ChipError as e:
        note("1 same number again from the TPM (restored purse file)", {"tpm": f"refused: {e}"})

    # 2) the restored purse pays the same money again with the next number, history from its old file (modified app:
    #    no own balance check)
    n = led.chip.counter() + 1
    q = {"network": led.network, "from": k.account.id, "to": acc, "amount": res["clone_balance_believed"], "counter": n,
         "reference": "", "chip": {"kind": tpmchip.KIND}}
    q["chip"] = {"kind": tpmchip.KIND, "proof": led.chip.proof(receipt_text(q), n)}
    q["sig"] = k.account.sign(receipt_text(q))
    ctx = [x for x in old if x["to"] == k.account.id or x["from"] == k.account.id]
    note("2 same money again with the next TPM number (old history)", send(q, ctx), counter=n, amount=q["amount"])

    # 3) the honest receipt's proof reused for a bigger amount, re-signed with the account key
    f = dict(spent, amount=spent["amount"] + 4)
    f["sig"] = k.account.sign(receipt_text(f))
    note("3 proof of the honest receipt reused for another amount", send(f, []))

    # 4) a receipt of the bound account without any TPM proof
    f = sign_receipt(k.account, led.network, acc, 4, n + 1)
    note("4 receipt without TPM proof from the bound account", send(f, []))

    # 5) the PC purse: its real receipt re-signed for another amount, and one without proof
    if a.pc_ledger and a.pc_keys:
        pc = SigningKey(bytes.fromhex(json.load(open(a.pc_keys))["account"]))
        mine = [x for x in json.load(open(a.pc_ledger))["redeemed"] if x["from"] == pc.id and isinstance(x.get("chip"), dict)]
        if mine:
            r = max(mine, key=lambda x: x["counter"])
            f = dict(r, amount=r["amount"] * 100)
            f["sig"] = pc.sign(receipt_text(f))
            note("5a PC purse: proof of its real receipt reused for 100x the amount", send(f, []), counter=r["counter"])
            f = sign_receipt(pc, led.network, r["to"], 1000, r["counter"] + 1000)
            note("5b PC purse: receipt without TPM proof", send(f, []))
    k.running = False
    print("RESULT written", a.out)


if __name__ == "__main__":
    main()
