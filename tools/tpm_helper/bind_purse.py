"""Binds the account of a node to this PC's TPM counter (docs/TPM-PURSE.md). Run once, with the node stopped.

    python tools/tpm_helper/bind_purse.py --data <node data dir> [--out mesh/roots/tpm_purses.json] [--dry] [--unstamped]

Reads the account key and the ledger of the node, the AK and counter of the TPM (standard user is enough: CreatePrimary,
NV_ReadPublic, NV_Read), and writes the binding signed by the account key: v0 = first number that will carry a TPM
proof (at least the ledger's next number), out_before + the fingerprints of every receipt the account signed before.
If the counter is behind the ledger's numbers it is incremented up to it (burns unused values, never repeats one).

STAMP (task 96c3): the elevated helper (scheduled task TPM-Helper) spends counter value v0-1 on the binding text, so the binding is
a self-contained record every node checks by itself (mesh/tpmchip.check_binding). It goes into the node's own store
(<data>/tpm_bindings.json): at its next start the node holds it and hands it to every neighbour, the other nodes pass it
on. No build is needed for the binding to reach the network; --out still writes the bundled file for the next build (the
first source of a node that has not heard the gossip yet). --unstamped: the old way, bundled file only (no helper needed).

Refuses while any BYTE node runs on this PC (task 7bad): all nodes of a PC share the one TPM counter, also one of another
network or profile. In the dress rehearsal 5 (17.12.2026, task baf6) the purse was bound at 11:35 while the old network's
node still ran; it spent number 777 at 11:40, the binding expected 776, and every payment of the PC failed afterwards
(«TPM counter is at 777, the purse expects 776»). Stop the app and every node first; `--force` only if you know the
listed process never touches this counter.
"""
import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, HERE)

from mesh import network as netmod, tpmchip, tpmproof as tp  # noqa: E402
from mesh.balance import Ledger, load_state, fingerprint  # noqa: E402
from mesh.crypto import SigningKey  # noqa: E402
import tpm_helper  # noqa: E402


NODE_CMD = re.compile(r"(-m\s+mesh\.node(\s|$)|mesh[\\/]node\.py)")


def running_nodes(me=None):
    """[(pid, command line)] of the BYTE nodes and apps running on this machine (a node: `-m mesh.node` or
    `mesh/node.py`; the app: byte-app, it starts a node)."""
    import psutil
    me = os.getpid() if me is None else me
    out = []
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            cmd = " ".join(p.info["cmdline"] or [])
            name = (p.info["name"] or "").lower()
        except Exception:   # noqa: BLE001  (gone or no access)
            continue
        if p.info["pid"] == me:
            continue
        if NODE_CMD.search(cmd) or name.startswith("byte-app"):
            out.append((p.info["pid"], cmd or name))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--out", default=tpmchip.BINDINGS_FILE)
    ap.add_argument("--dry", action="store_true")
    ap.add_argument("--index", default=hex(tpm_helper.COUNTER_INDEX), help="TPM counter (0x0150B17F: test purse)")
    ap.add_argument("--force", action="store_true", help="bind although a BYTE node runs (it must never use this counter)")
    ap.add_argument("--unstamped", action="store_true", help="no TPM stamp: bundled file only, nothing for gossip")
    a = ap.parse_args()
    busy = running_nodes()
    if busy and not a.dry and not a.force:
        print("Refused: BYTE runs on this PC, and every node here shares the TPM counter. Stop the app and these first:")
        for pid, cmd in busy:
            print(f"  {pid}  {cmd[:160]}")
        sys.exit(2)
    from mesh import keystore   # keys.json v2 rests encrypted (DPAPI on Windows, task a788); the old plain file still opens
    with open(os.path.join(a.data, "keys.json")) as f:
        keys, _scheme = keystore.decode(json.load(f))
    account = keys["account"]
    gp = os.path.join(a.data, "genesis.json")
    genesis = json.load(open(gp)) if os.path.exists(gp) else netmod.load_main()   # the main network is the default
    state = load_state(a.data)   # snapshot + journal (task ada7)
    # with the bindings the node itself starts with (bundled + its store): a re-binding must count the purse's own TPM
    # receipts (review 96c3: with bindings={} the ledger dropped them and the new binding left them out)
    led = Ledger(genesis, account, state, bindings=tpmchip.with_store(genesis["network"], a.data))
    mine = [q for q in led.redeemed.values() if q["from"] == account.id]
    nxt = max([led.counter] + [q["counter"] + 1 for q in mine])

    t = tpm_helper.Tpm()
    h, akpub = t.ak()
    t.flush(h)
    index = int(a.index, 16)
    cpub, cname = t.nv_public(index)
    now = t.read_counter(index)
    burnt = 0
    stamped = not a.unstamped
    # stamped: the helper spends value v0-1 on the binding, so the counter must stand at v0-2 (proof only for counter + 1)
    while now + 1 + stamped < nxt and not a.dry:
        t.call("NV_Increment", [index] * 2, [cname, cname], b"", [tpm_helper.Pw()])
        now, burnt = t.read_counter(index), burnt + 1
    v0 = max(now + 1 + stamped, nxt)
    stamp = tpmchip.HelperChip(index=index).proof if stamped and not a.dry else None
    b = tpmchip.make_binding(account, genesis["network"], akpub, cpub, v0, sum(q["amount"] for q in mine),
                             [fingerprint(q) for q in mine], stamp=stamp)
    b["note"] = ("PC of the owner, Intel PTT; AK enrolled by credential activation (mesh/roots/tpm_aks.json); "
                 f"TPM counter 0x{index:08X} at {now}, {burnt} unused values burnt to reach v0")
    ak = tpmchip.bundled_ak_record(akpub)   # AK public area + EK certificate travel with the binding (task 96c3)
    if ak:
        tpmchip.check_ak(ak, tp.name_of(akpub).hex())   # every node refuses a record whose EK chain misses Intel's root
        b["ak"] = ak
    tpmchip.ready(b, stamped=stamp is not None)   # refuses if the AK is not enrolled, the stamp is wrong or anything is malformed
    print(json.dumps({"account": account.id, "v0": v0, "counter": now, "out_before": b["out_before"],
                      "before": len(b["before"]), "ak_name": tp.name_of(akpub).hex(), "balance": led.balance()}))
    if a.dry:
        return
    if stamp is not None:   # the node's own store: it holds the binding at its next start and spreads it (no build)
        write_records(os.path.join(a.data, tpmchip.STORE), "recs", account.id, genesis["network"], b)
        print("written", os.path.join(a.data, tpmchip.STORE), "(the node spreads it at its next start)")
    if a.out:
        write_records(a.out, "purses", account.id, genesis["network"], b)
        print("written", a.out)


def write_records(path, key, account, network, b):
    """Replace the binding of this account and network in a list file ({key: [...]}), keep every other one."""
    try:
        d = json.load(open(path, encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    d = d if isinstance(d, dict) else {}
    d[key] = [x for x in d.get(key, []) if not (isinstance(x, dict) and x.get("account") == account
                                                 and x.get("network") == network)] + [b]
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, path)


if __name__ == "__main__":
    main()
