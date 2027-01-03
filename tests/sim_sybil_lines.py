"""Attack simulation (owner 15.12.2026, follow-up of task 06ed, task bf64): 1000 sham accounts on ONE line plus 4 rented
lines, at the start of the main network and later, through the real settlement code (mesh/lottery.settle ->
mesh/reward.rule_receipts), under three rules:

  none    0.63: every relay account is its own place (place_of=None)
  lines   the line rule of task d7ce: place_of = mesh/places.place_map from signed observer attestations
          (places.attest/seen_tag), observers weighted by their stake; at the real start nobody has stake -> empty map
  lines*  the line rule as if the observers already held stake at the start
  device  what the node wires (mesh/rounds.py: places.device_place_of, settle(..., shared=True)); since 16.12.2026 13:52
          (the owner, task 0e32) the CHIP rule: one place per enrolled TPM (or accepted key attestation), an account
          without a checkable chip has NO place and gets no relay reward at all (before: one shared place for all of them)

Honest side «start»: the owner's own start network, PC with TPM + Phone C + Phone B at home (one line), Phone A Phone F and Phone A
Phone A each on its own mobile line. «households»: n homes, each one PC with TPM + 3 phones behind one line.
Attacker: 1000 keys on his home line + one key on each of 4 rented lines (servers, no checkable chip); variant «with TPM»:
his own PC has an enrolled TPM and binds one of his keys to it.

Two moments: START (no stake, no wage ticket: every taking part account the same share, role «start») and STEADY (honest
accounts pay 50 wage tickets per round, the relay pot follows the drawn relays; the observers of the line rule hold
stake). Printed: the attacker's share of what the rule mints in the round.

    python tests/sim_sybil_lines.py [rounds]
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import lottery, places, reward  # noqa: E402
from mesh.crypto import SigningKey, sha  # noqa: E402
from mesh import tpmproof  # noqa: E402

NET = "sim-bf64"
SHAM, RENTED = 1000, 4


def acc(tag, i):
    return sha(f"{tag}-{i}".encode()).hex()


class Ledger:
    """The two things lottery.settle needs from a ledger: its entries and record_rule (here: just return them)."""
    def __init__(self, entries):
        self.network, self._e = NET, entries

    def entries(self):
        return self._e

    def record_rule(self, rr):
        return rr


def world(honest, attacker_tpm):
    """accounts, {account: line}, {account: TPM binding}, enrolled AK names, attacker set."""
    line, chip, evil = {}, {}, set()
    for a, ln, tpm in honest:
        line[a] = ln
        if tpm:
            chip[a] = tpm
    sham = [acc("sham", i) for i in range(SHAM)]
    for a in sham:
        line[a] = "attacker-home"
    rented = [acc("rented", i) for i in range(RENTED)]
    for i, a in enumerate(rented):
        line[a] = f"rented-{i}"
    evil.update(sham + rented)
    if attacker_tpm:
        chip[sham[0]] = "attacker-pc"
    bindings, aks = {}, {}
    for a, dev in chip.items():
        pub = sha(b"ak", dev.encode()) * 2                      # a stand-in AK public area, one per device
        bindings[a] = {"ak_public": pub.hex()}
        aks[tpmproof.name_of(pub).hex()] = {"sim": dev}
    return sorted(line), line, bindings, aks, evil


def line_rule(accounts, line, r, staked):
    """place_of of the d7ce line rule: three honest observers attest every account's line in round r."""
    obs = [SigningKey() for _ in range(3)]
    secret = {k.id: os.urandom(16) for k in obs}
    ms = [places.attest(k, NET, r, {a: places.seen_tag(secret[k.id], r, line[a]) for a in accounts}) for k in obs]
    weights = {k.id: (100 if staked else 0) for k in obs}     # the start: no confirmer holds stake
    pm = places.place_map(ms, NET, r, weights)
    return pm.get, len(set(pm.values())), len(pm)


def share(honest, attacker_tpm, rule, steady, rounds):
    accounts, line, bindings, aks, evil = world(honest, attacker_tpm)
    honest_acc = [a for a, _, _ in honest]
    got = tot = 0
    info = ""
    for r in range(rounds):
        seed = sha(b"sim-bf64", str(r).encode())
        entries = []
        if steady:
            for t in range(50):
                payer = honest_acc[t % len(honest_acc)]
                entries.append({"from": payer, "to": reward.RULE_ACCOUNT, "counter": r * 100 + t,
                                "amount": lottery.MIN_LOT, "reference": f"{lottery.ROUTE_PREFIX}{r}"})
        if rule == "none":
            pof, shared = None, False
        elif rule in ("lines", "lines*"):
            pof, n_places, n_att = line_rule(accounts, line, r, staked=steady or rule == "lines*")
            info = f"(map: {n_att} accounts attested, {n_places} places)"
            shared = False
        else:
            pof, shared = places.device_place_of(NET, bindings, aks), True
        rr = lottery.settle(Ledger(entries), r, seed, accounts, place_of=pof, shared=shared)
        for q in rr:
            if q["chip"]["role"] in ("start", "relay", "route"):
                tot += q["amount"]
                if q["to"] in evil:
                    got += q["amount"]
    return (got / tot if tot else 0.0), info


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    start_net = [(acc("pc", 0), "home", "pc"), (acc("phone_c", 0), "home", None), (acc("phone_b", 0), "home", None),
                 (acc("phone_at", 0), "mobile-1", None), (acc("phone_aa", 0), "mobile-2", None)]

    def households(n):
        out = []
        for h in range(n):
            out.append((acc(f"h{h}-pc", 0), f"house-{h}", f"pc-{h}"))
            out += [(acc(f"h{h}-ph", i), f"house-{h}", None) for i in range(3)]
        return out

    cases = [("start network: PC(TPM)+Phone C+Phone B at home, 2 Phone A on mobile", start_net),
             ("20 households (1 PC with TPM + 3 phones, one line each)", households(20)),
             ("200 households (1 PC with TPM + 3 phones, one line each)", households(200))]
    print(f"attacker: {SHAM} sham accounts on one line + {RENTED} rented lines (1 account each); "
          f"share of what the rule mints to relays ({rounds} rounds, real lottery.settle)")
    print("expected under the chip rule (device column, 16.12.2026 13:52): attacker without a chip 0.0 %; with one TPM "
          "exactly one place among the honest chips")
    for label, honest in cases:
        print(label)
        for steady in (False, True):
            for att_tpm in (False, True):
                row, infos = [], []
                for rule in ("none", "lines", "lines*", "device"):
                    s, info = share(honest, att_tpm, rule, steady, rounds)
                    row.append(f"{rule} {100 * s:5.1f} %")
                    infos.append(info)
                print(f"  {'steady' if steady else 'start '} attacker {'with TPM' if att_tpm else 'no chip '}: "
                      + "   ".join(row) + f"   lines {infos[1]}")


if __name__ == "__main__":
    main()
