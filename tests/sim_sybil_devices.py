"""Attack simulation (owner 15.12.2026 23:29 / 23:36 / 23:39, task 06ed): one device with 1000 VPN identities (1000 keys,
1000 different public addresses) against the round reward, before and after the device rule.

Rules compared, with the real draw code (mesh/lottery.py):
  0.63   every relay account is its own place (no line attested: the start, and every network without stake)
  lines  one place per network line (mesh/places.place_map, task d7ce): 1000 VPN exits = 1000 lines
  device one place per checkable chip (TPM), all devices without one = ONE place together (0.64, owner 23:39)
Two moments: the START (nobody has weight, every taking part place gets the same share: reward.rule_receipts «start»)
and the STEADY network (honest senders buy wage tickets, the relay pot follows what the drawn relays got).

    python tests/sim_sybil_devices.py [rounds]
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from mesh import lottery  # noqa: E402
from mesh.crypto import sha  # noqa: E402


def acc(tag, i):
    return sha(f"{tag}-{i}".encode()).hex()


def run(n_tpm, n_phone, sybil, attacker_tpm, rounds, steady):
    honest_tpm = [acc("pc", i) for i in range(n_tpm)]
    phones = [acc("phone", i) for i in range(n_phone)]
    evil = [acc("vpn", i) for i in range(sybil)]
    relays = honest_tpm + phones + evil
    evil_set = set(evil)
    place = {a: "T:" + a[:8] for a in honest_tpm}
    if attacker_tpm:   # the attacker's one device has a TPM: all his keys can at best be bound to it -> one place
        for a in evil:
            place[a] = "T:attacker"
    lines = {a: "L:" + a[:8] for a in relays}   # every VPN identity its own public address
    rules = {"0.63": (None, False), "lines": (lines.get, False), "device": (place.get, True)}
    out = {}
    for name, (pof, shared) in rules.items():
        got = 0.0
        for r in range(rounds):
            seed = sha(b"sim", str(r).encode())
            if not steady:   # start: equal share per taking part account (place rule: one per place)
                part = lottery.taking_part(seed, r, relays, pof) if shared else (
                    sorted({lottery.draw(seed, f"part|{r}|{s}", a) for s, a in lottery._slots(relays, pof).items()})
                    if pof else relays)
                got += sum(1 for a in part if a in evil_set) / len(part)
            else:            # steady: 50 honest tickets per round, each to 3 drawn places
                drawn = []
                for t in range(50):
                    drawn += lottery.route(seed, f"t{t}", relays, 3, pof, shared)
                got += sum(1 for a in drawn if a in evil_set) / len(drawn)
        out[name] = got / rounds
    return out


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    cases = [("own devices at the start: 1 PC with TPM, 3 phones", 1, 3),
             ("small network: 20 PCs with TPM, 60 phones", 20, 60),
             ("grown network: 200 PCs with TPM, 600 phones", 200, 600)]
    print(f"attacker = one device, 1000 VPN identities; share of the round reward the attacker gets ({rounds} rounds)")
    for label, n_tpm, n_phone in cases:
        for steady in (False, True):
            for att_tpm in (False, True):
                r = run(n_tpm, n_phone, 1000, att_tpm, rounds, steady)
                print(f"{label:52s} {'steady' if steady else 'start ':6s} attacker {'with TPM' if att_tpm else 'no chip '}: "
                      + "  ".join(f"{k} {100 * v:5.1f} %" for k, v in r.items()))
        print(f"{'':52s} (device rule: all {n_phone} phones together are one place = {100 / (n_tpm + 1):.1f} % of the "
              f"reward, shared with every key without a checkable chip)")


if __name__ == "__main__":
    main()
