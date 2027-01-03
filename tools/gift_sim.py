"""Overload attack on free update copies, calculated (task 7d10, owner 15.12.2026 17:39).

One giver (a phone on Wi-Fi) hands a checked version to its DIRECT neighbours for free. Attackers ask for it again and
again, with many keys (Sybil) or many real connections. Two ways to pick the next request are compared:
- per key: every neighbour key gets its turn (what fair share per link amounts to today, mesh/fairshare.py);
- GiftQueue: the request of the network LINE that has received least from this giver goes first (mesh/versions.py).
Printed: when the one honest neighbour has the whole file, and what the giver spent. Plus the price of the same spam
over relays (normal price per byte, no sponsoring).

python -I -X utf8 tools/gift_sim.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh.versions import GiftQueue  # noqa: E402

PART = 192 * 1024
FILE = 22 * 1024 * 1024          # the APK of 0.53 was about 22 MB (Phone A download 15.12.)
UPLINK = 2_500_000               # giver: 20 Mbit/s up on Wi-Fi = 2.5 MB/s


def run(attack_keys, attack_lines, fresh_per_s=0.0, policy="queue", head_start_s=0.0, honest_price=0, horizon_s=3600):
    """Seconds from the honest neighbour's first request until it holds the file.
    attack_keys keys spread over attack_lines connections ask piece after piece without end (after the whole file they
    start again: repeats); fresh_per_s new attacker connections (new devices/addresses) arrive per second and do the same;
    head_start_s = the attack runs this long before the honest neighbour comes; honest_price = what it offers per byte.
    policy "key": every key in turn (fair share per link, today); "queue": GiftQueue (first copies, price, first come)."""
    pieces = -(-FILE // PART)
    dt = PART / UPLINK
    q = GiftQueue()
    nxt = {}            # key -> next piece it asks for
    turn = {}           # policy key: pieces given per key

    def ask(line, k, price=0):
        q.ask(line, k, nxt.get(k, 0) % pieces, price)

    for i in range(attack_keys):
        ask(f"line{i % max(1, attack_lines)}", f"att{i}")
    t, fresh, nfresh, honest_in, got = 0.0, 0.0, 0, False, 0
    while t < head_start_s + horizon_s:
        if not honest_in and t >= head_start_s:
            honest_in = True
            ask("honest", "honest", honest_price)
        fresh += fresh_per_s * dt
        while fresh >= 1:
            fresh -= 1
            nfresh += 1
            ask(f"fresh{nfresh}", f"fresh{nfresh}")
        if not q.waiting:
            t += dt
            continue
        if policy == "queue":
            line, k, piece = q.next()
        else:
            w = min(q.waiting, key=lambda w: (turn.get(w[2], 0), w[0]))
            q.waiting.remove(w)
            line, k, piece = w[1], w[2], w[3]
        turn[k] = turn.get(k, 0) + 1
        q.gave(line, piece)
        t += dt
        nxt[k] = nxt.get(k, 0) + 1
        if k == "honest":
            got += 1
            if got >= pieces:
                return t - head_start_s
            ask(line, k, honest_price)
        else:
            ask(line, k)
    return None


def fmt_s(s):
    return "never within 1 h" if s is None else (f"{s:.0f} s" if s < 120 else f"{s / 60:.1f} min")


def main():
    print(f"giver uplink {UPLINK / 1e6:.1f} MB/s, file {FILE / 2**20:.0f} MB, pieces of {PART // 1024} KB\n")
    rows = [
        ("no attack", 0, 1, 0.0, 0.0, 0),
        ("1000 keys on ONE connection (Sybil)", 1000, 1, 0.0, 0.0, 0),
        ("50 real connections, asking without end", 50, 50, 0.0, 0.0, 0),
        ("1000 keys on 50 real connections", 1000, 50, 0.0, 0.0, 0),
        ("50 real connections, 10 min before the honest one", 50, 50, 0.0, 600.0, 0),
        ("a NEW real connection every second", 0, 1, 1.0, 0.0, 0),
        ("new connection/s, running 10 min before", 0, 1, 1.0, 600.0, 0),
        ("  same, honest offers 1 unit per byte", 0, 1, 1.0, 600.0, 1),
    ]
    print(f"{'attack':52} {'every key in turn':>18} {'GiftQueue':>18}")
    for name, k, lines, fresh, head, price in rows:
        a = run(k, lines, fresh, policy="key", head_start_s=head, honest_price=price)
        b = run(k, lines, fresh, policy="queue", head_start_s=head, honest_price=price)
        print(f"{name:52} {fmt_s(a):>18} {fmt_s(b):>18}")
    print("\nOver relays (normal price, owner 11.12.: a relay gets 1 BYTE per byte it forwards, plus its own markup, default 0):")
    for copies, hops in ((1, 2), (1000, 2), (1000, 3)):
        cost = copies * FILE * hops   # in BYTE
        print(f"  {copies:>5} copies over {hops} relays: the downloader pays {cost:,.0f} BYTE, all of it to the relays that carried it")


if __name__ == "__main__":
    main()
