# Fair share per link: the one spam rule

**Rule:** every node splits its forwarding capacity evenly among its direct neighbours (links). Gateways (internet exit,
web gateway) apply the same rule per incoming connection / session. No fees, no proof of work, no account age, no
reputation: accounts cost nothing, a link is what counts. Whoever floods only fills its own share.

Code: `mesh/fairshare.py` (`FairShare`), hooked into `mesh/node.py` at three places: reader loop of every link
(`on_frame`), store and forward in `_relay` (`may_hold`), replies produced as a destination in `_destination` (`take`:
the reply bytes plus, for the internet exit, the bytes pulled from the internet for that request, 0.130, security audit
6373 E7, task 3812: a link asking for picture-heavy pages uses this node's internet, not only its reply bytes).

*Status levels as in the [README](../README.md#status-levels).*

| Feature | Level | Evidence |
|---|---|---|
| Capacity `relay_capacity` (bytes/s, default 4 MB/s, `0` = rule off) split evenly among active links | ✅ working | `tests/test_fairshare.py` `two_busy_links_get_half_each` |
| A link over its share waits in its own reader thread (TCP pushes back to the sender), other links never wait | ✅ working | `flooding_link_is_held_to_its_share_and_others_never_wait`, `FourNodes.test_1` |
| Quiet links (idle, control chatter) leave their unused part to busy links | ✅ working | `quiet_links_give_their_share_away` |
| Counted: every frame from a neighbour (onions, relayed replies, control frames) and replies I serve to it (pages, exit) plus the exit's upstream for it (0.130); not counted: replies to my own requests | ✅ working | `own_replies_are_not_counted`, `tests/test_security_3812_node.py` ExitAccounting |
| Held onions (store and forward): total cap `held_cap` (default 8 MB), per origin link at most `held_cap / open links`; dropped when the return path expires (24 h) | ✅ working | `held_cap_total_and_per_origin_link`, `FourNodes.test_2` |
| Gateway sessions (web gateway, `mesh/webgate.py`) use the same buckets with their own key | 🔧 in development | API exists (`take(("web", session), n)`, `forget(key)`), webgate not hooked yet |
| Shares relay cache (pieces kept by relays, `docs/SHARES.md`) | 💡 planned | not covered by this rule yet |

## How it works

- A link is *active* while it sent something within the last 2 s. Its share: the capacity, minus what quiet links
 really use (less than half of an equal part), split evenly among the busy ones. Each share is a token bucket
 (burst 0.25 s, at least 64 KiB so one onion part always fits).
- A frame over the share is delayed, not dropped: the reader thread of that link sleeps (at most 5 s per frame, the debt
 stays). The neighbour's TCP send buffer fills and the flood slows down at its source.
- Five accounts behind one link get one share together. An attacker with several own links gets one share per link:
 the rule limits per link, not per person.

## Load test (loopback, 2026-12-11)

Script outside the repo (` (internal test notes). Relay R with 4 MB/s; two normal users
load pages and chat through R while an attacker floods 400 KB onions to its own second account through R.
Normal user median wait during the attack, without rule (same capacity, one queue) vs. with fair share:
5 accounts behind 1 link 131 → 45 ms, 3 attacker links 426 → 47 ms (no attack: 7 ms). Bytes held at R for the
offline second account: 20 → 1.6 MB and 12 → 3.6 MB. All nodes run in one Python process, so the remaining slowdown
under attack is partly shared CPU, not the relay queue.

## Gateways

`mesh/webgate.py` (web app gateway) should call `node.fair.take(("web", session_id), nbytes)` for every request body it
takes from a browser session and every reply body it hands back, and `node.fair.forget(("web", session_id))` when the
session ends. Web sessions and mesh links then share the same capacity, one share each.
