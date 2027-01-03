"""Places for the round reward: one real network line = one place, without any stake for relays (task d7ce).

owner 15.12.2026 11:53: W25 «Platz in der Ziehung nach Pfand gewichten» = NO. Opening a relay must be free and without
stake, everybody must be able to earn with it. What makes Sybil relay ids worthless then is the rule of 12.12. 07:24:
«Selection and payment by real device/real line, never by wallet». A key is free, a line (internet connection,
hotspot, home network) is not. mesh/lottery.lots(place_of=...) counts lines, not ids.

Who says on which line an account sits? The OBSERVERS: the nodes an account talks to anyway (the confirmers of the
round, mesh/notary.py: an online payment collects their votes, a relay announces itself to them). Each observer
publishes once per round a signed attestation {account: opaque tag}. The tag is H(observer's secret of the round,
attachment it sees), attachment as node._net_tag (public address, the /24 of a private network, the device): equal
tags = same line in the eyes of THIS observer, and nobody else can turn a tag back into an address (a plain hash of an
IPv4 address would be reversed by trying all 2^32).

place_map merges, by the observers' weight (the confirmers' stake of the round; the relays themselves never stake):
- an account is ATTESTED when observers with more than 2/3 of the weight saw it;
- two attested accounts are ONE PLACE when observers with more than 1/3 of the weight gave them the same tag.
With less than 1/3 of the weight dishonest (the confirmers' own assumption) an attacker can neither split his ids on one
line (more than 2/3 saw them, so more than 1/3 honest observers saw the same line and merged them) nor merge honest
relays of different lines (he alone stays below 1/3); that holds when every observer sees every relay. If the attacker
chooses which observers see which id AND some observer weight f lies, the overlap is only above 1/3 - f (review d7ce
M2; cure: observers assigned by the beacon probe every listed relay, stage E2). Accounts not attested get no place:
all of their tickets together are one ticket (lottery), and as relays they earn from attested customers they really
relayed for.

Honest limits (REWARD.md §5): k lines are k places (an attacker who rents k public addresses gets k places, linear,
like hashpower, and pays for every line in the real world); honest users behind one carrier-grade NAT address share
one place; Bluetooth/sound/call-only devices have no address and no attestation (they earn from attested customers).
The transport of attestations (with the beacon messages, stage E2) is not wired in the node yet.
"""
import base64
import hashlib

from .crypto import canonical, sha, verify

SUBJECTS_MAX = 100_000         # accounts in one attestation


def seen_tag(secret: bytes, r: int, attachment: str) -> str:
    """The opaque tag an observer publishes for an attachment it sees (node._net_tag) in round r."""
    return sha(b"BYTE-place", secret, str(int(r)).encode(), str(attachment).encode()).hex()[:32]


def _text(m: dict) -> bytes:
    return b"BYTE-places|" + canonical({k: m[k] for k in ("network", "observer", "round", "seen")})


def attest(signing_key, network: str, r: int, seen: dict) -> dict:
    """An observer's attestation for round r: seen = {account: tag}."""
    m = {"network": network, "observer": signing_key.id, "round": int(r), "seen": {str(a): str(t) for a, t in seen.items()}}
    m["sig"] = signing_key.sign(_text(m))
    return m


def check(m, network: str) -> bool:
    try:
        return (m["network"] == network and type(m["round"]) is int and isinstance(m["seen"], dict)
                and len(m["seen"]) <= SUBJECTS_MAX
                and all(isinstance(a, str) and isinstance(t, str) and t for a, t in m["seen"].items())
                and verify(m["observer"], _text(m), m["sig"]))
    except (KeyError, TypeError, ValueError):
        return False


def _weight(w) -> int:
    try:
        return max(0, int(w))
    except (TypeError, ValueError):
        return 0


def place_map(attestations, network: str, r: int, weights: dict) -> dict:
    """{account: place} of round r from the observers' attestations, weights = {observer: weight} (confirmers' stake).
    Only attested accounts get a place; the place is the smallest account of its group (stable, readable)."""
    w_of = {o: _weight(w) for o, w in (weights or {}).items() if isinstance(o, str)}
    total = sum(w_of.values())
    if total <= 0:
        return {}
    by_obs, twice = {}, set()
    for m in attestations:
        if not (isinstance(m, dict) and isinstance(m.get("observer"), str) and m.get("round") == r
                and w_of.get(m["observer"], 0) > 0 and check(m, network)):
            continue
        o = m["observer"]
        if o in by_obs and by_obs[o]["seen"] != m["seen"]:
            twice.add(o)                              # two different attestations of one round: the observer has no say
        by_obs.setdefault(o, m)                       # (otherwise the order of arrival would pick the result)
    for o in twice:
        del by_obs[o]
    seen_w, tags = {}, {}
    for obs, m in by_obs.items():
        tags[obs] = t_obs = {a: t for a, t in m["seen"].items() if a != obs}   # nobody attests itself
        for a in t_obs:
            seen_w[a] = seen_w.get(a, 0) + w_of[obs]
    attested = {a for a, w in seen_w.items() if 3 * w > 2 * total}
    cand = set()
    for t_obs in tags.values():
        groups = {}
        for a, t in t_obs.items():
            if a in attested:                         # only attested accounts form the chain: a key that one observer
                groups.setdefault(t, []).append(a)    # alone sees cannot sit between two ids of a line (review d7ce)
        for g in groups.values():                     # candidates: neighbours in each observer's sorted group (a chain,
            g.sort()                                  # linear in the group size, however big: a line with 2000 keys
            cand.update(zip(g, g[1:]))                # merges like one with 2)
    parent = {a: a for a in attested}

    def root(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    for a, b in sorted(cand):
        w = sum(w_of[o] for o, t in tags.items() if a in t and t[a] == t.get(b))   # who saw a and b on one line
        if 3 * w > total:
            ra, rb = root(a), root(b)
            if ra != rb:
                parent[max(ra, rb)] = min(ra, rb)
    return {a: root(a) for a in attested}


# ---------- one place per device: the hardware security chip (owner 15.12.2026 23:39, task 06ed) ----------
#
# OWNER'S DECISION: the Sybil guard of the round reward is ONE PLACE PER DEVICE, proven by its security chip (TPM on a
# PC, Android key attestation / StrongBox / TEE on phones, a Linux TPM where there is one). The line rule above does NOT
# limit any more: several real devices behind one home connection count one by one; a line tag is at most a helping
# signal (node._net_tag, privacy chains), never a limit. VPN exits or IP addresses buy nothing: one chip = one place.
# Devices without a chip that can be checked are, all together, ONE place (like the unattested accounts before).
#
# What a node can check today, by itself and without a central service:
# - TPM: an account with a TPM purse binding of THIS network (mesh/tpmchip.load_bindings) whose attestation key (AK) is
#   enrolled against a TPM EK certificate (tpmproof.trusted_aks). Place = the AK's TPM name: one enrolled AK per TPM.
#   The binding itself travels by gossip since task 96c3 (stamped by the TPM, mesh/tpmchip.Book), so a new network gets
#   its T: places without a new build. Open: the enrollment list is bundled (credential activation was made once on the
#   PC and convinces only its challenger); the confirmers doing the credential activation themselves, over the link, is
#   the decentral form (stage E2b).
# - Android key attestation proves that a KEY lives in a TEE/StrongBox, not WHICH device it is: an ordinary app can
#   make any number of attested keys on one phone, and the device-unique ID attestation needs a privileged permission.
#   Since 0.68 (mesh/attest.py) a phone with a locked boot loader and a checked attestation chain is its own place.
# - NO CHIP, NO PLACE (owner 16.12.2026 13:52): a device without an enrolled TPM or an accepted attestation relays and
#   earns its fees like everybody, but gets no relay round reward; the former shared place is gone (docs/REWARD.md 11b).

DEVICE = "T:"                  # place of a device with a checkable TPM: T:<AK name>


def device_place_of(network: str, bindings: dict | None = None, aks: dict | None = None):
    """place_of(account) for lottery.route / settle: T:<AK name> for an account bound to an enrolled TPM in this
    network, else None (= no place: no relay reward for a device without a checkable chip, owner 16.12.2026 13:52)."""
    from . import tpmchip, tpmproof
    if bindings is None:
        bindings = tpmchip.load_bindings(network)
    if aks is None:
        aks = tpmproof.trusted_aks()
    places = {}
    for acc, b in (bindings or {}).items():
        p = tpm_place(b, aks)
        if p:
            places[acc] = p
    return lambda account: places.get(account)


def tpm_place(b, aks: dict) -> str | None:
    """T:<AK name> of one binding whose AK is enrolled, else None. The node asks it live for the binding its ledger holds
    (bundled or taken by gossip, node._wire_places)."""
    from . import tpmproof
    try:   # load_bindings hands the checked record with the keys as bytes (tpmchip.ready), a raw record as hex
        ak = b["ak_public"]
        name = tpmproof.name_of(bytes.fromhex(ak) if isinstance(ak, str) else bytes(ak)).hex()
    except (KeyError, TypeError, ValueError):
        return None
    return DEVICE + _one_per_ek(name, aks) if name in aks else None


def _ek_key(ek_cert_b64) -> str:
    """Hash of the public key in an EK certificate ("" when the record has none or it does not parse)."""
    from . import tpmproof
    try:
        return hashlib.sha256(tpmproof.cert_spki(base64.b64decode(ek_cert_b64, validate=True))).hexdigest()
    except Exception:   # noqa: BLE001  (any fault: no EK to group by)
        return ""


def _one_per_ek(name: str, aks: dict) -> str:
    """ONE CHIP = ONE PLACE also when the enrollment list holds more than one AK of the same TPM (audit bb05, 28.12.2026):
    the place is named by an AK, so two list entries with the same EK (the same chip, a second AK made on it) would be two
    places. Entries that share the EK public key of their certificate are one place, named by the smallest AK name. A list
    with one AK per EK (the bundled one) gives every name back unchanged, so no running network changes."""
    ek = _ek_key((aks.get(name) or {}).get("ek_cert"))
    if not ek:
        return name
    return min([name] + [n for n, e in aks.items() if n != name and _ek_key((e or {}).get("ek_cert")) == ek])
