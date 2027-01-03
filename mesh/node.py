"""BYTE mesh node for the device test: neighbor connections (Wi-Fi, Bluetooth PAN), offers (link state),
onion forwarding with a return path, prices per byte, invoice + receipt, exit to the internet, BYTE's own pages,
payments and gifts through the onion, app interface only on 127.0.0.1 (with token).

Start: python -m mesh.node --config CONFIG.json

The JSON the app sees (status, events, chat entries, counters, route and statistics dictionaries and the
settings tree) is documented in docs/INTERFACE.md.
"""
import argparse
import atexit
import base64
import collections
import concurrent.futures
import gzip
import hashlib
import ipaddress
import json
import os
import platform
import re
import socket
import sys
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import appauth
from . import apps as appsmod   # a token and its rights per app: the core API for foreign apps (docs/CORE-API.md)
from . import buildinfo
from . import single
from . import stall as stallmod   # a node that is alive but stuck heals itself (task 7f64)
from . import address, contacts as contactsmod, hotspot, internet_exit, nameprice, names, nearby, owndevices, popular, route_selection, testnet, update
from . import network as netmod, rounds as roundsmod, notary as notarymod, attest as attestmod
from .phone import way as phoneway
from . import sneakernet
from . import offline as offlinemod
from . import anonname, hub as hubmod, relayways
from . import finder as findermod
from . import transfer
from . import versions
from . import words as wordsmod   # the account's words: backup and restore on every platform (task 4616)
from . import sms as smsmod
from . import search as searchmod
from . import search_select as searchselect
from . import shares as sharesmod
from . import fairshare
from . import pricing
from . import privacy as privacymod
from . import units
PAY_OUT_MAX = 300   # my outgoing payments kept with their class (data_dir/payments.json)
from . import tpmchip, places as placesmod
from . import lottery, reward   # round reward of the fair network: round in the invoice reference (docs/REWARD.md)
from . import earnings   # where the earnings come from: relay / round reward / gateway / stake (task 909d)
from . import keystore, witness   # keys at rest, witnesses + fraud proofs (owner 14.12.2026 10:43)
from . import notary   # confirmers with a stake: votes, certificates, checkpoints (owner 14.12.2026 20:34 / 21:21)
VOTE_TTL = 4           # hops a vote request travels through the mesh (free control message)
NAME_RECHECK_S = 60   # a name answered from the cache asks the neighbours (and the confirmers behind them) again after this
CERT_WAIT_S = 4.0      # how long a payer waits for the confirmers' certificate before it sends the payment without one
ROUND_GRACE_S = 1.5    # a round's proposer waits this much longer for the votes of the remaining places once two thirds are in
ASK_SEEN_S = 120       # vote requests remembered this long (dedupe, return path; votes come back within CERT_WAIT_S)
ACCOUNT_PROOF_TEXT = b"BYTE-offer-account|"   # the account signs this + the node id into the offer (`account_sig`, task dc24)
CP_GRACE_S = 90        # seconds into an epoch before the confirmers vote on the checkpoint (certificates still spread)
CP_ASK_S = 120         # a node without a checkpoint asks its neighbours for theirs this often (task 5874)
RELAY_FLOW_S = 10      # the live relay rate (Relay page) is the bytes passed on over this window
GOSSIP_S = 0.02        # certificates and receipts for the neighbours are collected this long and sent as one frame per link
JOURNAL_MIN = 64 * 1024   # the ledger journal is folded into a new snapshot once it is larger than the snapshot (and this)

# The event writers are daemon threads that print. One still inside print() when the interpreter shuts down holds the
# stdout lock and Python aborts with «Fatal Python error: _enter_buffered_busy» (exit code 127 after a green test run;
# task 6246). At exit the main thread takes this gate (waits for a print under way) and keeps it: no writer prints again.
_PRINT_GATE = threading.Lock()


def _close_print_gate():
    _PRINT_GATE.acquire(timeout=5)


atexit.register(_close_print_gate)
from . import call as callmod
from . import p2p as p2pmod
from . import tor as tormod   # the way to the start nodes: .onion addresses through Tor (docs/START-NODES.md, 0.171)
from . import crawler as crawlermod
from . import search_service as searchsvc   # ByteSearch = a service in the network (docs/SEARCH-SERVICE.md)
from . import filegrant as filegrantmod
from . import livestream as livemod
from . import profilefields as pfieldsmod
from . import identity, idnode   # one identity for all own devices: short address, cards, chat per identity (docs/IDENTITY.md)
from . import whole_device
from . import programs as programsmod   # hosted programs: sandboxed server-side code (docs/PROGRAMS.md)
from . import seller as sellermod   # seller mode: payment requests and ratings bound to receipts (docs/SELLER.md, task 6d91)
from . import paidvisits   # paid visits of BYTE sites this device saw, the Browse start page (mesh/paidvisits.py)
from . import visitpay as visitpaymod   # «Visitors get paid»: the owner of a site pays each visitor (docs/HOSTING.md)

from . import balance
from .balance import Ledger, Rejected, fingerprint, receipt_id
from .crypto import CryptoError, Sealer, SigningKey, canonical, random_bytes, seal, sym_decrypt, sym_encrypt, verify
from .link import handshake, pack, unpack
from .update import UpdateState
from . import explorer as explorermod
from .explorer import Explorer as ExplorerView

HERE = os.path.dirname(os.path.abspath(__file__))
UI = os.path.join(os.path.dirname(HERE), "ui")
PART = 32 * 1024                # reply parts (plaintext)
MEASURE_BYTES = 48 * 1024       # bandwidth measurement per connection
SLOW_UPD_KINDS = ("bluetooth", "sound", "radio", "call")   # ways where an old receiver gets small update pieces
SLOW_UPD_PART = 32 * 1024
SYNC_PAGE_SLOW = 64             # ledger/cert entries per message on those ways (~30-60 kB, about a second over Bluetooth):
                                # one page of 2000 certificates was 2 MB, 40 s over Bluetooth, and nothing else got through (15.12.)
LEDGER_RESEND_S = 900          # a neighbour that comes back within 15 min gets only the receipts newer than the last it got
STALE_LINK_S = 70               # no frame for this long (ping every 30 s): a new handshake from the same neighbour replaces the link
HEARTBEAT_S = 2                 # sign of life on every link (a small ping; old nodes answer it too)
HEARTBEAT_INTERNET_S = 5        # ... but on an internet link (a phone's mobile data) every 5 s: each packet keeps the LTE modem out of
                                # its sleep state, and LINK_DEAD_SLOW["internet"] = 15 s still gives three signs before the cut (task 21c9)
MEASURE_BULK_INTERNET_S = 600   # the 48 kB throughput probe on an internet link only this often (task 21c9): every 30 s it was 3 KB/s of
                                # steady traffic per link, 1.3 GB a day over the Phone A phone's mobile data, and its battery
ECO_S = 25                      # the beat of a battery-sparing (internet) link, task 5ad1: offers, the head and the sign of life go out TOGETHER
                                # once in ECO_S instead of every 2-5 s each (the modem stays asleep between; 3.5 %/h of the Phone A phone
                                # before BYTE came from one WireGuard keepalive every 25 s, 12-18 %/h with BYTE from a frame every second)
ECO_HEAD_S = 50                 # my signed list head to an eco link (witness.FRESH_S = 90 s)
MEASURE_ECO_S = 300             # the small round-trip ping on an eco link this often (was 30 s)
ONLINE_QUIET_S = 60             # the TCP + name check of the own internet while it is up: this often (was 20 s, each a modem wake-up)
OFFER_LIFE_S = 100              # an offer older than this leaves the map (was 60 s; an eco link holds offers back up to ECO_S per hop)
LINK_DEAD_S = 8                 # no frame for this long: the way is gone (Wi-Fi off, out of range), the link is closed
INVOICE_HOLD_S = 24 * 3600     # an unpaid invoice stays payable this long
INVOICE_ROUND_SLACK = 2           # an invoice may name a round this far from the current one (task 93e2; sent live, paid at once)
INVOICES_OPEN_MAX = 8          # open invoices per neighbour (newest kept)
# Credit policy of a relay / host for its OWN resources (task dc24, 25.12.2026; no money rule): invoices are post-paid, and
# until 0.116 the only thing that stopped a neighbour that never answered them was `max_unpaid` (10^9 BYTE: about a
# gigabyte of free relaying per neighbour and key). An honest payer answers an invoice within seconds (collecting the
# confirmers' certificate takes about 4 s). Per neighbour the node notes when its debt was first invoiced (`unpaid_since`);
# a receipt that brings the debt under one invoice clears the note. A neighbour whose note is older than INVOICE_WAIT_S
# gets «unpaid invoice» for every new request (the invoice goes again, every REINVOICE_S) until it pays. After
# UNPAID_FORGET_S the unpaid rest is written off FOR THIS DECISION only (`debt_floor`; the books keep it and `max_unpaid`
# stays the hard bound): a debtor that restarted lost its own count and can never pay that rest, and must not be shut out
# for ever. Every request is still booked and invoiced as before; only the next one waits for the money. Open invoices are
# not counted: they overlap by design (each bills the whole debt), so a count would refuse an honest payer.
INVOICE_WAIT_S = 60            # a neighbour with debt invoiced this long ago and not paid down is not served until it pays
REINVOICE_S = 5                # while refusing, the invoice goes again at most this often
UNPAID_FORGET_S = 5 * 60       # then the unpaid rest no longer blocks (it stays in the books: receivable, max_unpaid)
MAX_UNPAID_BYTE = 10 ** 8      # config `max_unpaid` (BYTE) default, was 10^9: what a neighbour may owe AND promise at once.
#                                 The promise covers the largest allowed reply (a page of up to 8 MB times the rates of the
#                                 whole chain, about 3.2 x 10^7 BYTE with three relays), so 10^7 would refuse every page
MEASUREMENTS_MAX = 500         # timing measurements kept for /api/measurements (the list grew without bound, task dc24)
# DoS bounds of the listener (security audit 6373, E6b; task 3812). Generous on purpose: these are not caps for honest
# users but a floor under a flood from ONE address. Honest hosts behind one IP are many: the VPS dial-in point passes
# several phones through one address, a PC hotspot serves its clients, a test machine runs a dozen nodes on loopback.
LINKS_PER_IP_MAX = 32          # open links accepted from one source address (dialed-in neighbours); the 33rd is closed at once
HANDSHAKES_PER_IP_MAX = 8      # handshakes in progress from one source address (each holds a thread for up to 20 s)
HANDSHAKES_MAX = 256           # handshakes in progress from everywhere (one thread each; a SYN flood never reaches this)
INBOUND_SAY_S = 60             # the refusal of an address is said aloud at most this often (events are not the flood's megaphone)
DEST_PER_LINK_MAX = 64         # destination requests (exit, page, site, search, …) worked on at once for one link (E7): a relay
#                                 link carries many users' requests, so a page load with a few parallel fetches is far below;
#                                 the 65th gets an error back at once (never a silent drop) and the sender picks another way
EXIT_UPSTREAM_FACTOR = 8       # the exit pulls at most this many times the asker's `max_reply` from the internet for a page (E7):
EXIT_UPSTREAM_MIN = 4 * 1024 * 1024    # … but at least the page itself (PAGE_MAX 3 MB + sheets), and never more than
EXIT_UPSTREAM_MAX = 32 * 1024 * 1024   # this (a `max_reply` of 0 = «no limit» gets this budget). Paid is the reply only, so an
#                                 asker promising 64 kB could make the exit fetch 30 pictures × 2 MB (~70 MB) before 0.130
STAKE_LINK_WINDOW_S = 10       # stake statements TAKEN from one link are bounded per window (C6): one full message (4096) per
STAKE_LINK_MAX = 8192          # window is honest (the link sync sends every record once); a flood of free keys is cut here
EXIT_BAD_S = 10 * 60           # a gateway that could not reach the internet for me is left out this long (task e4bf)
BROWSE_SMALL = 400 * 1024      # a page's reply limit when the balance cannot cover the app's usual limit (browse, gp7-browse)
SITE_CACHE_S = 10 * 60         # a paid page of another device's site is read from the visit cache this long: no second payment (task 37d2)
SITE_CACHE_MAX = 32 * 1024 * 1024   # the visit cache in memory; the oldest pages leave first
HOTSPOT_DEAD_S = 15             # floor for a link over a phone hotspot: the phone A access point (0.62, 15.12. 22:00-22:12, task
                                # cab7) cut the phone C link «no sign of life for 8 s» every ~5 min, the phone C was back 1-3 s
                                # later: a living link lost in a loss burst, not a dead way (a dead one still goes in 15 s)
LINK_DEAD_SLOW = {"call": 90, "radio": 20, "bluetooth": 15, "nearby": 30, "internet": 15}   # slower ways get more time
FIRST_SIGN_S = 4                # a fresh link that never sent a frame is gone after this (the other side refused it)
DIAL_RETRY_S = 4                # a fixed address («connect» in the config) is dialed again after this when it is not linked
NO_LINK_NOTE = "Not connected to any BYTE device yet: looking for devices, this takes up to a minute."
DIALBACK_MAX = 4                # internet neighbours remembered for dialing back after a restart (dialback.json, task 4616)
DIALBACK_KEEP_S = 30 * 86400    # … and forgotten when none of them reached this node for a month
DIAL_BACKOFF_MAX_S = 60         # ... doubling after every failed try up to this (task 909d: the PC dialed two dead SSH forwards
#                                 every 4 s for hours; 600 s until task 5194, 24.12.2026: after a phone's restart the dial-in node
#                                 waited up to 10 min before it dialed the phone again, «Looking for devices» all that time)
                                # every 3.5 s for hours, 2066 «handshake … rejected» lines in two hours, node.log 0.9 MB)
DIAL_SAY_AT = 3                 # the failed tries after which ONE line says that the address backs off (then silence until it links)
CLOCK_DRIFT_WARN_S = 60         # the neighbours' clocks this far from mine: status.clock.warn (rounds and reveals go by the clock)
BUSY_MAX_S = 60                 # a reader busy longer than this (stuck behind a hung link) no longer hides the silence
SYNC_SLOW_S = 30                # the first frames of a link (_link_sync) take longer than this: said in the log (task 7f64)
RTT_TIMES = 4                   # a slow way gets RTT_TIMES x (round trip + 4 x its spread) before its silence counts as death
SILENCE_MAX_S = 30              # ... but never more than this: a pong stuck behind a busy node is no round trip of the way
SLOW_HEARTBEAT = ("call",)      # a voice line carries a few hundred bit/s: no heartbeat, only the 30 s ping
LAST_SEEN_KEEP = 3600           # disconnected neighbours stay "last seen X ago" for an hour
ARROW = " → "
NOT_A_CONTACT = "The recipient takes messages only from contacts"
BLOCKED_PAYER = "The recipient has blocked you"   # a payment from a device the recipient blocked (1.1.2027)
PAY_UNDERPAID = ("The payment announced fewer bytes to the relays than its amount: in this network a relay's fee is its "
                 "percentage of the amount (update the sending device)")   # price:fee, task 0d96: the receiver guards the relays' fee
CHAT_KEEP = 500                 # chat entries kept in chat.json
CHAT_GIVE_UP = 7 * 86400        # a message without a route this long is marked «not delivered»
NO_CHIP = "Software key, no chip: payments to me count only after an online check"
TPM_CHIP = "TPM 2.0 purse: every payment proven by the chip, recipients accept it offline"


# ISLAND HEALING (task 4357, 31.12.2026, mesh/rounds.py VIEW_ROUNDS): a resync at most once in RESYNC_MIN_S, never in the
# first RESYNC_BOOT_S of a run (the stake view of a start is settling), a neighbour's ledger_ask answered once in LEDGER_ASK_S
RESYNC_MIN_S = 4 * 3600
RESYNC_BOOT_S = 600
# release watch run 26: mesh/words.restore leaves this file in the data folder; the restarted node signs nothing from the
# restored account (no payment, no stake) until a neighbour delivered its stake records and ledger pages (_restore_gate_check)
RESTORE_SYNC = "restore_sync.json"
RESTORE_GATE_TEXT = ("This account was just restored from its words: BYTE waits for a neighbour's records before the first "
                     "payment or stake, so nothing is spent twice (connect to the network, it takes a few seconds)")
# ISLAND BY ACKS (release watch run 20, 31.12.2026): the second trigger of a resync. The view count (rounds.minority_view)
# needs one other view held by MORE places than mine; with five places and three or four views (the phone B's list covered a
# stake of 163 EB nobody else held, the phone C's its own island money, phone A's a lot above what the others held for it)
# no view was a majority, nothing resynced and no round certified from 361 on. What every island DOES see: the places it
# links to answer its newest stake statement with «parked» (stake_ack: my money is not in their list) while its own list
# covers it, and no round certifies. Two chip places saying so for a whole round, ISLAND_ACK_STUCK rounds without a
# certificate = my list holds money the network does not: resync (same limits: once in RESYNC_MIN_S, not at boot).
ISLAND_ACK_STUCK = 3
# ISLAND BY A VERSION MIX (task 7f64, owner 1.1.2027 01:40 «two nodes claim the same; that must never happen again»): the
# third trigger. Phone B ran 0.182 while the computers ran 0.183 (a rule fix: a late round certificate still mints): its
# list fell behind the network's, the stake statements of the other stakers waited here for money this list did not hold
# («2 other stakers claim … this device cannot verify»), and no round certified here for rounds. A node that sees the
# money of FOREIGN_STAKERS_MIN stakers missing, no certificate of its own for ISLAND_ACK_STUCK rounds and a linked
# neighbour with a NEWER node resyncs from the network (once in RESYNC_MIX_MIN_S, not at boot) instead of showing it.
FOREIGN_STAKERS_MIN = 2
RESYNC_MIX_MIN_S = 3600
LEDGER_ASK_S = 600
HISTORY_ASK_S = 300         # a linked payer is asked for the history of a waiting payment at most this often (task 4357)
# messages that carry data of ONE network (ledger, names, stake, votes, beacon): taken only from a neighbour whose offer
# names my network (task 06ed: links between networks stay for chat, calls and the update path, mesh/network.py)
NET_BOUND = frozenset(("ledger", "head", "proofs", "stake", "stake_ack", "slashes", "vote_ask", "vote", "cert", "checkpoint", "checkpoint_ask",
                       "vouch_ask", "vouch_reply", "pay_ok", "names", "name_certs", "names_query", "names_reply", "beacon",
                       "attest",    # attest: Android key attestation records, one place per phone (mesh/attest.py)
                       "tpm_bind",  # tpm_bind: stamped TPM purse bindings, a PC's place without a build (mesh/tpmchip.Book)
                       "round",     # round: the confirmers' certificate of a round's inputs (mesh/rounds.py, audit K4)
                       "ledger_ask",   # ledger_ask: a neighbour that resynced asks for my ledger pages, stakes and certificates again (task 4357)
                       "history_ask",  # history_ask: the recipient of a waiting payment asks the linked payer for its purse history (task 4357)
                       "seller_cards", "seller_query", "seller_reply",   # seller cards and ratings: a rating carries a receipt of ONE network (mesh/seller.py)
                       "sh_karten"))   # sh_karten: the public cards of the Shares feed (mesh/shares.py): paid content and search answers
#                                      settle in the network's money, so a card from a device on another network is not taken over
#                                      (task 383a, 27.12.2026: sample sites of a rehearsal network kept turning up in the next one)


OFFER_LINKS_MAX = route_selection.OFFER_LINKS_MAX   # links in one offer (256; the route layer confirms no edge above it,
                                                     # security audit 6373 E4, task 3812; a busy hub has a few dozen)
OFFER_MAX_BYTES = 64 * 1024     # an offer larger than this (canonical JSON) is neither kept nor passed on (task dc24): a 4 MB
#                                 signed offer was stored and re-gossiped by every node at every seq; about 590 links fit
OFFER_LIST_MAX = 200            # services, popular, members (webgate OFFER_MEMBERS), live channels, relay kinds per offer
OFFER_WAYS_MAX = 50             # way_prices entries per offer
VOTE_ASK_MAX_BYTES = 64 * 1024  # a vote_ask larger than this is answered but not forwarded (task dc24)
QUERY_SEEN_MAX = 2000           # addr_query / names_query ids remembered; beyond it the oldest make room (task dc24: before,
#                                 2001 ids within 60 s stopped every address and name query network-wide)
# Memory bound of the network map (task 7bad, open point of 61b2): a key costs nothing, so one sender can sign offers of
# ever new ids and fill every node's memory. Pure memory protection, the same for everyone and no limit on users or money:
# past the bound the map forgets the offers it took longest ago (a living node sends a fresh offer every 5 s and comes
# right back; a flood has to outpace TOPO_MAX offers in 5 s to push anyone out, and then only for 5 s).
TOPO_MAX = 20000                # offers in the live map (topo)
KNOWN_MAX = 50000               # last offers kept of departed nodes (known_offers, keys for store and forward)


OFFERS_PAGE = 200   # offers per message, sent and read (security audit 6373: the whole map in one frame)


def _is_int(v):
    return type(v) is int


def _num_or_none(v):
    return v is None or (type(v) in (int, float) and v == v)


def offer_shape_ok(a) -> bool:
    """The fields every node computes with have the type it expects. An offer is signed by its own sender, so the signature
    says nothing about its shape: one offer with `time` as text, `links` not a list or a link without `to` was kept and
    spread, and then the tick (`t_now - a["time"]`) and every route search (`l["to"]`) raised on every node it reached:
    offers, outbox and expiry stood still network-wide (task 61b2). Unknown extra fields stay allowed (newer versions)."""
    try:
        if not (isinstance(a, dict) and isinstance(a.get("id"), str) and len(a["id"]) == 64 and isinstance(a.get("sig"), str)
                and _is_int(a.get("seq")) and type(a.get("time")) in (int, float) and a["time"] == a["time"]
                and isinstance(a.get("x"), str) and len(a["x"]) == 64 and _is_int(a.get("price", 0))
                and isinstance(a.get("name", ""), str) and _is_int(a.get("load", 0))):
            return False
        bytes.fromhex(a["id"])
        bytes.fromhex(a["x"])
        links = a.get("links", [])
        if not isinstance(links, list) or len(links) > OFFER_LINKS_MAX:
            return False
        for l in links:
            if not (isinstance(l, dict) and isinstance(l.get("to"), str) and isinstance(l.get("kind"), str)
                    and _num_or_none(l.get("kbit")) and _num_or_none(l.get("rtt_ms"))
                    and isinstance(l.get("net", ""), str) and isinstance(l.get("way") or "", str)):
                return False
        ex = a.get("exit")
        if ex is not None and not (isinstance(ex, dict) and _is_int(ex.get("price", 0))):
            return False
        for k in ("owner", "account", "network", "account_sig"):   # account_sig: the account's proof of the offer (task dc24)
            if a.get(k) is not None and not isinstance(a[k], str):
                return False
        for k in ("services", "popular", "members", "relay_kinds", "live"):
            if a.get(k) is not None and not (isinstance(a[k], list) and len(a[k]) <= OFFER_LIST_MAX):
                return False
        if not all(isinstance(d, dict) and isinstance(d.get("name"), str) and _is_int(d.get("price", 0))
                   for d in a.get("services") or []):
            return False
        if not all(isinstance(m, dict) for m in a.get("members") or []):   # web users of a gateway (member_host reads .get)
            return False
        rf = a.get("relay_from")   # 0.190: the neighbours this relay relays for (ids of its links, at most one per link)
        if rf is not None and not (isinstance(rf, list) and len(rf) <= OFFER_LINKS_MAX and all(isinstance(x, str) for x in rf)):
            return False
        wp = a.get("way_prices")
        if wp is not None and not (isinstance(wp, dict) and len(wp) <= OFFER_WAYS_MAX and all(isinstance(k, str) for k in wp)):
            return False
        for k, rate in (("host", "rate"), ("search", "rate")):
            v = a.get(k)
            if v is not None and not (isinstance(v, dict) and _is_int(v.get(rate, 0))):
                return False
        return True
    except (TypeError, ValueError, AttributeError):
        return False


def reply_cap(max_reply) -> int:
    """Encrypted reply bytes a circuit carries back at most: the destination keeps the plain reply within max_reply
    (node._destination), every part of PART bytes gains a 16-byte tag, plus room for a short refusal."""
    m = max(0, int(max_reply or 0))
    return m + 16 * (m // PART + 2) + 1024


def now():
    return time.strftime("%H:%M:%S")


_CONTACT_REPLY = threading.local()   # answers to a contact message that came as an onion ride back in its reply


class NoRoute(ValueError):
    """No route for a browse request right now;  = the route planner's info (fallback too_few, possible, options,
    short, why), handed to the app with the error so it can ask «Use N relays now» (0.111, task 803e)."""

    def __init__(self, text, privacy=None):
        super().__init__(text)
        self.privacy = privacy or {}

class Node(idnode.IdentityNode):
    def __init__(self, config_path):
        self.config_path = config_path
        with open(config_path, encoding="utf-8") as f:
            self.cfg = json.load(f)
        self.data_dir = self.cfg["data_dir"]
        os.makedirs(self.data_dir, exist_ok=True)
        self.name = self.cfg["name"]
        self.genesis, self.genesis_explicit = self._choose_genesis()   # main network unless a developer asks (mesh/network.py)
        if self.genesis:
            units.apply(self.genesis)   # the unit of this network («units:8» = eight decimals, else two, task 44bc) and its price
            #                             rule («price:fee», task 0d96) BEFORE the config's prices are read: a new config is born in
            #                             the rule of its network, an old one is mapped to it once (pricing.adopt below)
        pricing.migrate(self.cfg)   # relay price = the wage in percent or free (mesh/pricing.py); old configs carry `markup`
        self.cfg.setdefault("pause_relay", not relayways.DEFAULT_ON)   # relaying off until the owner switches it on (relayways.DEFAULT_ON)
        if not isinstance(self.cfg.get("exit"), dict):   # no saved choice: the gateway is on from the factory (owner 21.12.2026 17:36,
            self.cfg["exit"] = pricing.gateway_default()   # pricing.GATEWAY_DEFAULT_ON); it only works while relaying is on (exit_on)
            pricing.sync(self.cfg)   # exit.price (1 %, before 0.197 1:1 + 1 %) from the default
        if self.genesis:
            if pricing.adopt(self.cfg):   # price:fee: a 1:1-based wage of an older config becomes a fee once (task 0d96) ...
                try:
                    keystore.write_private(self.config_path, json.dumps(self.cfg, ensure_ascii=False, indent=1))
                except OSError:
                    pass
            pricing.sync(self.cfg)      # ... and the rates (units per relayed byte) follow the unit
        self.join_key = netmod.link_key(bytes.fromhex(self.cfg.get("join_key") or netmod.PUBLIC_JOIN_KEY),
                                        self.genesis["network"] if self.genesis else None)
        self._load_keys()
        clean = anonname.clean(self.name, self.signing_key.id)
        if clean != self.name:   # never a computer name, phone model or MAC to others (owner 12.12. 07:53, mesh/anonname.py)
            self.name = self.cfg["name"] = clean
        # owner 14.12. 18:50: device names anonymous to the outside. The owner's name for this device (on the PC the
        # profile name, e.g. «the owner») stays on this device and its own devices; neighbours, the topology, relays and error
        # texts only get the anonymous BYTE-<word><2 hex>. Contacts see the profile name of the signed contact messages.
        # `lab_names` (tests only: config, or BYTE_LAB_NAMES=1 set by tests/__init__.py) keeps the configured name.
        lab = self.cfg.get("lab_names", os.environ.get("BYTE_LAB_NAMES") == "1")
        self.public_name = self.name if lab else anonname.anon(self.signing_key.id)
        self.lab_names = bool(lab)   # tests only: names stay as configured, no @name overlay (nick_shown, explorer)
        self.lock = threading.RLock()
        self._save_lock = threading.Lock()
        self._chat_save_lock = threading.Lock()   # chat.json writer (outside the node lock)
        self._status_cache = {}                   # slow parts of /api/status, a few seconds each (task b17c)
        self._event_out, self._event_wake = collections.deque(), threading.Event()
        threading.Thread(target=self._event_writer, daemon=True).start()
        self._journal_f = None   # open append handle on the current ledger-<gen>.journal (save_ledger)
        self._group = {"cond": threading.Condition(), "want": 0, "done": 0, "busy": False, "full": False}
        self._group_pay = {"cond": threading.Condition(), "want": 0, "done": 0, "busy": False, "full": False}
        self._pay_lock = threading.Lock()
        self._pay_inflight = set()   # payment references (pay ref=) on their way right now
        self._gossip_q, self._gossip_lock, self._gossip_wake = [], threading.Lock(), threading.Event()
        # votes of a confirmer are made in a small pool, not in the reader thread of the link they came over: each vote
        # must be on disk before it leaves, and in the pool several votes share one write (py-spy 15.12., task ada7: the
        # confirmer's reader thread spent 23 s of 40 s waiting for its own journal writes, one vote at a time)
        self._vote_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="vote")
        # ledger on disk (task ada7): snapshot ledger.json + journal ledger-<gen>.journal of the changes after it (balance.Ledger
        # .log); a save appends a few lines, a snapshot is written only when the journal outgrows it (amortized O(1))
        self._journal = {"gen": None, "bytes": 0, "snap": 0, "counter": None, "waiting": None, "counters": None,
                         "folding": False}
        self._snap_lock = threading.Lock()
        self.links = {}          # node id -> Link
        self.topo = {}           # node id -> offer
        self.account_unproven = set()   # node ids whose offer names an account without the account's signature (task dc24)
        self.first_seen = {}     # node id -> time first seen (fairness)
        self.offer_taken = {}    # node id -> when this node took its newest offer (expiry, _expire_offers)
        self.offer_bytes = {}    # node id -> size of its offer in bytes (the map is bounded in bytes too, _bound_map, task 3812)
        self.last_seen = {}      # node id -> {"t", "kind", "name"}: last sign of life of a neighbour whose link closed
        self.dial_state = {}     # "host:port" of a fixed address -> {"fails", "next"}: the backoff of _connect (task 909d)
        self.dialback = self._load_dialback()   # "host:port" -> {host, port, kind, id, name, t}: internet neighbours that dialed me (task 4616)
        self._dialing = set()    # addresses with a running _connect thread (fixed addresses and dial-back entries)
        self._tor_missing_said = False   # «start node needs Tor» is said once, until Tor is there (mesh/tor.py)
        self._self_addresses = set()     # dialed addresses whose handshake said «connection to myself» (a start node dialing its own onion)
        self._dialed_peer = {}   # "host:port" -> node id that answered the last dial there (a hub may masquerade: the node behind
        #                          an address is not always the one that dialed me from it; _connect must not redial a linked node)
        self.power = {"saver": False, "charging": None, "level": None}   # what the app says about the battery (POST /api/power, task 5194)
        self._clock_said = None  # the last clock warning said aloud (True = drift, False = fine): one line per change
        self.usage = {}          # node id -> how often I routed through it (fairness)
        self.seq = int(time.time())
        self.circuits = {}       # (next hop, rid) -> return path entry (relay)
        self.pending = {}        # (first hop, rid) -> waiting own request
        self.receivable = {}     # neighbor -> what it owes me (my count)
        self.payable = {}        # neighbor -> what I owe it (my count)
        self.open_invoices = {}  # invoice ref -> {"debtor", "amount", "t"}: a payment counts only with an open ref, once
        self.unpaid_since = {}   # neighbour -> when its unpaid debt was first invoiced (credit policy, task dc24)
        self.debt_floor = {}     # neighbour -> unpaid rest written off for the serving decision only (UNPAID_FORGET_S)
        self.uncovered_in = {}   # neighbour -> {receipt id: amount} of its relaying receipts held «uncovered» (task 604e)
        self._uncovered_told = set()   # neighbours whose stop for uncovered payments was told once
        self._reinvoiced = {}    # neighbour -> when the invoice last went again while refusing (REINVOICE_S)
        self._handshakes = {}    # source ip -> handshakes in progress from it (listener bound, E6b, task 3812)
        self.stall = stallmod.StallWatch(self)   # stuck readers / link syncs: thread dump, self-restart (mesh/stall.py)
        self._inbound_said = {}  # source ip -> when its refusal was last said aloud (INBOUND_SAY_S)
        self._dest_busy = {}     # link id -> destination requests worked on right now (DEST_PER_LINK_MAX, E7, task 3812)
        self.counters = {"relayed_bytes": 0, "relayed_requests": 0, "earned": 0, "paid": 0, "forwarded": 0,
                         "sent_bytes": 0, "received_bytes": 0, "exit_bytes": 0, "pages_served": 0,
                         "gifted_out": 0, "gifted_in": 0, "payments_out": 0, "payments_in": 0}
        # What relaying earns NET (task e4bf, 22.12.2026): `earned` counts every receipt that answers my invoices, so for a
        # relay in the middle it holds the next hops' money too (the sender promises each relay the next hop's price PLUS
        # its wage; with three relays the first one "earned" three times its wage). `onward` keeps, per next hop, how much
        # of my debt to it is money I only pass on (rp x bytes, booked in _relay/_reply); when I pay that neighbour's
        # invoice, the part that covers it goes into `forwarded`. earned - forwarded = my margin = wage x bytes.
        self.onward = {}         # next hop -> units of my payable to it that are relayed money (not my own requests)
        # Gateways that could not reach the internet for me (task e4bf, 22.12.2026: a device without working DNS still
        # offered its exit, the cheapest-route rule picked it, every page failed with «Try again»): node id -> when. Such
        # an exit is left out of the route choice for EXIT_BAD_S and the page is fetched over the next one at once.
        self.exit_bad = {}
        self._site_cache = {}   # site id + path -> (time, head, raw, stat): pages paid for (site_fetch), read again for nothing
        self.events = []
        self._event_seq = 0                          # every event gets the next number: GET /api/events?since=<seq>
        self._event_cond = threading.Condition()     # wakes a long poll on /api/events (docs/CORE-API.md)
        self.internet_up = None    # the 1.1.1.1 + name-lookup check every 20 s (None = not checked yet): display (`internet`) and
                                   # the exit's `up` in the offer (e4bf); never the ledger's online notion
        self._online_forced = None   # tests/lab: `node.online = True` forces the ledger online (property below)
        self.measurements = []   # timing measurements (ms) for the report
        self.held = {}           # next hop -> stored onions (store and forward, chat)
        self.relay_book = relayways.RelayBook()   # for whom this node relayed and what it earned (Connect page, Relay)
        self.earn = earnings.Earnings(self.data_dir)   # gateway / hosting told apart from relaying, per day (task 909d)
        self.hub = hubmod.Hub(self)   # the device in the middle of a hotspot relays and earns (mesh/hub.py, docs/HUB.md)
        self.fair = fairshare.FairShare(self)   # the spam rule: forwarding capacity split evenly per link (docs/FAIRSHARE.md)
        self.late = {}           # (first hop, rid) -> own message whose delivery is still outstanding
        self.chat = []           # chat history of this device (kept in chat.json, the last CHAT_KEEP)
        self.outbox = []         # own messages without a route (retried every 5 s)
        self.read_out = {}       # peer -> message ids I read whose «read» note did not get through yet (retried)
        self.ui_command = None   # demo: the app carries out this step like a finger tap
        self.known_offers = {}   # last offers, including nodes that disappeared (keys for store and forward)
        self.last_routes = {}    # destination -> last successful route
        self.relay_flow = []     # (time, bytes) of what was passed on in the last RELAY_FLOW_S seconds: the live rate on the Relay page
        self.relay_times = []    # times of onions relayed in the last minute: the load in the offer (mesh/privacy.py)
        self.privacy_ms = {}     # number of relays -> measured durations (ms) of own requests (privacy slider)
        self.seen_log = []       # what the previous hop of incoming requests looked like (address seen, privacy test)
        self.pay_max = pricing.PAY_MAX   # largest onion this node sends or relays at the flat payment price (tests lower/raise it)
        cp = os.path.join(self.data_dir, "counters.json")
        if os.path.exists(cp):
            with open(cp) as f:
                self.counters.update(json.load(f))
        # My outgoing payments with their class (owner 14.12. 18:14): receipt id -> {to, to_node, amount, t, state, gift}.
        # «secure» = the recipient accepted it online (or with a chip); «offline» = the recipient holds it as an offline
        # payment (unconfirmed) until its own online check; flips by pay_ok (direct neighbour), vouch_ask or pay_check.
        self.pay_out = {}
        pp = os.path.join(self.data_dir, "payments.json")
        if os.path.exists(pp):
            try:
                with open(pp, encoding="utf-8") as f:
                    self.pay_out = {k: v for k, v in json.load(f).items() if isinstance(v, dict)}
            except (OSError, ValueError):
                self.pay_out = {}
        self._load_chat()
        self.ledger = None
        self._load_ledger()
        # confirmers (mesh/notary.py): my open vote collections, vote requests seen (dedupe + return link), votes per slot
        # (equivocation detection), the epoch whose checkpoint I voted on, and a debounced ledger save
        self.vote_waits = {}     # qid -> {rid, commitment, votes: {epoch: {notary: vote}}, ev, com}
        self.stake_parked_by = {}   # link id -> (peer name, time): neighbours that told me (stake_ack) they park MY stake statement
        self._stake_ack_said = set()   # link ids whose «does not count your stake» was said once (task a256)
        self.vote_seen = {}      # qid -> (time, link the request came from)
        self.vote_cache = {}     # rid -> {notary: vote}
        self._cp_epoch = None
        self._ledger_dirty = threading.Event()
        # ledger online = fresh signed list heads from K distinct nodes (mesh/witness.py), cfg `witnesses` (default 3, min 2)
        self.witnesses = witness.Witnesses(self.ledger.network if self.ledger else "", self.cfg.get("witnesses"))
        self.directory = address.Directory(self.signing_key.id)    # address cards (three-word addresses), distributed
        self.card = address.create_card(self.signing_key, self.sealer.pub)
        self.directory.add(self.card)
        self.popular = popular.Popular(os.path.join(self.data_dir, "popular.json"))   # anonymous calls per domain (exit only)
        self.contacts = address.Contacts(os.path.join(self.data_dir, "contacts.json"))
        self.own = owndevices.OwnDevices(os.path.join(self.data_dir, "own-devices.json"), self.signing_key, self.account,
                                         lambda: self.name)   # own devices: signed pairing certificates
        self.contact_book = contactsmod.ContactBook(os.path.join(self.data_dir, "contact-book.json"), lambda: self.name)
        self.names = names.Names(os.path.join(self.data_dir, "names.json"),
                                 lambda: self.ledger.network if self.ledger else "", self._names_fee_ok,
                                 committee_fn=lambda e: self.ledger.committee(e) if self.ledger else notary.Committee("", e, {}),
                                 cover_fn=lambda acc: self.ledger.balance(acc) if self.ledger else 0,
                                 wage_fn=self._relay_wage, round_fn=self._reward_round, places_fn=self._relay_places)
        self.sellers = sellermod.Sellers(os.path.join(self.data_dir, "sellers.json"),
                                         lambda: self.ledger.network if self.ledger else "")   # seller cards, ratings, own requests
        self._names_certifying = False   # one background round of name certificates at a time
        self._id_init()   # identity cards (three-words.id.byte), other identities' devices, chat sync between own devices
        self.rounds = roundsmod.Rounds(self)   # round reward: beacon, wage tickets, settlement (mesh/rounds.py)
        self._wire_places()
        # every wallet gets a random name for free (owner 15.12.2026 16:53); tests that count names switch it off
        self.free_name_auto = os.environ.get("BYTE_FREE_NAME", "1") != "0"
        self.name_seen = {}      # query id -> (time, return link) for names_query/names_reply
        self.name_replies = {}   # own query id -> collected records
        self.seller_replies = {}   # own seller query id -> answers seen (mesh/seller.py)
        self.addr_seen = {}      # query id -> (time, return link) for addr_query/addr_reply
        self.addr_replies = {}   # own query id -> collected cards
        self.shares = sharesmod.ShareNode(self)   # BYTE Shares: own content in the network (docs/SHARES.md)
        self.files = filegrantmod.FileGrants(self)   # a file shared with one contact, who gets it (pull, docs/FILES.md)
        self.live = livemod.LiveStreams(self)   # BYTE Live: sensor and video channels, fetched and paid per byte (docs/LIVE.md)
        self.pfields = pfieldsmod.ProfileFields(self)   # profile fields: private / contacts / free / paid (task 2b3b W3)
        self.visitpay = visitpaymod.VisitPay(self)   # «Visitors get paid»: amount per visit + budget of the own sites
        self.finder = findermod.Finder(self)      # BYTE Search: pages + Shares, filters, suggestions (docs/SEARCH.md)
        self.search_service = searchsvc.SearchService(self)   # this node as a search: answers, submissions (cfg search_service)
        self.engines = searchsvc.Engines(self)   # the searches of this device's browser: ByteSearch first, more to pick
        self.crawler = crawlermod.Crawler(self)   # a search reads every hosted site by itself (mesh/crawler.py)
        if getattr(self, "_moved_network", None):
            # the data dir changed its network (mesh/network.separate moved the ledger of the old one away): the cards other
            # devices announced there and the pages BYTE Search read there belong to that network too (paid in its money);
            # own Shares and saved ones stay (task 383a, 27.12.2026: «Garden World» of a rehearsal network followed every device
            # into the next one). The hosts of the new network announce their cards again on the first link.
            dropped = self.shares.store.drop_feed()
            pages = self.finder.search.index.clear()
            # a plain log line, no event: the event writer would open events.jsonl of the new network inside the constructor
            print(f"[{self.cfg.get('name', 'node')}] network changed: {dropped} feed card(s) and {pages} indexed page(s) of the "
                  "old network dropped", flush=True)
        self.explorer = ExplorerView(self)   # Explorer tab: transactions, events, accounts (docs/EXPLORER.md)
        self.apps = appsmod.Apps(os.path.join(self.data_dir, appsmod.STORE))   # foreign apps: token + rights each (core API v1)
        # byte-core only (0.93, plan C5): config core_only true = this node answers the core API alone, the service API (chat,
        # browser, search, shares, files, programs, live, names, calls …) is switched off for everybody, the owner included.
        # The service modules stay loaded (one process, docs/CORE-API.md §6); a device that runs an app on top turns it on.
        self.core_only = bool(self.cfg.get("core_only", False))
        sms_book = smsmod.SmsBook(os.path.join(self.data_dir, "sms.json"))   # numbers, cost confirmation, daily count
        self.sms = smsmod.SmsWay(self.signing_key, self.sealer, sms_book, smsmod.CostGuard(sms_book, int(self.cfg.get("sms_per_day", 20))))
        self.sms_out = []        # (number, frame base64) waiting for the phone app (GET /api/sms/out)
        self.nearby = nearby.Nearby(self)   # surroundings scan: finds and links nodes over the allowed routes
        self.phone = phoneway.PhoneWay(self)   # way «Phone call»: BYTE link over an ordinary voice call (docs/PHONE_CALL.md)
        self.stick = sneakernet.Stick(self)    # USB stick way: sealed messages on a removable drive (docs/SNEAKERNET.md)
        self.offline = offlinemod.Offline(self)   # BYTE files: one message or payment as a portable file (docs/SNEAKERNET.md)
        self.hotspot = hotspot.Hotspot(self)   # BYTE hotspot: opens or joins "BYTE-Mesh-XXXX" (docs/HOTSPOT.md)
        self.p2p = p2pmod.P2P(self)   # internet way between own devices: direct over UDP, through NATs (docs/INTERNET-P2P.md)
        self.tor = tormod.Tor(self)   # Tor: the way to the start nodes (.onion), own onion service for a start node (mesh/tor.py)
        self.calls = callmod.Calls(self)       # BYTE calls: voice between devices over the mesh (docs/CALLS.md)
        self.streams = whole_device.StreamExit(self)   # gateway side of «Whole device over BYTE» (docs/WHOLE-DEVICE.md)
        self.whole = whole_device.WholeDevice(self)    # this device's switch (off by default)
        self.programs = programsmod.Programs(self)   # hosted programs in the wasm sandbox (mesh/programs, docs/PROGRAMS.md)
        self.updates = UpdateState(self.data_dir, self.cfg.get("update_pub", update.LEGACY_PUB), platform=update.this_platform(self.cfg),
                                   start=self.cfg.get("update_start"))   # update_start: a start list of its own (tests, forks); default mesh/start_follow.json
        self.updates.github_repo = str(self.cfg.get("update_github") or update.DEFAULT_GITHUB_REPO)   # the GitHub source (switch: the user's)
        if not self.updates.beta_set:   # a preset (the maintainers' devices) until the user chooses (task de75); update_channel = 0.170-0.180
            if "update_beta" in self.cfg:
                self.updates.beta = bool(self.cfg["update_beta"])
            elif self.cfg.get("update_channel") in ("stable", update.LEGACY_BETA):
                self.updates.beta = self.cfg["update_channel"] == update.LEGACY_BETA
        if self.cfg.get("update_dir"):   # release holder: serves the signed release to neighbours over BYTE links (docs/UPDATE.md)
            try:
                self.updates.load_release(self.cfg["update_dir"])
            except (OSError, ValueError) as e:
                self.updates.error = f"update_dir: {e}"
        # whom the device knows for updates besides its follow list: its own devices and its contacts (mesh/versions.py)
        self.updates.who = lambda: (set(self.own.members()),
                                    {k for k, v in list(self.contact_book.items.items()) if (v or {}).get("state") == "accepted"})
        self.updates._pick()
        self.update_blocked = False   # no network lock since 0.59 (owner 15.12.2026 18:23); kept for older readers
        self._gifts = versions.GiftQueue()   # free copies to direct neighbours, served in the giver's order (versions.py)
        self._gift_lock = threading.Lock()
        self._gift_busy = set()   # links a free piece is leaving over right now (one at a time per link)
        self._upd_waits = {}     # (link id, serial, platform, offset) -> the piece of an update file this node waits for
        self._upd_busy = threading.Lock()
        self._upd_serving = set()   # (link id, serial, platform, offset) leaving right now: a repeated ask does not send it twice
        self._seed_busy = set()     # platforms this node loads to hand on (a neighbour asked for a file it did not hold)
        self._ledger_sent = {}   # neighbour id -> (last receipt id sent, time of the full list): no full resend on a quick reconnect
        self._upd_src = None     # which neighbours/devices serve the update next (mesh/transfer.py Sources)
        self._seed_src = {}      # platform -> Sources of a file loaded for the neighbours (_seed, task dc24)
        self.running = True

    # ---------- Keys, state ----------
    def _load_keys(self):
        """keys.json through mesh/keystore.py: the three seeds rest encrypted (DPAPI on Windows, device secret elsewhere, or a
        passphrase), a plain file of an older node or of the desktop app (profiles.rs writes new profiles plain) is read once
        and rewritten encrypted. A file this device cannot open is never overwritten: the node stops with a clear message
        instead of inventing a new account (the money would be gone)."""
        p = os.path.join(self.data_dir, "keys.json")
        try:
            keys, self.keys_at_rest = keystore.load_or_create(p, self.cfg)
        except keystore.KeyStoreError as e:
            raise SystemExit(f"{p}: {e}") from e
        self.signing_key, self.sealer, self.account = keys["node"], keys["x"], keys["account"]
        if self.keys_at_rest in ("plain", "plain-v1"):
            print(f"[{self.cfg.get('name', 'node')}] WARNING: the keys in {p} rest in plain text (keys_at_rest plain): "
                  f"whoever reads the data folder owns the account", flush=True)

    # ---------- Online: the ledger's notion (witnesses) vs. the internet (ping) ----------
    @property
    def online(self):
        """True when this node's ledger may accept receipts without a chip: forced (tests), else enough fresh signed list
        heads of distinct neighbours (mesh/witness.py). The old meaning «1.1.1.1 answers» lives in `internet_up`."""
        forced = getattr(self, "_online_forced", None)
        if forced is not None:
            return forced
        w = getattr(self, "witnesses", None)
        return w.online() if w is not None else False

    @online.setter
    def online(self, value):
        self._online_forced = bool(value)

    def ledger_online(self):
        return self.online

    def _send_head(self, only=None):
        """My signed list head (how many receipts, which digest, when) to the neighbours: their witness of my list."""
        if not self.ledger:
            return
        h = witness.make_head(self.signing_key, self.ledger.network, self.ledger)
        for x in ([only] if only is not None else [x for x in list(self.links.values()) if not self._eco_held(x)]):   # eco: _eco_beat
            try:
                x.send({"type": "head", "head": h})
            except OSError:
                pass

    def _head(self, l, header):
        if not self.ledger:
            return
        was = self.witnesses.online()
        # one witness per network attachment, like the relays (F18); own devices count each on its own
        tag = None if l.id in self.own.members() else self._net_tag(l)
        if not self.witnesses.take(header.get("head"), l.id, tag=tag):
            return
        if self.ledger.sync_gate:
            self._restore_gate_check(l, header.get("head"))
        if not was and self.witnesses.online():
            self.event("online", f"ledger online: fresh signed list heads from {self.witnesses.count()} network attachments "
                                 f"(needs {self.witnesses.k}); receipts without a chip are being checked")
            self._waiting_accepted(self.ledger.check_waiting(self.online))

    def _waiting_accepted(self, accepted):
        """Receipts that waited for the online check and are secure now: event, save, gossip, countersignatures, and a free
        «pay_ok» to the payer's device if it is a direct neighbour (over relays the payer asks itself: pay_check)."""
        for q in accepted:
            self.event("received", f"Offline payment confirmed after the online check: {units.fmt(q['amount'])} from account "
                                   f"{str(q['from'])[:8]}… is secure now", amount=q["amount"], state=balance.SECURE,
                       rid=receipt_id(q), account=q["from"])
        if accepted:
            self.save_ledger()
            self._spread(accepted)
            self._ask_vouch()
            self._send_pay_ok(accepted)

    def _send_pay_ok(self, receipts):
        """«I hold these receipts of yours as secure now»: to the payer's device over a direct link only (free control message;
        the receipt id says which payment, nothing else)."""
        for x in list(self.links.values()):
            acc = self.topo.get(x.id, {}).get("account")
            ids = [receipt_id(q) for q in receipts if acc and q["from"] == acc]
            if ids:
                try:
                    x.send({"type": "pay_ok", "ids": ids})
                except OSError:
                    pass

    def _pay_ok(self, l, header):
        """A direct neighbour says it holds my receipts as secure: only for payments that went to exactly that device."""
        ids = header.get("ids")
        for rid in (ids if isinstance(ids, list) else [])[:256]:
            self._pay_confirmed(rid, l.id, "the recipient")

    def _pay_confirmed(self, rid, node_id, how):
        """Flip one of my payments to secure when the device that confirms it is the device it went to."""
        p = self.pay_out.get(rid) if isinstance(rid, str) else None
        if not p or p.get("state") == balance.SECURE or p.get("to_node") != node_id:
            return False
        p["state"] = balance.SECURE
        p["confirmed_t"] = time.time()
        self.save_payments()
        self.event("sent", f"Payment {p['amount']} to {p.get('to', '?')} is secure now: confirmed by {how}",
                   amount=p["amount"], state=balance.SECURE, rid=rid)
        return True

    def save_payments(self):
        """payments.json, group commit like the ledger (py-spy 15.12., task ada7: every payer thread wrote the whole file
        after each payment, 34 s of 40 s summed over the payer's threads)."""
        self._commit(self._group_pay, self._save_payments_now)

    def _save_payments_now(self, _full=False):
        with self._pay_lock:
            items = sorted(self.pay_out.items(), key=lambda kv: kv[1].get("t", 0))[-PAY_OUT_MAX:]
            self.pay_out = dict(items)
            # copies first (list/dict copies are atomic): another payment thread may add a record or flip a state while
            # this one writes, json.dump on the live dict then raised «dictionary changed size during iteration» and the
            # payment, already sent, counted as failed (lab 15.12., task ada7: 87 of 2792 payments)
            text = json.dumps({rid: dict(p) for rid, p in list(self.pay_out.items())})
            tmp = os.path.join(self.data_dir, "payments.json.tmp")
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(text)
                os.replace(tmp, os.path.join(self.data_dir, "payments.json"))
            except OSError:
                pass

    def payments_out(self, limit=100):
        """My outgoing payments, newest first, each with its class (for the app's history)."""
        items = sorted(list(self.pay_out.items()), key=lambda kv: -kv[1].get("t", 0))[:limit]
        sellers = getattr(self, "sellers", None)
        return [dict(v, id=k, **({"rated": k in sellers.ratings, "seller": sellers.is_seller(v.get("to_account"))}
                                 if sellers and v.get("to_account") else {})) for k, v in items]

    def pay_check(self, rid, auto=False):
        """Ask the recipient of one of my offline payments whether it is secure now (kind «pay_status» over the normal send
        route). `auto` (online tick): only when the recipient is a direct neighbour, so the question costs nothing."""
        p = self.pay_out.get(rid)
        if not p or p.get("state") == balance.SECURE:
            return {"state": (p or {}).get("state"), "note": "nothing to check"}
        to = p.get("to_node")
        if not to or (to not in self.topo and to not in self.links):
            return {"state": p["state"], "note": "The recipient is not in reach right now"}
        if auto and to not in self.links:
            return {"state": p["state"], "note": "not a direct neighbour"}
        r = self.routes_for("send", {"type": "payment", "node": to}, 600)
        w = r.get("chosen")
        if w is None and (not auto):   # the Relays setting cannot be met: the question is small, take the shortest route there is
            w = min((c for c in r.get("list", []) if c.get("hops")), key=lambda c: len(c["hops"]), default=None)
        if w is None or (auto and len(w["hops"]) > 1):
            return {"state": p["state"], "note": r.get("note") or "No free route to the recipient right now"}
        try:
            header, _, _ = self.request(w["hops"], 0, {"kind": "pay_status", "id": rid}, 512, time_limit=20,
                                        hide_sender=len(w["hops"]) > 1, flat=True)
        except Exception as e:   # noqa: BLE001
            return {"state": p["state"], "note": str(e)}
        st = header.get("state") if isinstance(header, dict) else None
        if st == balance.SECURE:
            self._pay_confirmed(rid, to, "the recipient (asked)")
        return {"state": self.pay_out.get(rid, p).get("state"), "recipient": st, "note": header.get("text", "") if isinstance(header, dict) else ""}

    def _pay_status(self, a):
        """The recipient's answer: is this receipt (to me) secure here, an offline payment, or unknown."""
        rid = a.get("id")
        if not self.ledger or not isinstance(rid, str):
            return {"state": "unknown", "text": "no ledger"}
        with self.ledger.lock:
            q = self.ledger.redeemed.get(rid)
            if q is not None and q["to"] == self.account.id and rid in self.ledger.final_ids:
                info = self.ledger.cert_info(rid)
                return {"state": balance.SECURE, "text": f"secure: certificate of {info['votes']} confirmers" if info else "secure: checked online",
                        **({"cert": info["votes"]} if info else {})}
            if any(receipt_id(w) == rid for w in self.ledger.waiting) or (q is not None and q["to"] == self.account.id):
                return {"state": balance.OFFLINE, "text": "offline payment, waiting for the online check here"}
        return {"state": "unknown", "text": "not known here"}

    def _spread_proofs(self, except_id=None, proofs=None):
        """Fraud proofs made or learned here go to every neighbour, like the receipts (mesh/fraud.py)."""
        if not self.ledger:
            return
        fresh = proofs if proofs is not None else self.ledger.take_fresh_proofs()
        if not fresh:
            return
        for x in list(self.links.values()):
            if x.id != except_id:
                try:
                    x.send({"type": "proofs", "list": fresh})
                except OSError:
                    pass

    def _proofs(self, l, header):
        if not self.ledger:
            return
        n = self.ledger.take_proofs(header.get("list") or [])
        if n:
            self.save_ledger()
            st = self.ledger.fraud_state()
            self.event("fraud", f"{n} fraud proof{'s' if n != 1 else ''} from {l.peer['name']}: {st['blocked']} "
                                f"account{'s' if st['blocked'] != 1 else ''} blocked here"
                                + (" (one of them is mine)" if st["me_blocked"] else ""), proofs=n)
            self._spread_proofs(except_id=l.id)

    # ---------- Confirmers with a stake (mesh/notary.py; owner 14.12. 20:34 / 21:21) ----------
    def save_ledger_soon(self):
        """Debounced save (a confirmer records a version with every vote; the file is written at most once a second)."""
        self._ledger_dirty.set()

    def _save_tick(self):
        while self.running:
            if self._ledger_dirty.wait(5):
                time.sleep(1)
                self._ledger_dirty.clear()
                try:
                    self.save_ledger()
                except OSError:
                    pass

    def _stake_link_budget(self, l, n) -> int:
        """How many of the `n` stake statements one message of this link may be TAKEN (signature-checked) right now:
        STAKE_LINK_MAX per STAKE_LINK_WINDOW_S per link (security audit 6373, C6; task 3812). A full link sync (every
        record once, at most 4096 per message) fits; 4096 free keys per message at line speed do not become 4096
        signature checks each. The rest of a message beyond the budget is dropped and said once per window."""
        t = time.time()
        win = getattr(l, "_stake_win", None)
        if win is None or t - win[0] >= STAKE_LINK_WINDOW_S:
            win = [t, 0, False]
            l._stake_win = win
        take = max(0, min(n, STAKE_LINK_MAX - win[1]))
        win[1] += take
        if take < n and not win[2]:
            win[2] = True
            self.event("stake", f"{n - take} stake statement{'s' if n - take != 1 else ''} from {l.peer['name']} dropped: "
                                f"more than {STAKE_LINK_MAX} in {STAKE_LINK_WINDOW_S} s over one link", dropped=n - take)
        return take

    def _stake_worth_forwarding(self, s) -> bool:
        """An UNCOVERED statement (parked in stake_wait: valid, but its money is not in my list) travels on only when the
        account is known here with money (list balance > 0) or holds a chip place I remember (security audit 6373, C6;
        task 3812). Until 0.129 every parked statement was forwarded once network-wide, so 4096 free keys per message cost
        every node 4096 signature checks. Covered statements (taken) still travel as before. Inline with the ledger's
        public figures; the ledger agent may add `Ledger.stake_worth_forwarding(account)` later and this moves there."""
        acc = s.get("account")
        if not isinstance(acc, str) or not self.ledger:
            return False
        if self.ledger.balance(acc) > 0 or self.ledger.stake_worth_forwarding(acc):   # money, a record or a place (ledger)
            return True
        rounds = getattr(self, "rounds", None)
        try:
            return bool(rounds) and rounds.on and acc in rounds.remembered_places()
        except Exception:   # noqa: BLE001 - a broken binding never decides a forwarding
            return False

    def _stake_msg(self, l, header):
        if not self.ledger:
            return
        recs = [s for s in (header.get("recs") or [])[:4096] if isinstance(s, dict)]
        recs = recs[:self._stake_link_budget(l, len(recs))]   # per link and window (C6, task 3812)
        waited = len(self.ledger.stake_wait)
        new = [s for s in recs if self.ledger.take_stake(s)]
        if len(self.ledger.stake_wait) > waited:   # valid statements whose money is not here yet go on too (task da90) …
            new += [s for s in recs if (s.get("account"), s.get("t")) in self.ledger.stake_wait and s not in new
                    and self._stake_worth_forwarding(s)]   # … for accounts with money or a place here only (C6, task 3812)
        # The answer to the sender (task a256, 31.12.2026): which of its statements wait here for their money (parked) and
        # which count. A staker whose balance is not in its neighbours' lists (an island's money, a fork) learnt nothing
        # until now: its own card said «100 % of all stakes» while the network paid it nothing. Free control message,
        # bounded like the request; an older neighbour ignores the type.
        parked = [[s["account"], s["t"]] for s in recs if (s.get("account"), s.get("t")) in self.ledger.stake_wait][:64]
        taken = [[s["account"], s["t"]] for s in new if s in recs][:64]
        if parked or taken:
            try:
                l.send({"type": "stake_ack", "parked": parked, "taken": taken})
            except OSError:
                pass
        if new:
            self.save_ledger_soon()
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "stake", "recs": new})
                    except OSError:
                        pass
            self.event("stake", f"{len(new)} stake statement{'s' if len(new) != 1 else ''} from {l.peer['name']}: "
                                f"{self.ledger.committee().state()['n']} confirmers in this epoch", stakes=len(new))

    def _stake_ack_msg(self, l, header):
        """A neighbour's answer to my stake statements (stake_ack): when it parks MY current statement (my money is not in
        the list it holds), I remember that per link; when it took it, I forget. The app says «N neighbours do not count
        your stake» (confirmers_state: not_counted_by) instead of a share that only this device believes (task a256)."""
        if not self.ledger:
            return
        my = self.account.id
        recs = self.ledger.stakes.get(my) or []
        cur = recs[-1]["t"] if recs else None
        if cur is None:
            return
        def mine(lst):
            return any(isinstance(x, (list, tuple)) and len(x) == 2 and x[0] == my and x[1] == cur for x in (lst or [])[:64])
        if mine(header.get("parked")):
            # the FIRST time this link said so stays (island_by_acks counts a link only after a whole round of «parked»)
            self.stake_parked_by.setdefault(l.id, (l.peer.get("name", l.id[:8]), time.time()))
            if l.id not in self._stake_ack_said:
                self._stake_ack_said.add(l.id)
                self.event("stake", f"{l.peer['name']} does not count your stake: your balance is not in the list it holds "
                                    "(its view of the network differs from this device's); you earn no staking share there")
        elif mine(header.get("taken")):
            if self.stake_parked_by.pop(l.id, None) is not None:
                self.event("stake", f"{l.peer['name']} counts your stake now")
            self._stake_ack_said.discard(l.id)

    def _slashes_msg(self, l, header):
        if not self.ledger:
            return
        new = [p for p in (header.get("list") or [])[:256] if self.ledger.take_slash(p)]
        if new:
            self.save_ledger_soon()
            self._spread_slashes(new, except_id=l.id)
            for p in new:
                self.event("fraud", f"Confirmer {p['notary'][:8]}… voted twice for one payment: its stake is slashed", notary=p["notary"])

    def _spread_new_slashes(self):
        """Equivocation proofs the ledger built from two certificates of one slot (security audit 6373): saved, spread, told."""
        new = self.ledger.pop_new_slashes() if self.ledger else []
        if new:
            self.save_ledger_soon()
            self._spread_slashes(new)
            for p in new:
                self.event("fraud", f"Confirmer {p['notary'][:8]}… certified two versions of one payment: stake slashed", notary=p["notary"])

    def _spread_slashes(self, proofs, except_id=None):
        for x in list(self.links.values()):
            if x.id != except_id:
                try:
                    x.send({"type": "slashes", "list": proofs})
                except OSError:
                    pass

    def _spread_certs(self, except_id=None):
        fresh = self.ledger.take_fresh_certs() if self.ledger else []
        if not fresh:
            return
        self._gossip_out("cert", fresh, except_id)

    def _gossip_out(self, kind, items, except_id=None):
        """Certificates and receipts for every neighbour go out in batches (GOSSIP_S): one frame per link with everything
        new instead of one frame per certificate (py-spy 15.12., task ada7: at 230 payments/s the relay of the lab spent
        a third of its CPU sending single certificates and receipts to each neighbour). A receipt whose certificate is in
        the same batch is not sent twice (the certificate carries it)."""
        with self._gossip_lock:
            self._gossip_q.extend((kind, x, except_id) for x in items)
        self._gossip_wake.set()

    def _gossip_loop(self):
        while self.running:
            if not self._gossip_wake.wait(5):
                continue
            time.sleep(GOSSIP_S)
            self._gossip_wake.clear()
            with self._gossip_lock:
                batch, self._gossip_q = self._gossip_q, []
            if not batch:
                continue
            certified = set()
            for kind, x, _e in batch:
                if kind == "cert":
                    try:
                        certified.add(receipt_id(x["receipt"]))
                    except (KeyError, TypeError):
                        pass
            for l in list(self.links.values()):
                page = SYNC_PAGE_SLOW if l.kind in SLOW_UPD_KINDS + ("bluetooth",) else balance.LIST_MAX
                for kind, field in (("cert", "list"), ("ledger", "entries")):
                    items = [x for k, x, e in batch if k == kind and e != l.id
                             and (kind == "cert" or receipt_id(x) not in certified)]
                    for i in range(0, len(items), page):
                        try:
                            l.send({"type": kind, field: items[i:i + page]})
                        except OSError:
                            break

    # ---------- one place per phone: Android key attestation (mesh/attest.py, owner 16.12.2026 12:16) ----------
    def attest_book(self):
        """The checked attestation records of every account this node heard of (own app, gossip, disk)."""
        if getattr(self, "_attests", None) is None:
            net = self.ledger.network if self.ledger else ""
            self._attests = attestmod.Book(net, os.path.join(self.data_dir, "attest.json") if net else None)
        return self._attests

    def _wire_places(self):
        """The round reward asks `place_of(account)`: a TPM-bound PC is its TPM (mesh/places.py), a phone with a checked
        attestation and a locked boot loader is its key (mesh/attest.py), everything else has NO place and gets no relay
        reward (owner 16.12.2026 13:52; it relays and earns its fees like everybody). Lab nodes (config lab_loopback)
        may name places in `lab_places` {account: place} so the dress rehearsal can exercise the payout without chips."""
        bundled, aks = self.rounds.place_of, None

        def tpm(a):   # the binding the ledger holds now: bundled, or taken by gossip later (mesh/tpmchip.Book, task 96c3)
            nonlocal aks
            b = self.ledger.bound.get(a) if self.ledger else None
            if b is None:
                return bundled(a)
            if aks is None:
                aks = tpmchip.tp.trusted_aks()
            return placesmod.tpm_place(b, aks)

        def place_of(a):
            if self.cfg.get("lab_loopback"):
                lab = (self.cfg.get("lab_places") or {}).get(a)
                if lab:
                    return lab
            return tpm(a) or self.attest_book().place_of(a)

        def chip_key_of(a):   # a phone's place lives only while its chip key signs the beacon (audit K3, mesh/rounds.py)
            if self.cfg.get("lab_loopback") and (self.cfg.get("lab_places") or {}).get(a):
                return None
            return None if tpm(a) else self.attest_book().chip_key(a)
        self.rounds.place_of = place_of
        self.rounds.chip_key_of = chip_key_of
        if self.ledger:   # the checkpoint quorum of devices: the chip places seen in the last day (task fed9)
            self.ledger.places_hook = self.rounds.remembered_places
        # a round certificate carries the attestation records of its phone places (task da90): a node that never got a
        # phone's record by gossip can still count that phone's vote
        self.rounds.take_attest = lambda recs: sum(1 for r in recs if self.attest_book().take(r))
        self.rounds.attest_records = lambda accounts: [r for a, r in sorted(self.attest_book().recs.items()) if a in set(accounts)]
        self._tpm_binds = None
        if self.ledger:
            self.tpm_book()   # stamped bindings kept on disk hold before the first round

    # ---------- TPM purse bindings by gossip (mesh/tpmchip.Book, task 96c3): a PC's binding without a new build ----------
    def tpm_book(self):
        """The stamped bindings this node took (its own bind_purse.py, gossip, disk); each one that holds is in the ledger."""
        if getattr(self, "_tpm_binds", None) is None:
            led = self.ledger
            chip = (lambda: tpmchip.HelperChip(index=None)) if sys.platform == "win32" else None

            def known(a):
                with led.lock:
                    return [q for q in led.redeemed.values() if q.get("from") == a]
            self._tpm_binds = tpmchip.Book(led.network, os.path.join(self.data_dir, tpmchip.STORE), led.bound.get,
                                           lambda a, b: tpmchip.apply_to_ledger(led, a, b, chip), known, lock=led.lock)
        return self._tpm_binds

    def _tpm_bind_msg(self, l, header):
        if not self.ledger:
            return
        book = self.tpm_book()
        new = [r for r in (header.get("recs") or [])[:tpmchip.GOSSIP_MAX] if book.take(r)]
        if new:
            self.event("place", f"TPM purse binding taken from {l.peer.get('name', '?')}: "
                                + ", ".join(r["account"][:10] + f" from number {r['v0']}" for r in new))
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "tpm_bind", "recs": new})
                    except OSError:
                        pass

    def place_state(self) -> dict:
        """For the app: my place in the round reward and the challenge the phone's keystore must put into its key."""
        if not self.ledger:
            return {"have": False, "own_place": False, "kind": None, "why": "no ledger yet"}
        acc = self.account.id
        st = self.attest_book().state(acc)
        tpm = self.rounds.place_of(acc) if getattr(self, "rounds", None) else None
        if tpm and str(tpm).startswith("T:"):
            st.update(kind="tpm", own_place=True, place=tpm, why="TPM 2.0 of this computer: own place")
        elif tpm and str(tpm).startswith("L:"):
            st.update(kind="lab", own_place=True, place=tpm, why="lab place")
        elif not st.get("kind"):
            st["kind"] = "android" if st.get("have") else None
        st["need_chain"] = not st.get("have")
        st["reward"] = bool(st.get("own_place"))   # relay reward only with a verified chip (owner 16.12.2026 13:52)
        st["known"] = len(self.attest_book().recs)   # attestation records this node holds (own + gossip)
        # the chip key signs the beacon of every round (audit K3): what waits for the app's signature right now
        st["chip_signs"] = bool(getattr(self, "rounds", None) and self.rounds.chip_key_of(acc))
        st["chip_wait"] = len(self.rounds.want_chip) if getattr(self, "rounds", None) else 0
        return st

    def place_sign_texts(self) -> dict:
        """GET /api/place/sign: the beacon texts the phone's chip key must sign (mesh/rounds.py chip_texts) and the
        challenge that names the key's alias in the keystore."""
        if not self.ledger:
            return {"texts": [], "challenge": None}
        return {"challenge": attestmod.challenge(self.ledger.network, self.account.id).hex(),
                "texts": self.rounds.chip_texts() if getattr(self, "rounds", None) else []}

    def place_signed(self, sigs) -> dict:
        """POST /api/place/sign {"sigs": [{"id", "sig"}]}: the signatures from the keystore; the messages go out."""
        n = self.rounds.chip_signed(sigs) if getattr(self, "rounds", None) and self.ledger else 0
        return {"sent": n, "waiting": len(self.rounds.want_chip) if getattr(self, "rounds", None) else 0}

    def place_set(self, chain, kind=None, chip_sig=None):
        """The app hands over the certificate chain of its place key (base64 DER, leaf first). Checked here like
        everywhere else, signed with the account key, spread to the neighbours. kind "se" (mesh/attest_se.py, task c5a4):
        a secure element's factory chain plus `chip_sig`, the chip's signature over this account's challenge."""
        if not self.ledger:
            raise ValueError("no ledger yet")
        if not isinstance(chain, list) or not chain:
            raise ValueError("chain: a list of base64 certificates, the key's own first")
        book = self.attest_book()
        old = book.recs.get(self.account.id)
        t = max(int(time.time()), (old["t"] + 1) if old else 0)
        if kind == "se":
            from . import attest_se
            if not isinstance(chip_sig, str) or not chip_sig:
                raise ValueError("chip_sig: the chip's signature over the challenge (base64 DER) is missing")
            r = attest_se.sign_record(self.account, self.ledger.network, [str(c) for c in chain], chip_sig, t)
        else:
            r = attestmod.sign_record(self.account, self.ledger.network, [str(c) for c in chain], t)
        c = attestmod.check_record(r, self.ledger.network, book.roots)
        if not c["ok"]:
            raise ValueError(f"The attestation is not accepted: {c['why']}")
        book.take(r)
        for x in list(self.links.values()):
            try:
                x.send({"type": "attest", "recs": [r]})
            except OSError:
                pass
        self.event("place", ("Own place in the round reward: " if c["own_place"] else "No relay reward, the chip is not verified: ") + c["why"])
        return self.place_state()

    def _attest_msg(self, l, header):
        book = self.attest_book()
        new = [r for r in (header.get("recs") or [])[:512] if book.take(r)]
        if new:
            if getattr(self, "rounds", None):   # a new leaf key: what the beacon cache decided about these accounts is void (task dc24, G)
                self.rounds.forget_chip(r.get("account") for r in new if isinstance(r, dict))
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "attest", "recs": new})
                    except OSError:
                        pass

    def stake_set(self, amount):
        """Lock `amount` units of my secure balance as my stake (the app: «Confirm payments»). Spreads the statement."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        s = self.ledger.stake(int(amount))
        self.save_ledger()
        for x in list(self.links.values()):
            try:
                x.send({"type": "stake", "recs": [s]})
            except OSError:
                pass
        self.event("stake", f"Stake set: {units.fmt(s['amount'])} BYTE locked in {len(notarymod.lots_of(s))} lot"
                            f"{'s' if len(notarymod.lots_of(s)) != 1 else ''}, I confirm payments from the next epoch on",
                   amount=s["amount"])
        return self.ledger.stake_state()

    def stake_unlock(self, lot=None):
        """Unlock one lot (its id) or, without `lot`, every active lot (owner 16.12.2026: lots are unlocked one by one)."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        s = self.ledger.unstake(lot)
        self.save_ledger()
        for x in list(self.links.values()):
            try:
                x.send({"type": "stake", "recs": [s]})
            except OSError:
                pass
        just = [x for x in notarymod.lots_of(s) if x["until"] == s["t"] + notarymod.UNBOND_S]
        amt = sum(x["amount"] for x in just)
        when = time.strftime('%d.%m.%Y %H:%M', time.localtime(s["t"] + notarymod.UNBOND_S))
        self.event("stake", f"Stake unlocking: {units.fmt(amt)} BYTE are free on {when}", amount=amt)
        return self.ledger.stake_state()

    def stake_collect(self):
        """Drop the lots whose 21 days have passed from the list (their money has been spendable since)."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        before = {x["id"] for x in self.ledger.my_lots()}
        s = self.ledger.collect_stake()
        self.save_ledger()
        for x in list(self.links.values()):
            try:
                x.send({"type": "stake", "recs": [s]})
            except OSError:
                pass
        gone = before - {x["id"] for x in notarymod.lots_of(s)}
        self.event("stake", f"{len(gone)} free lot{'s' if len(gone) != 1 else ''} collected")
        return self.ledger.stake_state()

    def _stake_retry_tick(self):
        """Stake statements that wait for their money (balance.stake_wait) are tried again every minute, not only when a
        round settles or the first checkpoint arrives: a node whose list completed meanwhile (certificates, a checkpoint,
        a reward) derives the same `stakes` for the open rounds as its neighbours again. 30.12.2026 (task 532c): no round
        settled for three hours, so nothing ever retried, and the places kept refusing each other's bodies over the staker
        one of them had parked. What is admitted is passed on like in _after_first_checkpoint."""
        led = self.ledger
        if not led or not getattr(led, "stake_wait", None) or time.time() - getattr(self, "_stake_retry_t", 0.0) < 60:
            return
        self._stake_retry_t = time.time()
        try:
            took = led.retry_stakes()
        except Exception:   # noqa: BLE001 - a retry never stops the tick
            return
        if took:
            self.save_ledger_soon()
            for x in list(self.links.values()):
                try:
                    x.send({"type": "stake", "recs": took})
                except OSError:
                    pass

    def _stake_live_tick(self):
        """«stake:live» (task 4616, docs/REWARD.md §25): my stake statement is signed again every notary.RENEW_EPOCHS
        (2 h) so it stays fresh and keeps its weight; nothing happens in a network without the tag. Renewed in the first
        half of an epoch (every node holds the new statement well before the epoch's checkpoint digest), at once when it
        is about to go stale or already is (this device was away: the weight comes back from the next epoch on)."""
        led = self.ledger
        if not led or time.time() - getattr(self, "_stake_live_t", 0.0) < 30:
            return
        self._stake_live_t = time.time()
        try:
            if not led.renew_due():
                return
            age = led.stake_age()
            soon = age >= notarymod.LIVE_EPOCHS - 1
            if not soon and led.clock() % notarymod.EPOCH_S > notarymod.EPOCH_S / 2:
                return
            s = led.renew_stake()
        except Exception:   # noqa: BLE001 - slashed meanwhile, nothing staked: nothing to renew
            return
        self.save_ledger_soon()
        for x in list(self.links.values()):
            try:
                x.send({"type": "stake", "recs": [s]})
            except OSError:
                pass
        if age > notarymod.LIVE_EPOCHS:   # the usual renewal stays quiet; a stake that had gone stale is said once
            self.event("stake", f"Stake renewed: it did not count for {age * notarymod.EPOCH_S // 3600} h (this device was "
                                f"away); it counts again from the next epoch on", amount=s["amount"])

    def collect_cert(self, q, timeout=CERT_WAIT_S, namecert=None):
        """Collect the confirmers' votes for this receipt over the mesh and build the certificate (> 2/3 of the stake).
        Returns the certificate, or None when the weight was not reached in time (the payment then travels as an
        offline payment and the recipient keeps asking). Free control messages: vote_ask floods VOTE_TTL hops, votes come
        back along the return path."""
        if not self.ledger:
            return None
        com = self.ledger.committee()
        if not com.active:
            return None
        rid, com_q = receipt_id(q), balance.commitment(q)
        have = self.ledger.certs.get(rid)
        if have is not None:   # the slot is settled: this version got it, or another one did (then never this one)
            return have if notary.subject(have)[1] == com_q else None
        qid = random_bytes(8).hex()
        w = {"rid": rid, "commitment": com_q, "votes": {}, "ev": threading.Event(), "com": com}
        self.vote_waits[qid] = w
        try:
            if self.account.id in com.weights:
                mine = self._vote_receipt(q, namecert)
                if mine:
                    self._take_vote(w, mine)
            ask = {"type": "vote_ask", "qid": qid, "receipt": q, "ttl": VOTE_TTL}
            if namecert:
                ask["namecert"] = namecert
            for x in list(self.links.values()):
                try:
                    x.send(ask)
                except OSError:
                    pass
            if not w["ev"].is_set():
                w["ev"].wait(timeout)
            for e, votes in sorted(w["votes"].items(), key=lambda kv: -len(kv[1])):
                c = com if e == com.epoch else self.ledger.committee(e)
                cert = notary.make_cert(q, "receipt", list(votes.values()), c)
                if cert is not None:
                    self._cert_arrived(cert)
                    break
            have = self.ledger.certs.get(rid)
            return have if have is not None and notary.subject(have)[1] == com_q else None
        finally:
            self.vote_waits.pop(qid, None)

    def _vote_receipt(self, q, namecert=None):
        """My vote as a confirmer for a receipt. A name fee («namefee:<record id>») only with the certified reservation of
        exactly that record (mesh/names.py fee_vote_ok); after the vote the slot stays with that record here."""
        e = self.ledger.now_epoch()
        if not self.names.fee_vote_ok(q, namecert, e):
            return None
        v = self.ledger.vote_for(q, self.account)
        if v:
            self.save_ledger()   # the recorded version is on disk before the vote leaves (a cheap journal line, task ada7)
            if str(q.get("reference", "")).startswith(names.FEE_REF):
                self.names.fee_voted(q, namecert, e)
        return v

    def collect_name_cert(self, r, timeout=CERT_WAIT_S):
        """Collect the confirmers' votes for a name record (slot «nm:<name>:<prev>»), like collect_cert for a receipt:
        free control messages, the certified chain of the name travels along so a confirmer that missed it can check
        `prev`. Returns the bundle {record, cert} (kept and spread) or None."""
        if not self.ledger:
            return None
        com = self.ledger.committee()
        if not com.active:
            return None
        rid = names.rec_id(r)
        have = self.names.bundle(rid)
        if have is not None:
            return have
        qid = random_bytes(8).hex()
        w = {"rid": names.slot_of(r), "commitment": names.commitment(r), "votes": {}, "ev": threading.Event(), "com": com}
        self.vote_waits[qid] = w
        try:
            if self.account.id in com.weights:
                mine = self.names.vote_for(r, self.account, com, self.ledger.now_epoch())
                if mine:
                    self._take_vote(w, mine)
            ask = {"type": "vote_ask", "qid": qid, "name": r, "ttl": VOTE_TTL}
            if not names.is_commit(r):
                ask["chain"] = self.names._chain(r["name"])[-8:]
            if names.needs_commit(r):   # the reveal travels with its certified commit, so every confirmer can check the age
                ask["commit"] = self.names.commit_bundle(r.get("commit"))
            for x in list(self.links.values()):
                try:
                    x.send(ask)
                except OSError:
                    pass
            if not w["ev"].is_set() and self.links:
                w["ev"].wait(timeout)
            for e, votes in sorted(w["votes"].items(), key=lambda kv: -len(kv[1])):
                c = com if e == com.epoch else self.ledger.committee(e)
                cert = names.make_cert(r, list(votes.values()), c)
                if cert is not None:
                    b = {"record": r, "cert": cert}
                    if self.names.add_bundle(b):
                        self._spread_name_certs([b])
                    return self.names.bundle(rid)
            return None
        finally:
            self.vote_waits.pop(qid, None)

    def _spread_name_certs(self, bundles, except_id=None):
        for x in list(self.links.values()):
            if x.id != except_id and x.open:
                try:
                    x.send({"type": "name_certs", "list": bundles})
                except OSError:
                    pass

    def _name_certs_msg(self, l, header):
        new = [b for b in (header.get("list") or [])[:400] if self.names.add_bundle(b)]
        if new:
            self._spread_name_certs(new, except_id=l.id)

    def names_certify(self, r):
        """Make one of my records sure: (1) the confirmers certify the slot (a reservation, no money moves); (2) for a
        claim or renewal the fee is paid now, with the reference «namefee:<record id>», and certified like an online
        payment. Lost slot = no fee. Returns the stage: confirmed | fee | provisional | lost."""
        rid = names.rec_id(r)
        b = self.names.bundle(rid) or self.collect_name_cert(r)
        if b is None:
            p = next((x for x in self.names.pending(self.account.id) if x["rid"] == rid), None)
            return p["stage"] if p else "provisional"
        if names.needs_fee(b["record"]) and not self.names._fee_paid(b):
            q = b.get("fee")
            if not isinstance(q, dict):
                q = self.ledger.pay(names.FEE_TO, self.names.fee_due(r, b), reference=names.FEE_REF + rid)
                self.save_ledger()
                b = dict(b, fee=q)
                self.names.add_bundle(b)    # the fee waits with the reservation (retried until it is certified)
            fc = self.collect_cert(q, namecert={"record": b["record"], "cert": b["cert"]})
            if fc is None:
                return "fee"
            b = dict(b, fee=q, fee_cert=fc)
            if self.names.add_bundle(b):
                self._spread_name_certs([b])
            self._spread([q])
            self.event("name", f"{names.display(r['name'])} is confirmed: {units.fmt(q['amount'])} BYTE fee into the next round's reward, "
                               f"certificate of {len(b['cert']['votes'])} confirmer(s)")
        else:
            self.event("name", f"{names.display(r['name'])}: {r['op']} confirmed by {len(b['cert']['votes'])} confirmer(s)")
        return "confirmed"

    def _names_certify_tick(self):
        """Online tick: my provisional records (made offline, or while the confirmers were out of reach) get their
        certificates in chain order; a lost one is said once, nothing was paid for it."""
        if self._names_certifying or not self.ledger or not self.ledger.committee_active():
            return
        self._names_certifying = True
        try:
            said = self.__dict__.setdefault("_names_lost_said", set())
            self.names.prune_commits(self.ledger.now_epoch())
            for p in self.names.pending(self.account.id)[:6]:
                if p["stage"] == "reserved":   # my commit: certify it, then reveal the name in a later epoch
                    self._names_reveal(p["rid"])
                    continue
                if p["stage"] == "lost":
                    if p["rid"] not in said:
                        said.add(p["rid"])
                        self.event("name", f"{names.display(p['name'])}: another confirmed record came first; your "
                                           f"provisional {p['op']} lost, no fee was charged")
                    continue
                if p["record"]["prev"] != self.names.head(p["name"], certified_only=True):
                    continue      # waits for the record before it
                self.names_certify(p["record"])
        except Exception as e:   # noqa: BLE001
            self.event("error", f"name certificates: {e}")
        finally:
            self._names_certifying = False

    def _take_vote(self, w, v):
        """A vote for one of my open collections: counted when it is a committee vote for exactly this subject; a second,
        different vote of the same confirmer for the same slot is a proof against it (slashed everywhere)."""
        if not notary.well_formed_vote(v, self.ledger.network) or v.get("rid") != w["rid"]:
            return
        cache = self.vote_cache.setdefault(w["rid"], {})
        old = cache.get(v["notary"])
        if old is not None and old["epoch"] == v["epoch"] and old["commitment"] != v["commitment"]:
            p = notary.equivocation(old, v, self.ledger.network)
            if p and self.ledger.take_slash(p):
                self.save_ledger_soon()
                self._spread_slashes([p])
                self.event("fraud", f"Confirmer {v['notary'][:8]}… voted for two versions of one payment: stake slashed", notary=v["notary"])
            return
        cache.setdefault(v["notary"], v)
        if len(self.vote_cache) > 4096:
            for k in list(self.vote_cache)[:len(self.vote_cache) - 4096]:
                del self.vote_cache[k]
        if v["commitment"] != w["commitment"]:
            return   # a vote for another version of the slot: it never counts for mine
        e = v["epoch"]
        other = self.ledger.cp_committee if str(w["rid"]).startswith(notary.CP_PREFIX) else self.ledger.committee
        com = w["com"] if e == w["com"].epoch else (other(e) if abs(e - w["com"].epoch) <= 1 else None)
        if com is None or not notary.check_vote(v, com, w["rid"], w["commitment"]):
            return
        votes = w["votes"].setdefault(e, {})
        votes[v["notary"]] = v
        if com.weight(votes) >= com.threshold:
            w["ev"].set()
        if com.weight(votes) >= com.total and "full" in w:
            w["full"].set()

    def _vote_ask(self, l, header):
        qid = header.get("qid")
        if not isinstance(qid, str) or qid in self.vote_seen:
            return
        now_t = time.time()
        # forget requests older than ASK_SEEN_S, oldest first (the dict keeps arrival order). No count limit: before task
        # ada7 the node stopped answering and forwarding every request once 20000 were younger than 120 s, so at
        # 200 payments/s the whole lab stood still for 50 s after about a minute (measured 15.12.2026)
        while True:
            try:
                k = next(iter(self.vote_seen))
                if now_t - self.vote_seen[k][0] <= ASK_SEEN_S:
                    break
                del self.vote_seen[k]
            except (StopIteration, KeyError, RuntimeError):   # emptied or changed by another reader thread
                break
        self.vote_seen[qid] = (now_t, l)
        if self.ledger:
            v = None
            q, cp, nr = header.get("receipt"), header.get("cp"), header.get("name")
            if isinstance(q, dict) and self.ledger.is_notary():
                self._vote_pool.submit(self._vote_reply, l, qid, q, header.get("namecert"))
            elif isinstance(nr, dict) and self.ledger.is_notary():
                for b in (header.get("chain") or [])[:names.MAX_RECS_PER_NAME]:   # the certified chain the asker knows
                    if self.names.add_bundle(b):
                        self._spread_name_certs([b], except_id=l.id)
                if isinstance(header.get("commit"), dict) and self.names.add_bundle(header["commit"]):   # the reveal's commit
                    self._spread_name_certs([header["commit"]], except_id=l.id)
                v = self.names.vote_for(nr, self.account, self.ledger.committee(), self.ledger.now_epoch())
            elif type(cp) is int and self.account.id in self.ledger.cp_committee(cp).weights:   # a staker or a remembered chip place (task fed9)
                v = self.ledger.vote_checkpoint(self.account, cp)
                if v:
                    self.save_ledger_soon()
            elif type(header.get("rc")) is int:   # a round's inputs (mesh/rounds.py, audit K4): my vote as a confirmer of its epoch
                s = header["rc"]
                have = self.rounds.certs.get(s)
                if have is not None:   # the asker still waits for a certificate I hold (a dropped forward): hand it over
                    try:
                        l.send({"type": "round", "cert": have})
                    except OSError:
                        pass
                elif isinstance(header.get("body"), dict) and self.rounds.place_of(self.account.id):
                    # as a chip place of the round (the stakers certify no round since task 0242): vote_for checks the rest
                    for st in (header.get("stakes") or [])[:512]:   # the stake statements of the body's stakers
                        if isinstance(st, dict) and self.ledger.take_stake(st):
                            self.save_ledger_soon()
                    # step 1 (my prevote) or step 2 (my binding vote, with the polka) on the proposer's body in its slot
                    # (mesh/rounds.py, task gp7); an ask of the one-step form (0.99 and older) gets nothing
                    v = self.rounds.answer(s, header)
            if v:
                try:
                    l.send({"type": "vote", "qid": qid, "vote": v})
                except OSError:
                    pass
            if type(header.get("rc")) is int:
                # a certificate my own vote completed (the proposer's vote + mine = the threshold, task dc24 A): to every
                # link, the asker too (an honest proposer that is merely slow takes it like anybody)
                for cert in self.rounds.drain_certs():
                    self.save_ledger()
                    for x in list(self.links.values()):
                        try:
                            x.send({"type": "round", "cert": cert})
                        except OSError:
                            pass
        ttl = header.get("ttl", 0)
        if type(ttl) is int and ttl > 1:
            fwd = {k: header[k] for k in ("qid", "receipt", "cp", "name", "chain", "namecert", "commit", "rc", "body", "pv",
                                          "reveals", "tickets", "stakes", "slot", "polka", "unlock", "attest", "tpm", "fees") if k in header}
            fwd.update(type="vote_ask", ttl=ttl - 1)
            if len(canonical(fwd)) > VOTE_ASK_MAX_BYTES:   # answered above if it was for me; not carried on (task dc24)
                return
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send(fwd)
                    except OSError:
                        pass

    def _vote_reply(self, l, qid, q, namecert):
        try:
            v = self._vote_receipt(q, namecert)
            if v:
                l.send({"type": "vote", "qid": qid, "vote": v})
        except Exception:   # noqa: BLE001  (a closed link, a malformed receipt: no vote, like before)
            pass

    def _vote(self, l, header):
        qid, v = header.get("qid"), header.get("vote")
        if not isinstance(qid, str) or not isinstance(v, dict):
            return
        w = self.vote_waits.get(qid)
        if w is not None:   # my own collection
            self._take_vote(w, v)
            return
        back = self.vote_seen.get(qid)
        if back and back[1].open and back[1] is not l:
            try:
                back[1].send({"type": "vote", "qid": qid, "vote": v})
            except OSError:
                pass

    def _cert_msg(self, l, header):
        for c in (header.get("list") or [])[:balance.LIST_MAX]:
            self._cert_arrived(c, from_id=l.id)

    def _cert_arrived(self, cert, from_id=None) -> bool:
        """A certificate (my own collection or gossip): kept in the ledger, spread, and the payment it settles is secure:
        the recipient's balance grows and the payer's record flips to secure."""
        if not self.ledger or not isinstance(cert, dict) or not isinstance(cert.get("receipt"), dict):
            return False
        q = cert["receipt"]
        try:
            rid = receipt_id(q)
        except (KeyError, TypeError):
            return False
        was_final = rid in self.ledger.final_ids
        taken = self.ledger.take_cert(cert)
        self._spread_new_slashes()
        if not taken:
            return False
        self.save_ledger_soon()
        self.rounds.note_heard([q])   # a wage ticket that came with its certificate: heard now (audit K1)
        self._spread_certs(except_id=from_id)
        mine = self.account.id in (q.get("to"), q.get("from"))
        info = (self.ledger.cert_info(rid) or {}) if mine else {}   # only for my own payments (a relay passes thousands)
        if q.get("to") == self.account.id and not was_final:
            fee = explorermod.relay_ref(q.get("reference"))   # a relay settlement: shown as «earned» when the invoice was paid,
            note = explorermod.note_of(q.get("reference"))    # its certificate is no new money (History showed it as a payment)
            who = self.account_name(q["from"])
            with self.lock:
                self.counters["payments_in"] += q["amount"]
            self.event("relay_secure" if fee else "received",
                       f"{'Relay fee' if fee else 'Payment'} of {units.fmt(q['amount'])} from {who} is secure: "
                       f"certificate of {info.get('votes', 0)} confirmer{'s' if info.get('votes', 0) != 1 else ''} "
                       f"({round(100 * info.get('share', 0))} % of the stake)" + (f" · «{note}»" if note else ""),
                       amount=q["amount"], state=balance.SECURE, rid=rid, account=q["from"], cert=info.get("votes", 0),
                       from_name=who, **({"ref": "relay"} if fee else {}), **({"note": note} if note else {}))
            self._send_pay_ok([q])
        if q.get("from") == self.account.id:
            self._pay_certified(rid, info)
        return True

    def _pay_certified(self, rid, info):
        p = self.pay_out.get(rid)
        if not p:
            return
        p["cert"] = info.get("votes", 0)
        if p.get("state") != balance.SECURE:
            p["state"] = balance.SECURE
            p["confirmed_t"] = time.time()
            self.event("sent", f"Payment {units.fmt(p['amount'])} to {p.get('to', '?')} is secure now: certificate of "
                               f"{info.get('votes', 0)} confirmers", amount=p["amount"], state=balance.SECURE, rid=rid)
        self.save_payments()

    def _first_checkpoint_trusted(self, dev) -> bool:
        """May the checkpoint `dev` sends become my first one WITHOUT the committee check (weak subjectivity,
        docs/NOTARY.md)? Only while I hold none, and only from an OWN device (the owner's other device is where a new
        device's state comes from). Everybody else, contacts included, checks every checkpoint against the committee it
        derives itself; a node without an own device at hand mints the history from its neighbours' archives instead
        (`checkpoint_ask` with since/have, task 909d) and so needs no trust. Before 0.98 the test was «nothing but the
        genesis in the list»: phone A (fresh install, 22.12.2026, task 5874) had derived six round rewards of other
        accounts before the PC's checkpoint arrived, so it was «not brand-new», its committee (built from the little it
        had) never matched the PC's, and neither the PC's checkpoints nor its certificates ever passed there.
        Until 0.129 a CONTACT was trusted too while nothing secure of mine was in the list: a checkpoint body carries the
        STAKE statements, so the committee itself came from the contact; a merchant whose QR a new user scanned could
        hand the fresh node a committee of himself and «secure» payments for ever (security audit 6373, C3; task 3812)."""
        if dev in self._pinned_checkpoint_peers():
            return True
        if not self.ledger or self.ledger.checkpoint is not None:
            return False
        return dev in self.own.members()

    def _pinned_checkpoint_peers(self) -> set:
        """Config `trusted_checkpoint_peers` (task c95d, 30.12.2026): node ids whose checkpoint this node takes WITHOUT the
        committee check, also when it holds a checkpoint already (only a newer one is ever adopted, `adopt_checkpoint`).
        The owner's own choice on his own device (his entry-point server): the weak subjectivity of a first checkpoint,
        for a node whose checkpoint the network's majority contradicts. Why: on 30.12.2026 the PC and the laptop held a
        checkpoint (epoch 2997626) that lacked the money of two rounds the others had, the majority's newer one (2997633)
        passed the stake test but not two thirds of the remembered chip places (a phone of another view among them), and
        no round was certified for 13 hours. Nothing is pinned by default; no account, key or address is special in the
        protocol, every node can pin whom it wants."""
        raw = (getattr(self, "cfg", None) or {}).get("trusted_checkpoint_peers")
        return {x for x in raw if isinstance(x, str)} if isinstance(raw, list) else set()

    def _checkpoint_msg(self, l, header):
        cert = header.get("cert")
        if not self.ledger or not isinstance(cert, dict):
            return
        trusted = self._first_checkpoint_trusted(l.id)
        if self.ledger.adopt_checkpoint(cert, trusted=trusted):
            self.save_ledger()
            cp = cert["checkpoint"]
            self.event("checkpoint", f"Checkpoint of epoch {cp['epoch']} adopted from {l.peer['name']}: {len(cp['accounts'])} accounts, "
                                     f"{len(self.ledger.redeemed)} receipts kept, older ones deleted"
                                     + (" (my first checkpoint, taken on trust from this device)" if trusted else ""), epoch=cp["epoch"])
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "checkpoint", "cert": cert})
                    except OSError:
                        pass
            if trusted:   # not in this link's reader: certificates are collected with a wait
                threading.Thread(target=self._after_first_checkpoint, daemon=True).start()

    def _after_first_checkpoint(self):
        """Right after the first checkpoint (task 5874): stake statements that waited for their money are covered by the
        base now, waiting payments whose history the base completes are accepted, and the confirmers are asked for the
        certificates of the rest, instead of leaving all that to the next online tick."""
        try:
            took = self.ledger.retry_stakes()
            if took:
                self.save_ledger_soon()
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "stake", "recs": took})
                    except OSError:
                        pass
            self._waiting_accepted(self.ledger.check_waiting(self.online))
            self._ask_certs_for_waiting()
        except Exception as e:   # noqa: BLE001
            self.event("error", f"after the first checkpoint: {e}")

    def _ask_checkpoint(self):
        """No checkpoint here yet: ask the neighbours for theirs (free control message, once per CP_ASK_S). A neighbour
        sends its checkpoint on connect and whenever it adopts a new one; this covers the moments in between, e.g. when
        this device was not yet in the neighbour's device group when the link opened (task 5874)."""
        if not self.ledger or self.ledger.checkpoint is not None or not self.links:
            return
        now = time.time()
        if now - self.__dict__.get("_cp_asked", 0) < CP_ASK_S:
            return
        self._cp_asked = now
        # and the certified history from round 0 (task 909d): rule receipts never travel and a neighbour hands a new link
        # only the certificates after its own checkpoint, so a node that is nobody's own device and nobody's contact
        # could never cover the stakers' stakes and never passed a checkpoint's committee check (the Notebook, 22.12.2026).
        # Now it mints every round from the archive of its neighbours like Bitcoin's initial block download, and the
        # next checkpoint passes the check it derives itself: no trust in anybody (mesh/rounds.py wanted/archived)
        since, have = self.rounds.wanted() if getattr(self, "rounds", None) and self.rounds.on else (None, [])
        ask = {"type": "checkpoint_ask"} if since is None else {"type": "checkpoint_ask", "since": since, "have": have}
        for x in list(self.links.values()):
            try:
                x.send(ask)
            except OSError:
                pass

    def _checkpoint_round(self):
        """Once per epoch (as a confirmer, CP_GRACE_S into the epoch): collect the committee's votes on the checkpoint of
        this epoch; with more than 2/3 on my digest the checkpoint is adopted here and spread."""
        if not self.ledger:
            return
        e = self.ledger.now_epoch()
        if self._cp_epoch == e or self.ledger.clock() - e * notary.EPOCH_S < CP_GRACE_S:
            return
        com = self.ledger.cp_committee(e)   # stakers and the remembered chip places (task fed9)
        if not com.active or self.account.id not in com.weights:
            return
        self._cp_epoch = e
        if getattr(com, "lone", False):   # task 0242: fewer than two chip places known here: no checkpoint from an island
            self.event("checkpoint", f"No checkpoint for epoch {e} from here: {com.places_total} chip place(s) known, fewer than "
                                     f"{notary.MIN_PLACES}; waiting for a link to the network", epoch=e, how="lone")
            return
        self._signal_rules(e)
        if self.ledger.checkpoint and self.ledger.checkpoint["checkpoint"]["epoch"] >= e:
            return
        mine = self.ledger.vote_checkpoint(self.account, e)
        if mine is None:
            return
        body = self.ledger.voted_body(e)   # the body of my vote (maybe given earlier on another confirmer's ask)
        qid = random_bytes(8).hex()
        w = {"rid": notary.cp_rid(e), "commitment": mine["commitment"], "votes": {}, "ev": threading.Event(), "com": com}
        self.vote_waits[qid] = w
        try:
            self._take_vote(w, mine)
            for x in list(self.links.values()):
                try:
                    x.send({"type": "vote_ask", "qid": qid, "cp": e, "ttl": VOTE_TTL})
                except OSError:
                    pass
            if not w["ev"].is_set():
                w["ev"].wait(CERT_WAIT_S * 2)
            cert = notary.make_cert(body, "checkpoint", list(w["votes"].get(e, {}).values()), com)
        finally:
            self.vote_waits.pop(qid, None)
        if cert is None:
            self.event("checkpoint", f"No checkpoint for epoch {e}: the confirmers do not agree on one state yet "
                                     f"({com.weight(w['votes'].get(e, {}))} of {com.total} on mine)", epoch=e)
            return
        if self.ledger.adopt_checkpoint(cert):
            self.save_ledger()
            self.event("checkpoint", f"Checkpoint of epoch {e} certified by {len(cert['votes'])} confirmers: "
                                     f"{len(cert['checkpoint']['accounts'])} accounts, {len(self.ledger.redeemed)} receipts kept, older ones deleted",
                       epoch=e)
            for x in list(self.links.values()):
                try:
                    x.send({"type": "checkpoint", "cert": cert})
                except OSError:
                    pass

    # ---------- round certificates: the confirmers fix the inputs of every round (mesh/rounds.py, audit K4, task e6fa) ----------
    def _round_msg(self, l, header):
        cert = header.get("cert")
        if not self.ledger or not isinstance(cert, dict):
            return
        # passed on ONCE whether or not it can be checked here (task da90: a node of another view was a black hole for
        # the certificates of generalprobe 4); minted here only when it checks, else it waits in rounds.pending
        try:
            if self.rounds.take_round_cert(cert):
                self.save_ledger()
                if header.get("hist") and self.ledger.checkpoint is None:
                    self._cp_asked = 0   # a page of the history arrived: ask for the next one with the next tick (task 4357)
        except Exception as e:   # noqa: BLE001 - an odd certificate is logged and still passed on (others may check it)
            self.event("error", f"round certificate: {e}")
        if (type(cert.get("round")) is int and cert["round"] <= self.rounds.now() + 1   # (security audit 6373: no relay of junk)
                and self.rounds.first_sight(cert) and not header.get("hist")):   # history I asked for (task 909d) is mine alone
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "round", "cert": cert})
                    except OSError:
                        pass

    def _round_round(self):
        """For every open round (settled here, waiting for the chip places): as the PROPOSER of my slot in the current lap
        (mesh/rounds.py `propose`: drawn time per place, a new lap every round) ask the places in TWO STEPS (task gp7):
        (1) for PREVOTES on my body («I can verify it», not binding); (2) with prevotes of at least two thirds of the
        places (the polka) for their binding VOTES, polka attached, after my own; the certificate is minted here and
        spread. The request carries my body, the commitments and reveals of its revealers, its tickets and stake
        statements, so a place that merely missed a message can verify the body before it answers. Not in my slot:
        only ask the neighbours for a certificate they may hold. Asked again every quarter round while the round stays
        open. Which rounds and how often: `Rounds.to_ask` (newest first, task 9c9d)."""
        if not self.ledger or not getattr(self, "rounds", None):
            return
        R = self.rounds
        for s, slot in R.to_ask():   # newest first, at most ASK_MAX, stuck rounds once per round (task 9c9d: the four oldest
            R.asked[s] = time.time()  # open rounds, refused for good by the other place, blocked 100 rounds behind them)
            if slot is not None:
                R.asked_slot[s] = slot
            lock = R.lock_of(s)
            if lock and isinstance(lock.get("pv"), dict) and isinstance(lock.get("body"), dict) and isinstance(lock.get("polka"), list):
                # task dc24 (A): I gave my binding vote in `lock.slot` and no certificate came (the proposer withheld it,
                # or its forward was dropped). The votes exist: ask again IN THAT SLOT with the proposer's own vote and
                # polka, the other locked places return their stored votes (rounds.vote_for: «have» of the same
                # digest), and whoever holds votes of the threshold assembles the certificate (rounds._certify_now).
                lbody, lslot = lock["body"], lock["slot"]
                lcom = R.round_committee(s, lbody)
                mine = (R.votes.get(s) or {}).get("vote", {}).get(lslot)
                if lcom.active:
                    ltickets = [self.ledger.redeemed[f"{t[0]}:{t[1]}"] for t in lbody.get("tickets", ())
                                if f"{t[0]}:{t[1]}" in self.ledger.redeemed]
                    lstakes = [recs[-1] for a, recs in sorted(self.ledger.stakes.items()) if a in (lbody.get("stakes") or {}) and recs]
                    ask = dict({"type": "vote_ask", "rc": s, "body": lbody, "slot": lslot, "pv": lock["pv"], "polka": lock["polka"],
                                "reveals": R.evidence(s, lbody)[:1024], "tickets": ltickets[:512], "stakes": lstakes[:512],
                                "ttl": VOTE_TTL}, **R.ask_records(s, lbody))
                    votes = self._round_collect(ask, notary.round_rid(s, lslot), lock["digest"], lcom, R.epoch(s),
                                                [v for v in (lock["pv"], mine) if isinstance(v, dict)])
                    cert = R._certify_now(s, lslot, lbody, votes)
                    for c in R.drain_certs():   # the one just made, or one my vote completed meanwhile
                        self.save_ledger()
                        for x in list(self.links.values()):
                            try:
                                x.send({"type": "round", "cert": c})
                            except OSError:
                                pass
                    if cert is not None or s in R.certs:
                        continue
            prop = R.propose(s)   # my body (or the one I am locked on) and my prevote, in my slot; None outside my slot
            if prop is None:      # not my slot: ask the neighbours for the certificate they may hold, nothing else
                qid = random_bytes(8).hex()
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "vote_ask", "qid": qid, "rc": s, "ttl": 1})
                    except OSError:
                        pass
                continue
            body, slot = prop["body"], prop["slot"]
            e = R.epoch(s)
            com = R.round_committee(s, body)   # its chip places, one chip = one vote (task da90)
            if not com.active:
                continue
            who = "places" if isinstance(com, roundsmod.PlaceCommittee) else "of the stake"
            tickets = [self.ledger.redeemed[f"{t[0]}:{t[1]}"] for t in body.get("tickets", ())
                       if f"{t[0]}:{t[1]}" in self.ledger.redeemed]
            stakes = [recs[-1] for a, recs in sorted(self.ledger.stakes.items()) if a in (body.get("stakes") or {}) and recs]
            # the ask carries what a place may lack by gossip: attestation records, TPM bindings, fee bundles (task dc24, C)
            ask = dict({"type": "vote_ask", "rc": s, "body": body, "slot": slot, "reveals": R.evidence(s, body)[:1024],
                        "tickets": tickets[:512], "stakes": stakes[:512], "ttl": VOTE_TTL}, **R.ask_records(s, body))
            pre = self._round_collect(dict(ask, pv=prop["pv"], unlock=prop["unlock"]), notary.round_pre_rid(s, slot),
                                      R.digest(body), com, e, [prop["pv"]])
            polka = R.polka(s, slot, body, pre, com)
            if polka is None:
                self.event("round", f"Round {s}: no certificate yet, {com.weight(v['notary'] for v in pre)} of {com.total} "
                                    f"{who} can verify my inputs (lap {R.lap(s)}, {R.proposer_slot(s)} proposer(s) so far)",
                           round=s, how="open")
                continue
            mine = R.commit(s, slot, body, polka)
            if mine is None:
                continue
            votes = self._round_collect(dict(ask, pv=mine, polka=polka), notary.round_rid(s, slot), R.digest(body), com, e, [mine])
            cert = R.certificate(s, slot, body, votes)
            if cert is None:
                self.event("round", f"Round {s}: no certificate yet, {com.weight(v['notary'] for v in votes)} of {com.total} "
                                    f"{who} signed my inputs (lap {R.lap(s)})", round=s, how="open")
                continue
            cert = R.seal(cert)   # with the reveals and attestations a node of another view needs to check it
            if R.take_round_cert(cert) and R.first_sight(cert):
                self.save_ledger()
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "round", "cert": cert})
                    except OSError:
                        pass

    def _round_collect(self, ask, rid, commitment, com, e, have) -> list:
        """One step of _round_round: send `ask` to every link and collect the signed answers (prevotes or votes) for
        `rid`/`commitment` until the committee's threshold is reached or the wait is over. Returns what came (with mine)."""
        qid = random_bytes(8).hex()
        w = {"rid": rid, "commitment": commitment, "votes": {}, "ev": threading.Event(), "full": threading.Event(), "com": com}
        self.vote_waits[qid] = w
        try:
            for v in have:
                self._take_vote(w, v)
            ask = dict(ask, qid=qid)
            for x in list(self.links.values()):
                try:
                    x.send(ask)
                except OSError:
                    pass
            if not w["ev"].is_set():
                w["ev"].wait(CERT_WAIT_S * 2)
            # a moment more for the rest once the threshold is in: a place whose view counts one place more than mine
            # (it saw a reveal I missed) needs one vote more than my threshold to accept the certificate (task gp7)
            if w["ev"].is_set() and com.weight(w["votes"].get(e, {})) < com.total:
                w["full"].wait(ROUND_GRACE_S)
            return list(w["votes"].get(e, {}).values())
        finally:
            self.vote_waits.pop(qid, None)

    # ---------- rule changes: switched on by the confirmers' stake, nobody has a veto (docs/UPDATE-OPEN.md section 6) ----------
    def _rules_path(self):
        return os.path.join(self.data_dir, "rules.json")

    def rules_active(self) -> dict:
        """{rule: first epoch it applies} on THIS device: only rules its version carries (versions.KNOWN_RULES)."""
        if "_rules_on" not in self.__dict__:
            try:
                with open(self._rules_path(), encoding="utf-8") as f:
                    self._rules_on = {k: int(v) for k, v in json.load(f).items() if k in versions.KNOWN_RULES}
            except (OSError, ValueError, AttributeError):
                self._rules_on = {}
        return self._rules_on

    def _signal_rules(self, e):
        """As a confirmer of epoch e: «my version carries these rules and I am ready to apply them», once per epoch, with
        the checkpoint round (free control message). Nothing is sent while this version carries no rule."""
        if not versions.KNOWN_RULES:
            return
        self._take_signal(versions.sign_signal(self.account, self.ledger.network, e, versions.KNOWN_RULES))

    def _take_signal(self, sig, source=None):
        """A confirmer's signal: counted with the committee of its epoch (stake, never heads), spread once. A rule this
        version carries is active from the next epoch when confirmers with more than 2/3 of the stake signalled it."""
        if not self.ledger or not isinstance(sig, dict) or type(sig.get("epoch")) is not int:
            return
        com = self.ledger.committee(sig["epoch"])
        if not versions.check_signal(sig, com):
            return
        got = self.__dict__.setdefault("_rule_signals", {}).setdefault(sig["epoch"], {})
        if got.get(sig["notary"], {}).get("sig") == sig["sig"]:
            return
        got[sig["notary"]] = sig
        for old in [x for x in self._rule_signals if x < sig["epoch"] - 1]:
            del self._rule_signals[old]
        before = dict(self.rules_active())
        self._rules_on = versions.active_rules(before, list(got.values()), com, known=versions.KNOWN_RULES)
        if self._rules_on != before:
            with open(self._rules_path(), "w", encoding="utf-8") as f:
                json.dump(self._rules_on, f)
            self.ledger.rules_on = dict(self._rules_on)   # the ledger applies it from its first epoch (balance.LATER_RULES)
            new = sorted(set(self._rules_on) - set(before))
            self.event("rules", f"Rule {', '.join(new)} switched on by confirmers with more than 2/3 of the stake, "
                                f"from epoch {sig['epoch'] + 1}")
        for x in list(self.links.values()):
            if x is not source and x.open:
                try:
                    x.send({"type": "rule_signal", "s": sig})
                except OSError:
                    pass

    def _ask_certs_for_waiting(self, limit=8):
        """Offline payments to me that still lack a certificate: ask the confirmers (the payer may have been cut off).
        Also for payers with a TPM purse (task 5874; before, they were skipped): their receipt waits while part of the
        history cannot be absorbed here (a fresh node knows nothing of where the purse's money came from, phone A
        22.12.2026). A certificate of more than 2/3 of the stake is the check `accept` already honours first for every
        payer (cert_ok), so asking admits nothing the rule did not admit before: the confirmers vote only on a receipt
        whose proof holds and whose payer they see covered, a second receipt of the same number is another version of
        the slot that no honest confirmer signs, and the TPM gives each number once."""
        if not self.ledger or not self.ledger.committee_active():
            return
        asked = 0
        for q in list(self.ledger.waiting)[-limit:]:
            if receipt_id(q) in self.ledger.certs:
                continue
            if self.collect_cert(q, timeout=2.0) is not None:
                asked += 1
        # and the ones gossip listed without a check (heard before the committee existed, or the payer was cut off):
        # without this they stayed offline payments for good (task 27a7); the certificate makes them secure (_cert_arrived)
        for q in self.ledger.unchecked_to_me(limit):
            if self.collect_cert(q, timeout=2.0) is not None:
                asked += 1
        if asked:
            self._waiting_accepted(self.ledger.check_waiting(self.online))

    def _note_uncovered(self):
        """Once per receipt: a waiting payment whose payer this device's list (base + receipts) does not cover
        (Ledger.pending_in «uncovered», 0.99, task 5874). It stays in the slot; the owner decides what to do about the
        payer (relaying for it goes on unchanged, that is the owner's question)."""
        if not self.ledger:
            return
        said = self.__dict__.setdefault("_uncovered_said", set())
        for x in self.ledger.pending_in():
            if x["why"] != "uncovered" or x["id"] in said:
                continue
            said.add(x["id"])
            if len(said) > 4096:
                said.clear()
            self.event("pending", f"Offline payment from {str(x['from'])[:8]}… cannot be confirmed: the payer is not covered in "
                                  f"the list this device holds ({units.fmt(x['amount'])})",
                       amount=x["amount"], state=balance.OFFLINE, rid=x["id"], account=x["from"], why="uncovered")

    def _pending_named(self, items) -> list:
        """Offline payments to me with the payer's name as this device knows it (task a256: «from BYTE-HeathD3, out of
        reach since …» instead of a bare account) and whether that device is linked right now."""
        for x in items:
            try:
                x["from_name"] = self.account_name(x["from"])
                x["from_linked"] = any(l.peer.get("account") == x["from"] for l in list(self.links.values()))
            except Exception:   # noqa: BLE001 - a name is a comfort, never a failure of the status
                pass
        return items

    def confirmers_state(self) -> dict:
        """For the app: the committee of this epoch (anonymous: weights only), my stake and the checkpoint."""
        if not self.ledger:
            return {"active": False}
        st = self.ledger.stake_state()
        st["members"] = [{"share": balance.share_of(w, st["committee"]["total"]), "me": a == self.account.id}   # four significant digits (task 3527)
                         for a, w in sorted(self.ledger.committee().weights.items(), key=lambda kv: -kv[1])[:50]] if st["committee"]["total"] else []
        # neighbours that park my statement (stake_ack, task a256): live links only, by the name this device uses
        live = {k: v for k, v in self.stake_parked_by.items() if k in self.links}
        self.stake_parked_by = live
        st["not_counted_by"] = sorted({self.name_of(k) for k in live})[:20]
        st["neighbours"] = len(self.links)
        return st

    def _ask_vouch(self):
        """After a receipt without a chip was accepted: «do you hold the same version?» to every neighbour."""
        if not self.ledger:
            return
        items = self.ledger.vouch_items()
        if not items:
            return
        for x in list(self.links.values()):
            try:
                x.send({"type": "vouch_ask", "items": items})
            except OSError:
                pass

    def _vouch_ask(self, l, header):
        if not self.ledger:
            return
        for it in (header.get("items") or [])[:witness.ITEMS_MAX]:   # the recipient asks about MY receipt = it holds it as secure
            if isinstance(it, list) and it and isinstance(it[0], str):
                self._pay_confirmed(it[0], l.id, "the recipient (countersignature request)")
        answers = witness.sign_answers(self.signing_key, self.ledger.network, self.ledger.answer_vouch(header.get("items") or []))
        if answers:
            l.send({"type": "vouch_reply", "answers": answers})

    def _vouch_reply(self, l, header):
        if not self.ledger:
            return
        new_proof = False
        for a in (header.get("answers") or [])[:witness.ITEMS_MAX]:
            if not witness.check_answer(a, self.ledger.network, l.id):
                continue
            if a["s"] == "same":
                self.ledger.add_vouch(a["id"], l.id, a)
            elif a["s"] == "conflict" and self.ledger.conflict_with(a.get("other")) is not None:
                new_proof = True
                self.event("fraud", f"{l.peer['name']} holds another version of receipt {a['id'][:8]}…: fraud proof made, "
                                    "the payer is blocked here and everywhere the proof arrives")
        if new_proof:
            self.save_ledger()
            self._spread_proofs()

    def _choose_genesis(self):
        """(genesis, explicit): data_dir/genesis.json if a lab or developer set one, else the bundled block of the network
        in the config (mesh/network.py: main network by default, test network only with "network": "testnet"). Files of
        another network in data_dir move to data_dir/networks/<name>-<time>/ first (nothing is deleted)."""
        p = os.path.join(self.data_dir, "genesis.json")
        explicit = os.path.exists(p)
        if explicit:
            with open(p) as f:
                g = json.load(f)
        else:
            g = netmod.bundled(netmod.kind(self.cfg))
        if g:
            moved = netmod.separate(self.data_dir, g, explicit_genesis=explicit)
            if moved:
                self._moved_network = moved
        return g, explicit

    def _load_ledger(self):
        genesis = self.genesis
        if not genesis:
            return
        state = balance.load_state(self.data_dir)
        if isinstance(state, dict) and isinstance(state.get("counters"), dict):
            self.counters.update(state.pop("counters"))   # newer than counters.json: from the journal
        chip = tpmchip.HelperChip() if sys.platform == "win32" else None   # used only if this account is bound (roots)
        # bundled bindings + the stamped ones taken by gossip (task 96c3): their TPM receipts must count from the start
        self.ledger = Ledger(genesis, self.account, state, chip=chip,
                             bindings=tpmchip.with_store(genesis["network"], self.data_dir))
        self.ledger.rules_on = dict(self.rules_active())   # after the replay of my state: history is never re-judged
        self._restore_gate_apply()

    def _restore_gate_apply(self):
        """After a restore from the words (mesh/words.restore left RESTORE_SYNC): close the ledger's sync gate until the
        first neighbour's records and pages are here. A marker of another account (restored again since) is dropped."""
        path = os.path.join(self.data_dir, RESTORE_SYNC)
        try:
            with open(path, encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            return
        if not isinstance(m, dict) or m.get("account") != self.account.id:
            try:
                os.remove(path)
            except OSError:
                pass
            return
        if self.ledger:
            self.ledger.sync_gate = RESTORE_GATE_TEXT

    def _restore_gate_check(self, l, head):
        """A neighbour's valid list head arrived. On a fresh link it comes after that neighbour's stake records and pages
        (_ledger_sync), but the beat sends heads too: the gate opens only when my list holds at least as many receipts as
        the neighbour's head counts and none of my own stake statements still waits for its money."""
        led = self.ledger
        if not led or not led.sync_gate or not isinstance(head, dict) or type(head.get("n")) is not int:
            return False
        if len(led.redeemed) < head["n"] or any(k[0] == self.account.id for k in list(led.stake_wait)):
            return False
        led.sync_gate = None
        try:
            os.remove(os.path.join(self.data_dir, RESTORE_SYNC))
        except OSError:
            pass
        self.event("account", f"Restored account in sync with {(l.peer or {}).get('name', 'a neighbour')}: "
                              f"{len(led.redeemed)} receipts, payments and staking are open")
        return True

    def save_ledger(self, full=False):
        """Make the ledger durable. Usually appends the changes since the last save to the journal (a few hundred bytes
        per receipt); a full snapshot only when the journal has grown larger than the snapshot, after a checkpoint, or on
        `full`. Before task ada7 every call rewrote the whole ledger: the recipient of the lab spent 303 s of 35 s (summed
        over its threads) in here and the network slowed from 8.5 to 0.5 payments/s as the ledger grew (15.12.2026).
        Group commit: callers that arrive while a save runs wait for the next one, which carries all their changes at
        once (py-spy 15.12.: the recipient's payment threads waited 346 s of 40 s summed for each other's saves)."""
        if not self.ledger:
            return
        self._commit(self._group, self._save_now, full)

    @staticmethod
    def _commit(g, write, full=False):
        """Group commit: returns once a `write` that started after this call has finished. Whoever finds no write running
        does one for everybody waiting; the others sleep until it is done (one write carries all their changes)."""
        with g["cond"]:
            g["want"] += 1
            mine = g["want"]
            g["full"] = g["full"] or full
            while g["done"] < mine:
                if g["busy"]:
                    g["cond"].wait()
                    continue
                g["busy"], target, f, g["full"] = True, g["want"], g["full"], False
                g["cond"].release()
                try:
                    write(f)
                finally:
                    g["cond"].acquire()
                    g["busy"], g["done"] = False, max(g["done"], target)
                    g["cond"].notify_all()

    def _save_now(self, full=False):
        with self._save_lock:
            j = self._journal
            c = json.dumps(self.counters)   # node statistics ride in the journal; counters.json with each snapshot
            ops, need_full = self.ledger.take_log()
            if full or need_full or j["gen"] is None:
                return self._write_snapshot()
            w = self.ledger.waiting
            wsig = (id(w), len(w))
            if ops or wsig != j["waiting"] or self.ledger.counter != j["counter"] or c != j["counters"]:
                ops.append(("t", self.ledger.counter, list(w) if wsig != j["waiting"] else None,
                            self.counters if c != j["counters"] else None))
                j["counters"] = c
                text = "".join(json.dumps(op, separators=(",", ":")) + "\n" for op in ops)
                if self._journal_f is None or self._journal_f.closed:   # one open handle (open/close per save cost
                    self._journal_f = open(self._journal_path(j["gen"]), "a")   # the recipient 13 s of 40 s)
                self._journal_f.write(text)
                self._journal_f.flush()
                me = getattr(getattr(self, "account", None), "id", None)   # test doubles have no account
                if me and any(op[0] == "q" and isinstance(op[1], dict) and op[1].get("from") == me for op in ops):
                    # an own receipt: after a power cut its counter number would be signed again and the honest key
                    # blocked for ever (double sign); gossip lines are not worth a sync (task dc24)
                    try:
                        os.fsync(self._journal_f.fileno())
                    except OSError:
                        pass
                j["bytes"] += len(text)
                j["waiting"], j["counter"] = wsig, self.ledger.counter
            if j["bytes"] > max(JOURNAL_MIN, j["snap"]) and not j["folding"]:
                self._fold()

    def _journal_path(self, gen):
        return os.path.join(self.data_dir, f"ledger-{gen}.journal")

    def _fold(self):
        """The journal has outgrown the snapshot: a new journal generation starts at once (header: the one before it), the
        new snapshot is written by a thread. Saves never wait for it (lab 15.12., task ada7: writing a snapshot of 25000
        certified receipts under the save lock held every payment for seconds). Until the snapshot is in place, a restart
        reads the old snapshot, its journal and then the new one (balance.load_state follows the chain)."""
        j = self._journal
        old, gen = j["gen"], random_bytes(8).hex()
        st = self.ledger.state()
        w = self.ledger.waiting
        st["journal"] = gen
        head = json.dumps({"gen": gen, "prev": old}) + "\n"
        if self._journal_f is not None:
            self._journal_f.close()
        self._journal_f = open(self._journal_path(gen), "w")
        self._journal_f.write(head)
        self._journal_f.flush()
        j.update(gen=gen, bytes=len(head), folding=True, waiting=(id(w), len(w)), counter=st["counter"])
        threading.Thread(target=self._fold_write, args=(st, old, gen, j["counters"]), daemon=True).start()

    def _fold_write(self, st, old, gen, counters):
        ok = False
        try:
            with self._snap_lock:
                data = json.dumps(st)
                ok = self._replace_snapshot(data)
                if ok and counters:
                    with open(os.path.join(self.data_dir, "counters.json"), "w") as f:
                        f.write(counters)
        except OSError:
            ok = False
        with self._save_lock:
            j = self._journal
            if ok:
                try:
                    os.remove(self._journal_path(old))   # everything in it is in the new snapshot
                except OSError:
                    pass
                if j["gen"] == gen:
                    j["snap"] = len(data)
            j["folding"] = False

    def _replace_snapshot(self, data) -> bool:
        tmp = os.path.join(self.data_dir, "ledger.json.tmp")
        with open(tmp, "w") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())   # security audit 6373: the journals are deleted right after; a power loss left an
            except OSError:            # empty ledger.json and nothing to replay (then a fresh counter 0 = double signature)
                pass
        for _ in range(20):   # Windows: briefly locked while a virus scanner reads the file
            try:
                os.replace(tmp, os.path.join(self.data_dir, "ledger.json"))
                return True
            except PermissionError:
                time.sleep(0.05)
        return False

    def _write_snapshot(self):
        """Synchronous snapshot (first save, a checkpoint rebuilt the list, `full`): ledger.json with a fresh journal
        generation, then the empty journal of that generation; older journal files go. A crash in between leaves the old
        journal chain, whose generations do not match the new snapshot: ignored (everything in it is in the snapshot)."""
        j = self._journal
        with self._snap_lock:   # a fold thread still writing finishes first (it would put an older snapshot back)
            gen = random_bytes(8).hex()
            st = self.ledger.state()
            w = self.ledger.waiting
            st["journal"] = gen
            c = json.dumps(self.counters)
            with open(os.path.join(self.data_dir, "counters.json"), "w") as f:
                f.write(c)
            j["counters"] = c
            data = json.dumps(st)
            if not self._replace_snapshot(data):
                return
            head = json.dumps({"gen": gen}) + "\n"
            if self._journal_f is not None:
                self._journal_f.close()
            self._journal_f = open(self._journal_path(gen), "w")
            self._journal_f.write(head)
            self._journal_f.flush()
            for f in os.listdir(self.data_dir):
                if (f.startswith("ledger-") and f.endswith(".journal") and f != f"ledger-{gen}.journal") or f == "ledger.journal":
                    try:
                        os.remove(os.path.join(self.data_dir, f))
                    except OSError:
                        pass
            j.update(gen=gen, bytes=len(head), snap=len(data), waiting=(id(w), len(w)), counter=st["counter"])

    def account_name(self, account) -> str:
        """The device behind an account as this node knows it (signed offers, remembered names), else the short hash.
        History rows named a received payment «from account 1509967e…» and the owner could not tell what it was (23.12.2026)."""
        try:
            n = self.explorer._names().get(account) if getattr(self, "explorer", None) else None
        except Exception:   # noqa: BLE001  (a name never breaks a payment)
            n = None
        return n or f"account {str(account)[:8]}…"

    def _note_measurement(self, m):
        """A timing measurement for /api/measurements; the list keeps the last MEASUREMENTS_MAX (it grew without bound and
        was trimmed only when a link opened, task dc24)."""
        with self.lock:
            self.measurements.append(m)
            del self.measurements[:-MEASUREMENTS_MAX]

    def event(self, type_, text, **kw):
        e = {"time": now(), "t": time.time(), "type": type_, "text": text, **kw}
        with self.lock:
            self._event_seq += 1
            e["seq"] = self._event_seq
            self.events.append(e)
            del self.events[:-200]
        with self._event_cond:   # a long poll on /api/events (core API) wakes up
            self._event_cond.notify_all()
        # events.jsonl and the log line are written by one writer thread (_event_writer), never by the caller (py-spy
        # 15.12., task ada7: the reader threads of the lab relay spent half their time in here, waiting for the file
        # open/close and for the flushed print of other threads; every payment writes several events)
        self._event_out.append((json.dumps(e, ensure_ascii=False), f"[{self.name} {e['time']}] {type_}: {text}"))
        self._event_wake.set()

    def _event_writer(self):
        """Writes queued events in batches: one append handle on events.jsonl, one flushed print per batch."""
        f = None
        while True:
            self._event_wake.wait()
            self._event_wake.clear()
            batch = []
            while self._event_out:
                batch.append(self._event_out.popleft())
            if not batch:
                continue
            try:
                if f is None or f.closed:
                    f = open(os.path.join(self.data_dir, "events.jsonl"), "a", encoding="utf-8")
                f.write("".join(j + "\n" for j, _ in batch))
                f.flush()
            except OSError:
                f = None
            text = "\n".join(line for _, line in batch)
            with _PRINT_GATE:   # closed for good at interpreter exit (see _close_print_gate)
                try:
                    print(text, flush=True)
                except UnicodeEncodeError:   # Windows console/log in cp1252: a log line must never fail the action
                    print(text.encode("ascii", "replace").decode(), flush=True)
                except (OSError, ValueError):
                    pass

    # ---------- Identity ----------
    def profile(self):
        sb = {"id": self.signing_key.id, "x": self.sealer.pub, "name": self.public_name}
        sb["sig"] = self.signing_key.sign(b"BYTE-profile|" + canonical({k: sb[k] for k in ("id", "x", "name")}))
        return sb

    @staticmethod
    def profile_valid(sb):
        return verify(sb["id"], b"BYTE-profile|" + canonical({k: sb[k] for k in ("id", "x", "name")}), sb["sig"])

    def name_of(self, kid):
        """How this device calls another one: the name in my contact book when it is there (the network itself only carries
        the anonymous BYTE-<word><2 hex>, owner 14.12. 18:50), else that anonymous name. A plain dict lookup: hot path."""
        cb = getattr(self, "contact_book", None)
        mine = (cb.items.get(kid) or {}).get("name") if cb else None
        return mine or self.nick_shown(kid) or self.topo.get(kid, {}).get("name") or (self.links[kid].peer["name"] if kid in self.links else kid[:8])

    def nick_shown(self, kid):
        """The @name of another device for every text a person reads (owner 1.1.2027 21:18: «hosted by @coral634469», never
        the automatic device name BYTE-<word><2 hex>): the handle naming the device, else the main handle of the account its
        offer names, else "" (then the caller falls back to the anonymous device name). Cached for 10 s: hot path."""
        ns = getattr(self, "names", None)
        if ns is None or getattr(self, "lab_names", False) or kid == getattr(self.signing_key, "id", None):
            return ""
        c = self.__dict__.setdefault("_nick_cache", {})
        hit = c.get(kid)
        now = time.time()
        if hit and now - hit[0] < 10:
            return hit[1]
        try:
            acc = (self.topo.get(kid) or {}).get("account") or (self.links[kid].peer.get("account") if kid in self.links else None)
            nick = (ns.nick_of_wallet(acc) if acc else "") or ns.nick_of_device(kid)
        except Exception:
            nick = ""
        if len(c) > 2000:
            c.clear()
        c[kid] = (now, nick or "")
        return nick or ""

    # ---------- Connections ----------
    def start(self):
        for h in self.cfg.get("listen", []):
            threading.Thread(target=self._listen, args=(h,), daemon=True).start()
        for v in self.cfg.get("connect", []):
            self._dial(v)
        for v in list(self.dialback.values()):   # the dial-in nodes that reached me last: I dial them myself now (task 4616)
            self._dial(v)
        if self.tor.wanted():   # a start node (onion service) or an owner who wants the node's own tor: start it first
            threading.Thread(target=self.tor.start, daemon=True).start()
        for v in self.start_peers():   # the published start nodes (mesh/start_peers.json): dialed like fixed addresses, task a03b
            self._dial(v)
        threading.Thread(target=self._tick, daemon=True).start()
        threading.Thread(target=self.hub.run, daemon=True).start()
        threading.Thread(target=self._online_tick, daemon=True).start()
        threading.Thread(target=self._save_tick, daemon=True).start()   # debounced ledger save (confirmer votes)
        threading.Thread(target=self._gossip_loop, daemon=True).start()   # batched certificates/receipts to neighbours
        threading.Thread(target=self._heartbeat, daemon=True).start()
        threading.Thread(target=lambda: self.rounds.run(), daemon=True).start()   # round reward (mesh/rounds.py)
        threading.Thread(target=self.shares.resume, daemon=True).start()   # continue interrupted downloads
        self.whole.start_ticker()   # «Internet over BYTE»: Automatic follows the way to the gateway
        self.nearby.start()
        self.p2p.start()
        self.crawler.start()
        self.files.start()   # cards waiting for their contact, downloads waiting for the owner
        self.programs.start()   # programs that ran before run again; ticks
        self.live.start()    # live channels this device watches (pull loop)
        if self.cfg.get("update_url") or self.updates.github_on:
            self._update_tick_ensure()

    def _listen(self, h):
        while self.running:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                if os.name != "nt":
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((h["host"], h["port"]))
                s.listen(4)
                self.event("listen", f"waiting for neighbors over {h['kind']} ({h['host']}:{h['port']})")
                while self.running:
                    c, adr = s.accept()
                    if self.update_blocked:
                        c.close()
                        continue
                    nb = getattr(self, "nearby", None)
                    if nb and (nb.owner_set or not adr[0].startswith("127.")) and not nb.allows_sock(c, h["kind"]):
                        # the owner switched this route off: refuse at once instead of linking and dropping (flicker), and
                        # say so once in INBOUND_SAY_S (0.176, task b5a3: the hub dialed phone A over the device net for
                        # hours and only the hub's log said «connection closed», the phone's log said nothing)
                        w = nearby.way_of_sock(c) if h["kind"] == "wifi" else h["kind"]
                        c.close()
                        self._say_inbound_refused(adr[0], f"the way {nearby.WAYS.get(w, (w,))[0] if w in nearby.WAYS else w} "
                                                          f"is switched off on this device")
                        continue
                    why = self._inbound_refused(adr[0])   # per-address and global handshake bounds (E6b, task 3812)
                    if why:
                        c.close()
                        self._say_inbound_refused(adr[0], why)
                        continue
                    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    threading.Thread(target=self._inbound, args=(c, h["kind"], adr), daemon=True).start()
            except OSError as e:
                self.event("error", f"listening on {h['host']}:{h['port']} failed ({e}), retrying")
                time.sleep(5)

    @staticmethod
    def _bounded_ip(ip) -> bool:
        """Addresses the listener bounds per source: never loopback (a test machine runs a dozen nodes there; a local
        process can exhaust the node anyway) and never an unknown one."""
        return bool(ip) and isinstance(ip, str) and not ip.startswith("127.") and ip not in ("::1", "localhost")

    def _links_from(self, ip) -> int:
        n = 0
        for x in list(self.links.values()):
            try:
                if x.open and x.sock.getpeername()[0] == ip:
                    n += 1
            except (OSError, AttributeError, IndexError, TypeError):
                continue
        return n

    def _inbound_refused(self, ip):
        """Why an accepted connection from `ip` is closed before the handshake, or None (security audit 6373, E6b; task
        3812): more than HANDSHAKES_PER_IP_MAX handshakes in progress from it, more than LINKS_PER_IP_MAX open links
        from it, or HANDSHAKES_MAX from everywhere. Counts the handshake in (the caller runs `_inbound`, which counts it
        out) when nothing refuses. Loopback and unknown addresses are only under the global bound."""
        with self.lock:
            total = sum(self._handshakes.values())
            if total >= HANDSHAKES_MAX:
                return f"{total} handshakes in progress"
            if self._bounded_ip(ip):
                if self._handshakes.get(ip, 0) >= HANDSHAKES_PER_IP_MAX:
                    self.stall.note_refused(ip)   # eight syncs of one neighbour stuck = a stuck node, not a flood (mesh/stall.py)
                    return f"{HANDSHAKES_PER_IP_MAX} handshakes in progress from this address"
            self._handshakes[ip] = self._handshakes.get(ip, 0) + 1
        if self._bounded_ip(ip) and self._links_from(ip) >= LINKS_PER_IP_MAX:
            self._handshake_done(ip)
            return f"{LINKS_PER_IP_MAX} links open from this address"
        return None

    def _handshake_done(self, ip):
        with self.lock:
            n = self._handshakes.get(ip, 0) - 1
            if n <= 0:
                self._handshakes.pop(ip, None)
            else:
                self._handshakes[ip] = n

    def _say_inbound_refused(self, ip, why):
        t = time.time()
        with self.lock:
            if t - self._inbound_said.get(ip, 0) < INBOUND_SAY_S:
                return
            self._inbound_said[ip] = t
            for k in [k for k, v in self._inbound_said.items() if t - v > 10 * INBOUND_SAY_S]:
                del self._inbound_said[k]
        self.event("refused", f"connection from {ip} refused: {why}")

    def _inbound(self, c, kind, adr):
        """An accepted connection: handshake and link (one thread), counted as «in progress» until the handshake ended.
        Until task 7f64 the count stayed up through the first frames of the link (_link_sync) too: on the phone B eight syncs
        of the same neighbour hung behind one lock, and every further connection of that address was refused."""
        done = []

        def hs_done():
            if not done:
                done.append(True)
                self._handshake_done(adr[0])
        try:
            self._new_link(c, False, kind, f"{adr[0]}:{adr[1]}", on_handshake=hs_done)
        finally:
            hs_done()

    @staticmethod
    def dial_wait(fails: int) -> float:
        """Seconds until the next dial of a fixed address after `fails` failed tries in a row: 4, 8, 16, 32, then the cap
        DIAL_BACKOFF_MAX_S (1 min since 0.108, task 5194; 10 min before: a phone restart meant up to 10 min without a link).
        A dead address (an SSH forward whose far end is gone accepts the TCP connection and then drops it) is not dialed
        every few seconds for hours any more; the first try after a success is quick again (task 909d, finding G15)."""
        if fails <= 0:
            return DIAL_RETRY_S
        return float(min(DIAL_BACKOFF_MAX_S, DIAL_RETRY_S * 2 ** min(fails, 20)))

    def start_peers(self):
        """The start nodes this build knows (mesh/tor.start_peers: the file, or config `start_peers`), without the ones the
        owner already dials as fixed addresses. A device that has any link finds everyone through it; the start nodes are
        for the device that has none yet (first start, mobile data far from every own device)."""
        fixed = {f"{v.get('host')}:{v.get('port')}" for v in self.cfg.get("connect", [])}
        return [v for v in tormod.start_peers(self.cfg) if f"{v['host']}:{v['port']}" not in fixed]

    def _dial(self, v):
        """One dialer thread per address (a fixed «connect» entry or a dial-back entry), never two for the same one."""
        adr = f"{v['host']}:{v['port']}"
        if adr in self._dialing:
            return
        self._dialing.add(adr)
        threading.Thread(target=self._connect, args=(v,), daemon=True).start()

    # ---------- dial-back (task 4616, phone E 24.12.2026 21:42) ----------
    # A phone on mobile data has no «connect» entry: the dial-in node at home dials it (every minute at most, dial_wait).
    # After the app restarted (the phone killed the node in the background), the owner searched 51 s later and the node
    # had no link at all: «No destination for this request». Now a node remembers the internet neighbours that dialed IT
    # (their address as seen on the socket, the port they announce in the hello) and dials them itself from the first
    # second after a restart. Only neighbours over the internet (a tunnel, a seed, mobile data): Wi-Fi neighbours are
    # found by the nearby radio anyway, and nothing is dialed that never reached this node.
    def dialback_ports(self):
        """The TCP ports this node listens on for neighbours (told in the hello when I dial somebody)."""
        out = []
        for h in self.cfg.get("listen", []):
            if h.get("kind") in ("wifi", "internet") and type(h.get("port")) is int and not str(h.get("host", "")).startswith("127."):
                if h["port"] not in out:
                    out.append(h["port"])
        return out[:4]

    def _dialback_path(self):
        return os.path.join(self.data_dir, "dialback.json")

    def _load_dialback(self):
        try:
            with open(self._dialback_path(), encoding="utf-8") as f:
                d = json.load(f)
        except (OSError, ValueError):
            return {}
        now = time.time()
        out = {}
        for k, v in (d.items() if isinstance(d, dict) else []):
            try:
                if now - float(v.get("t", 0)) <= DIALBACK_KEEP_S and isinstance(v["host"], str) and type(v["port"]) is int:
                    out[k] = {"host": v["host"], "port": v["port"], "kind": "internet", "id": v.get("id"), "name": v.get("name", ""),
                              "t": float(v.get("t", 0))}
            except (KeyError, TypeError, ValueError):
                continue
        return out

    def _save_dialback(self):
        p = self._dialback_path()
        try:
            with open(p + ".tmp", "w", encoding="utf-8") as f:
                json.dump(self.dialback, f, indent=1)
            os.replace(p + ".tmp", p)
        except OSError:
            pass

    @staticmethod
    def _dialback_host_ok(host) -> bool:
        """Never loopback, never one of my own addresses (an SSH forward ends on the dial-in node itself: its source is
        its own address, dialing it would be «connection to myself» every minute), no IPv6 yet."""
        if not host or host.startswith("127.") or ":" in host:
            return False
        return host not in nearby._iface_addresses()

    def _remember_dialback(self, l):
        """An internet neighbour dialed me and said where it listens: keep it and start dialing it myself (also now: a
        running dialer costs nothing while the link lives, and after the next restart it is the first thing that happens)."""
        ports = getattr(l, "peer_listen", None) or []
        if not ports or not (l.kind == "internet" or self._over_internet(l.kind, l.sock)):
            return
        try:
            host = l.sock.getpeername()[0]
        except (OSError, AttributeError, IndexError, TypeError):
            return
        if not self._dialback_host_ok(host):
            return
        adr = f"{host}:{ports[0]}"
        fixed = {f"{v.get('host')}:{v.get('port')}" for v in self.cfg.get("connect", [])}
        if adr in fixed:
            return
        new = adr not in self.dialback
        self.dialback[adr] = {"host": host, "port": ports[0], "kind": "internet", "id": l.id, "name": l.peer.get("name", ""), "t": time.time()}
        if len(self.dialback) > DIALBACK_MAX:   # the newest stay
            for k in sorted(self.dialback, key=lambda k: self.dialback[k]["t"])[:len(self.dialback) - DIALBACK_MAX]:
                self.dialback.pop(k, None)
        self._save_dialback()
        if new:
            self.event("dialback", f"{l.peer.get('name', 'A device')} reached me over the internet from {host}: "
                                   f"from now on I dial {adr} myself after a restart", neighbor=l.peer.get("name"))
        self._dial(self.dialback[adr])

    def _note_dialed(self, adr, l):
        """Who really answers at a dialed address (phone E: the laptop's dial arrived through the hub's address 10.20.0.1,
        so the dial-back entry named the laptop while the node at 10.20.0.1:8481 is the dial-in node): the dialer and the
        entry follow the node that answered, otherwise the dialer would handshake every few seconds against a link that
        is open already (the duplicate is closed quietly in _new_link) and never notice."""
        self._dialed_peer[adr] = l.id
        e = self.dialback.get(adr)
        if e and e.get("id") != l.id:
            e.update(id=l.id, name=l.peer.get("name", ""))
            self._save_dialback()

    def _connect(self, v):
        adr = f"{v['host']}:{v['port']}"
        peer = v.get("id")   # a dial-back entry knows the node behind the address: linked to it = nothing to dial
        fails = 0   # failed dials / handshakes in a row of this address (self.dial_state shows it: /api/status is not needed)
        self.dial_state[adr] = {"fails": 0, "next": 0.0}
        while self.running:
            if self.update_blocked:
                time.sleep(10)
                continue
            ids = {peer, self._dialed_peer.get(adr)} - {None}
            if any(l.open and (l.address == adr or l.id in ids) for l in list(self.links.values())):
                if fails:   # linked: the next loss starts quick again
                    fails = 0
                    self.dial_state[adr] = {"fails": 0, "next": 0.0}
                time.sleep(3)
                continue
            nb = getattr(self, "nearby", None)
            if nb and nb.owner_set and not nb.allows_kind(v["kind"]):   # the owner switched this way off: fixed addresses wait too
                time.sleep(1)
                continue
            if not self.internet_transport and (v["kind"] == "internet" or self._public_host(v["host"])):
                time.sleep(3)   # "Internet as a transport" is off: seeds, public addresses and tunnels are not dialed
                continue
            ok = False
            try:
                if tormod.is_onion(v["host"]):   # a start node: through Tor (the name is resolved by Tor, never here)
                    if not self.tor.available():
                        if not self._tor_missing_said:
                            self._tor_missing_said = True
                            self.event("tor", f"Start node {adr} needs Tor: {self.tor.error or 'no Tor found'} "
                                              "(start Orbot on Android, the tor daemon or the Tor Browser on a computer)")
                        time.sleep(tormod.PROBE_EVERY_S)
                        continue
                    c = self.tor.connect(v["host"], v["port"])
                    if self._tor_missing_said:
                        self._tor_missing_said = False
                        self.event("tor", f"Tor found at {self.tor.state()['socks']}: dialing the start nodes")
                else:
                    # the way this address would run over is switched off (cable off, Wi-Fi on): not dialed at all, no
                    # packet, no half handshake at the other end every 10 s (0.185, release watch run 23)
                    if nb and not nb.allows_route(v["host"], v["port"], v["kind"]):
                        self.dial_state[adr] = {"fails": fails, "next": time.time() + 2, "way_off": True}
                        time.sleep(2)   # no packet is sent to find this out: switched on again, it dials within 2 s
                        continue
                    c = socket.create_connection((v["host"], v["port"]), timeout=8)
                if nb and not nb.allows_fixed(c, v["kind"]):   # Wi-Fi off, cable on: this address runs over Wi-Fi
                    c.close()
                    time.sleep(10)
                    continue
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                # a rejected handshake is said once (the first try), the tries during the backoff stay quiet
                ok = self._new_link(c, True, v["kind"], adr, quiet=fails > 0)
            except OSError:
                pass
            if ok:
                fails = 0
                self.dial_state[adr] = {"fails": 0, "next": 0.0}
                time.sleep(DIAL_RETRY_S)
                continue
            fails += 1
            if v.get("start") and adr in self._self_addresses:   # the start node is this very node: one line, no Tor circuit a minute
                self.event("tor", f"Start node {adr} is this node: not dialed")
                self.dial_state.pop(adr, None)
                return
            wait = self.dial_wait(fails)
            self.dial_state[adr] = {"fails": fails, "next": time.time() + wait}
            if fails == DIAL_SAY_AT:   # one line per state change: from here on the log is quiet until the address links
                self.event("refused", f"{adr} ({v['kind']}): no link after {fails} tries, trying less often "
                                      f"(up to every {DIAL_BACKOFF_MAX_S // 60} min) until it answers")
            end = time.time() + wait
            while self.running and time.time() < end:   # sleep in small steps: stop() must not wait 10 minutes
                time.sleep(min(1.0, max(0.0, end - time.time())))

    def attach_stream(self, sock, initiator, kind="call", address_text="call"):
        """Run the link handshake on an already open byte stream (the voice line of a phone call: mesh.phone.stream.PhoneSocket)."""
        t = threading.Thread(target=self._new_link, args=(sock, initiator, kind, address_text), daemon=True)
        t.start()
        return t

    # ---------- "Internet as a transport" (owner 11.12. 21:42/21:46): off = no BYTE link over the internet ----------
    @property
    def internet_transport(self) -> bool:
        return self.cfg.get("internet_transport", True) is not False

    @staticmethod
    def _public_host(host) -> bool:
        """Does a configured host name or address point to the public internet? (unresolvable: no)"""
        try:
            infos = socket.getaddrinfo(str(host), None, 0, socket.SOCK_STREAM)
        except (OSError, UnicodeError):
            return False
        return any(internet_exit.public_ip(i[4][0]) for i in infos)

    @staticmethod
    def _over_internet(kind, sock) -> bool:
        """A link runs over the internet when its kind is "internet" (seeds, tunnels, mobile data) or its other end has a
        public internet address. Private VPN tunnels (10/8, 100.64/10) count only when configured with kind "internet"."""
        if kind == "internet":
            return True
        if nearby.way_of_sock(sock) == "internet":   # a VPN / tunnel interface (device net, WireGuard): the bytes travel over the internet
            return True
        try:
            return internet_exit.public_ip(sock.getpeername()[0])
        except (OSError, AttributeError, IndexError, TypeError):
            return False

    def internet_links(self):
        return [l for l in list(self.links.values()) if l.open and self._over_internet(l.kind, l.sock)]

    def set_internet_transport(self, on: bool):
        """Switch "Internet as a transport"; off closes every open internet link at once."""
        self.cfg["internet_transport"] = bool(on)
        closed = 0
        if not on:
            for l in self.internet_links():
                l.close()
                closed += 1
        self.event("settings", "Internet as a transport " + ("on" if on else "off") +
                   (f": {closed} internet link{'s' if closed != 1 else ''} closed" if closed else ""))
        return closed

    def _new_link(self, sock, initiator, kind, address_text, quiet=False, on_handshake=None):
        """Handshake on an open socket, then the link is taken in. True = linked (the reader runs), False = not linked.
        quiet: a repeated try of a fixed address during its backoff (_connect) does not log the same rejection again.
        on_handshake: called once the handshake ended well (the listener frees its per-address count then, task 7f64)."""
        if not self.internet_transport and self._over_internet(kind, sock):
            self.event("refused", f"{address_text} over the internet refused: Internet as a transport is off")
            try:
                sock.close()
            except OSError:
                pass
            return False
        known = set(self.updates.versions)
        try:
            t_hs = time.time()
            l = handshake(sock, self, self.join_key, initiator, kind, address_text)
            l.hs_s = time.time() - t_hs   # a few round trips: the first estimate of how slow this way is (silence_limit)
            if on_handshake:
                on_handshake()
            if initiator:
                self._note_dialed(address_text, l)
        except Exception as e:   # noqa: BLE001
            if not quiet:
                self.event("refused", f"handshake over {kind} from {address_text} rejected: {e}")
            if "myself" in str(e):   # a start node reached through Tor turned out to be this node (mesh/tor.py): stop dialing it
                self._self_addresses.add(address_text)
            try:
                sock.close()
            except OSError:
                pass
            return False
        exp = getattr(sock, "p2p_pid", None)
        if exp is not None:   # internet way (mesh/p2p.py): exactly the own device whose hello opened it, nobody else
            members = self.own.members()
            if l.id != exp or (members and l.id not in members and not getattr(sock, "p2p_open", False)):
                self.event("refused", f"{address_text}: internet link refused, not the own device that said hello")
                l.close()
                return False
            if not getattr(sock, "p2p_open", False):   # a meeting-point node is no own device: not kept as one
                self.p2p.confirm(l.id, sock.getpeername())
        if set(self.updates.versions) != known:   # the hello of this neighbour brought a new signed version
            self._manifest_changed(l)
        hid = self.hub.blocks(l.id, l)
        if hid:   # a fellow client of the same hub: the data goes through the hub, it relays and earns (mesh/hub.py)
            self.hub.refuse(l, hid)
            return False
        with self.lock:
            old = self.links.get(l.id)
            if old and old.open:
                if time.time() - old.last_rx < STALE_LINK_S:
                    l.close()
                    return True   # the neighbour is linked already (the old link lives): nothing to dial again
                old.close()   # the neighbour restarted: its old connection is dead, the new handshake proves the new one
                replaced = time.time() - old.last_rx
            else:
                replaced = None
            self.links[l.id] = l
            self.first_seen.setdefault(l.id, time.time())
        if l.kind == "wifi" and not hasattr(l, "way"):
            l.way = nearby.way_of_sock(l.sock)   # fixed for the life of the link (wifi, lan, internet over a tunnel)
        if replaced is not None:   # said aloud: a link that ends without a word looked like a counter jumping for no reason
            self.event("disconnected", f"connection to {l.peer['name']} ({old.kind}) replaced by a new one (silent for {replaced:.0f} s)",
                       neighbor=l.peer["name"], kind=old.kind)
        self.event("connected", f"connected to {l.peer['name']} over {kind}", neighbor=l.peer["name"], kind=kind)
        if not initiator:
            self._remember_dialback(l)
        threading.Thread(target=self._read_loop, args=(l,), daemon=True).start()
        self.stall.sync_begin(l)   # a sync stuck for minutes is the stall of task 7f64: dump, then restart (mesh/stall.py)
        t_sync = time.time()
        try:
            self._link_sync(l, kind, initiator)
        except OSError:   # the neighbour dropped the fresh link while the first frames left: the reader says so
            pass
        finally:
            self.stall.sync_end(l)
        if time.time() - t_sync > SYNC_SLOW_S and l.open:
            self.event("slow", f"first frames to {l.peer['name']} ({kind}) took {time.time() - t_sync:.0f} s", neighbor=l.peer["name"], kind=kind)
        return True

    def _link_sync(self, l, kind, initiator):
        """The first frames of a fresh link: offer, addresses, shares, own devices, names, versions, ledger pages, held
        messages. Every send may raise OSError when the neighbour is gone already (_new_link catches it)."""
        self._send_offer(l)
        l.send({"type": "addresses", "cards": self.directory.all()})
        self.shares.on_connect(l)
        self._own_sync(l)
        self._own_chat_sync(l)   # an own device: the last messages and the contact book, so both show the same chat
        self._p2p_sync(l)
        offer = self.p2p.meet_offer()
        if offer:   # my connection is reachable: the neighbour may use me as meeting point (free, mesh/p2p.py)
            l.send(offer)
        l.send({"type": "names", "recs": self.names.all_records()})
        cards = self.idcards.all()
        if cards:   # identity cards with something at their short address (three-words.id.byte)
            l.send({"type": "idcards", "cards": cards})
        if self.names.certs:
            l.send({"type": "name_certs", "list": self.names.bundles()})
        si = self.sellers.sync_items()   # seller cards and ratings (mesh/seller.py): public, signed, checked by the receiver
        if si["cards"] or si["ratings"]:
            l.send({"type": "seller_cards", **si})
        rf = getattr(getattr(self, "nearby", None), "rfcomm", None)
        if rf is not None and rf.own and rf.own != "app" and kind != "bluetooth":   # so the neighbour finds me later over Bluetooth alone
            l.send({"type": "bt_addr", "mac": rf.own})
        self._send_versions(l)     # every version and rebuild note this node knows (free control messages)
        self._peer_update_soon()   # a neighbour may hold the newer version
        self._ledger_sync(l, kind)
        threading.Thread(target=self._measure, args=(l,), daemon=True).start()
        for header, inner in self.held.pop(l.id, []):
            l.send(header, inner)
            self.event("relayed", f"stored message delivered to {l.peer['name']} "
                       f"({len(inner)} B, content unreadable)", bytes=len(inner))
        if initiator:   # in pages of what _take_offers reads at once: one frame of the whole map broke every new link
            offers = list(self.topo.values())   # above link.FRAME_MAX (security audit 6373)
            for i in range(0, len(offers), OFFERS_PAGE) if offers else [0]:
                l.send({"type": "offers", "list": offers[i:i + OFFERS_PAGE]})

    def _ledger_sync(self, l, kind):
        """The network-bound part of a fresh link (and of a neighbour's `ledger_ask` after its resync, task 4357): stake
        records, attestation records, TPM bindings, slashes, my checkpoint, the beacon and certificates of the last rounds,
        then the ledger pages (all of them, or only the newer ones for a neighbour back within LEDGER_RESEND_S), the
        certificate pages, my list head and the fraud proofs."""
        if self.ledger:
            stakes = self.ledger.stake_records()   # first the stake records: the neighbour derives the committee from them
            if stakes:
                l.send({"type": "stake", "recs": stakes})
            recs = self.attest_book().records()    # attestation records: one place per phone (mesh/attest.py)
            if recs:
                try:
                    l.send({"type": "attest", "recs": recs[:512]})
                except OSError:
                    pass
            binds = self.tpm_book().records()      # stamped TPM purse bindings (mesh/tpmchip.Book)
            for i in range(0, len(binds), tpmchip.GOSSIP_MAX):
                try:
                    l.send({"type": "tpm_bind", "recs": binds[i:i + tpmchip.GOSSIP_MAX]})
                except OSError:
                    break
            if self.ledger.slashes:
                l.send({"type": "slashes", "list": list(self.ledger.slashes.values())})
            if self.ledger.checkpoint:
                l.send({"type": "checkpoint", "cert": self.ledger.checkpoint})
            self.rounds.on_link(l)   # the beacon of the last rounds: the neighbour derives the same seeds
            # (last receipt id, time, last certificate id): the same neighbour back within 15 min gets only the newer ones
            sent = self._ledger_sent.get(l.id)
            quick = sent is not None and time.time() - sent[1] < LEDGER_RESEND_S
            after, cert_after = (sent[0], sent[2] if len(sent) > 2 else None) if quick else (None, None)
            size = SYNC_PAGE_SLOW if kind in SLOW_UPD_KINDS else balance.LIST_MAX   # small pages: pings and chats fit between them
            last, last_cert = self.ledger.last_id(), self.ledger.last_cert_id()
            for page in self.ledger.pages(size, after=after):   # pages: the list may grow past one message
                l.send({"type": "ledger", "entries": page})
            for page in self.ledger.cert_pages(size, after=cert_after):   # which receipts the confirmers settled
                l.send({"type": "cert", "list": page})
            self._ledger_sent[l.id] = (last, sent[1] if quick else time.time(), last_cert)
            self._send_head(l)
            proofs = self.ledger.state()["proofs"]
            if proofs:
                l.send({"type": "proofs", "list": proofs})

    def _ledger_ask_msg(self, l, header):
        """A neighbour resynced its ledger (task 4357): it gets everything a fresh link gets, as if it had never had any of
        it (the resend windows of this peer are forgotten), once in LEDGER_ASK_S per link."""
        if not self.ledger:
            return
        now = time.time()
        asked = self.__dict__.setdefault("_ledger_asked", {})
        if now - asked.get(l.id, 0) < LEDGER_ASK_S:
            return
        asked[l.id] = now
        peer = (getattr(l, "peer", None) or {}).get("id")
        self._ledger_sent.pop(l.id, None)
        R = getattr(self, "rounds", None)
        if R is not None and peer:
            with R.lock:
                R.sent_certs.pop(peer, None)
                R.sent_hist.pop(peer, None)
                R.sent_heal.discard(peer)
        try:
            self._ledger_sync(l, (getattr(l, "peer", None) or {}).get("kind") or "")
        except OSError:
            return
        self.event("resync", f"{l.peer.get('name', '?')} asked for my ledger again after its resync: pages, stakes and certificates sent")

    def _history_ask_msg(self, l, header):
        """The recipient of one of my payments holds it as an offline payment because part of my purse's history is missing
        there (task 4357; before, only the payment itself carried the history once, and a recipient that had missed an
        older receipt waited for ever, the payer linked all the while). My receipts since the binding and the receipts
        that paid me go over in pages; the recipient's list check takes the payment out of its waiting slot."""
        if not self.ledger or header.get("account") != self.account.id:
            return
        now = time.time()
        asked = self.__dict__.setdefault("_history_asked", {})
        if now - asked.get(l.id, 0) < HISTORY_ASK_S / 2:
            return
        asked[l.id] = now
        ctx = self.ledger.context({"sig": ""})
        if not ctx:
            return
        for i in range(0, len(ctx), balance.LIST_MAX):
            try:
                l.send({"type": "ledger", "entries": ctx[i:i + balance.LIST_MAX]})
            except OSError:
                return

    def _ask_history_for_waiting(self, limit=8):
        """Waiting payments to me whose payer is LINKED right now: ask that payer for its purse history (history_ask), at
        most once in HISTORY_ASK_S per payer. The confirmers' certificate (`_ask_certs_for_waiting`) is the other way;
        a payer out of reach (the Notebook since 30.12.2026) waits as before until it is back."""
        if not self.ledger or not self.ledger.waiting:
            return 0
        now = time.time()
        asked = self.__dict__.setdefault("_history_asked_for", {})
        by_account = {}
        for l in list(self.links.values()):
            a = (getattr(l, "peer", None) or {}).get("account")
            if a:
                by_account.setdefault(a, l)
        n = 0
        for q in list(self.ledger.waiting)[-limit:]:
            payer = q.get("from")
            l = by_account.get(payer)
            if l is None or now - asked.get(payer, 0) < HISTORY_ASK_S:
                continue
            asked[payer] = now
            try:
                l.send({"type": "history_ask", "account": payer, "ids": [receipt_id(q)]})
                n += 1
            except OSError:
                pass
        return n

    # ---------- island healing (task 4357, 31.12.2026): a minority view resyncs its ledger from the network ----------
    def _resync_path(self):
        return os.path.join(self.data_dir, "resync.json")

    def resync_state(self) -> dict:
        """What the last resync was and whether this node's stake view is the minority right now (/api/resync)."""
        try:
            with open(self._resync_path(), encoding="utf-8") as f:
                last = json.load(f)
        except (OSError, ValueError):
            last = {}
        R = getattr(self, "rounds", None)
        try:
            minority = R.minority_view() if R is not None else None
        except Exception:   # noqa: BLE001
            minority = None
        try:
            island = self.island_by_acks()
        except Exception:   # noqa: BLE001
            island = None
        return {"last": last, "minority": minority, "island": island, "auto": bool(self.cfg.get("resync_auto", True)),
                "min_s": RESYNC_MIN_S, "rounds": roundsmod.VIEW_ROUNDS}

    def island_by_acks(self):
        """Am I an island by what the chip places tell me? My newest stake statement is in MY list (covered by money my
        ledger holds), at least VIEW_MIN_PLACES linked chip places have answered it with «parked» (stake_ack: that money is
        not in their list) for a whole round or longer, and nobody certified a round for ISLAND_ACK_STUCK rounds. Returns
        {"places": [names], "stuck": n, "statement": t} or None. A node whose statement waits in its own stake_wait (after a
        resync, until the pages bring its money back) is no island by this rule: nothing to resync from."""
        R = getattr(self, "rounds", None)
        led = self.ledger
        if not led or R is None or not self.account:
            return None
        recs = led.stakes.get(self.account.id) or []
        if not recs:
            return None
        stuck = R.stuck()
        if stuck < ISLAND_ACK_STUCK:
            return None
        now = time.time()
        places = {}
        for lid, (name, t0) in list(self.stake_parked_by.items()):
            l = self.links.get(lid)
            if l is None or now - float(t0) < R.round_s:
                continue
            acc = l.peer.get("account") if isinstance(l.peer, dict) else None
            try:
                p = R.place_of(acc) if acc else None
            except Exception:   # noqa: BLE001
                p = None
            if p:
                places[p] = (name, acc)
        if not places:
            return None
        # ONE place is enough when the asymmetry is proven (0.175, same run: the LTE phone and phone A each linked to one
        # chip place only, so two acks never came): that place's own newest stake statement is TAKEN in my list (its money
        # is all here) while it parks mine (my money is not all there) = my list is the superset, the extra money is mine
        # alone. Two islands park each other and neither holds the other's statement: nobody moves. A node that merely
        # lags (pages missing) parks the others and is counted by them: it never has a parking place, never resyncs.
        held = [p for p, (_n, acc) in places.items() if acc and led.stakes.get(acc)]
        if len(places) < roundsmod.VIEW_MIN_PLACES and len(held) < len(places):
            return None
        return {"places": sorted(n for n, _a in places.values()), "stuck": stuck, "statement": recs[-1].get("t"),
                "held": len(held)}

    def _resync_check(self):
        """Called by the rounds loop every tick: a node whose stake view is the minority of the proposer places in each of
        the last VIEW_ROUNDS open rounds (rounds.minority_view) resyncs, at most once in RESYNC_MIN_S and never in the first
        RESYNC_BOOT_S of a run. `resync_auto: false` in the config switches the automatic resync off (the owner's call)."""
        if not self.ledger or not getattr(self, "rounds", None) or not self.cfg.get("resync_auto", True):
            return None
        now = time.time()
        first = self.__dict__.setdefault("_resync_first_tick", now)
        if now - first < RESYNC_BOOT_S or now - self.__dict__.get("_resync_checked", 0) < 30:
            return None
        self._resync_checked = now
        last = self.resync_state().get("last") or {}
        if now - float(last.get("t") or 0) < RESYNC_MIN_S:
            mix = self.island_by_foreign()   # the version-mix trigger has its own, shorter bound (RESYNC_MIX_MIN_S)
            if not mix:
                return None
            return self.resync(f"{mix['accounts']} other staker(s) claim money my list does not hold, no round certified here for "
                               f"{mix['stuck']} round(s), and {len(mix['behind'])} neighbour(s) run a newer node: a version mix left "
                               f"my list behind the network's")
        m = self.rounds.minority_view()
        if m:
            why = (f"my stake view was held by {m['mine']} place(s), another one by {m['others']} in rounds "
                   f"{m['rounds'][0]}-{m['rounds'][-1]}: my ledger is the minority view")
            return self.resync(why)
        isl = self.island_by_acks()
        if isl:
            why = (f"{len(isl['places'])} chip place(s) ({', '.join(isl['places'])}) do not count my stake statement while my own "
                   f"list covers it, and nobody certified a round for {isl['stuck']} rounds: my list holds money the network does not")
            return self.resync(why)
        mix = self.island_by_foreign()
        if not mix:
            return None
        why = (f"{mix['accounts']} other staker(s) claim money my list does not hold, no round certified here for {mix['stuck']} "
               f"round(s), and {len(mix['behind'])} neighbour(s) run a newer node ({', '.join(f'{n} {v}' for n, v in mix['behind'][:3])}): "
               f"a version mix left my list behind the network's")
        return self.resync(why)

    def behind_neighbours(self):
        """Linked neighbours that run a NEWER node than this one: [(name, app version code)] (the code travels signed in
        the hello). For the status (the app says «update this device») and the version-mix trigger (task 7f64)."""
        mine = update.version_code(update.APP_VERSION_NAME)
        out = []
        for l in list(self.links.values()):
            try:
                v = int((getattr(l, "version", None) or {}).get("app", 0) or 0)
            except (TypeError, ValueError, AttributeError):
                continue
            if getattr(l, "open", False) and v > mine:
                out.append(((getattr(l, "peer", None) or {}).get("name", "?"), v))
        return sorted(out, key=lambda x: -x[1])

    def island_by_foreign(self):
        """The third resync trigger (task 7f64): the stake statements of FOREIGN_STAKERS_MIN or more other stakers wait
        here for money my list does not hold, no round certified here for ISLAND_ACK_STUCK rounds although rounds are
        open, and a linked neighbour runs a newer node: {"accounts", "stuck", "behind"} or None. Bounded by RESYNC_MIX_MIN_S
        since the last resync (the caller checked RESYNC_MIN_S for the other two triggers already; this one is quicker:
        the cause is a version mix, the cure is one resync and the update)."""
        led, R = self.ledger, getattr(self, "rounds", None)
        if not led or R is None or not getattr(R, "on", True):
            return None
        behind = self.behind_neighbours()
        if not behind:
            return None
        try:
            foreign = led.parked_foreign()
        except Exception:   # noqa: BLE001
            return None
        if int(foreign.get("accounts", 0)) < FOREIGN_STAKERS_MIN:
            return None
        try:
            cur = int(R.now())
            last = max(R.certs) if R.certs else None
        except Exception:   # noqa: BLE001
            return None
        stuck = cur - (last if last is not None else -1) - 1
        if stuck < ISLAND_ACK_STUCK or not getattr(R, "open", None):
            return None
        last_t = float((self.resync_state().get("last") or {}).get("t") or 0)
        if time.time() - last_t < RESYNC_MIX_MIN_S:
            return None
        return {"accounts": int(foreign["accounts"]), "amount_text": foreign.get("amount_text"), "stuck": stuck, "behind": behind}

    def resync(self, why: str) -> dict:
        """Start the ledger over from the network's certificates, in THIS network, with my identity (task 4357): ledger.json,
        its journals and the certificate archive go aside as *.island-<stamp> (never deleted), a fresh ledger keeps my own
        vault counter (a number is never signed twice) and my own stake statements (parked until their money is back), the
        beacon memory and the open rounds stay, the pending certificates are tried again. Then every neighbour is asked for
        its ledger again (ledger_ask) and for the certified history (checkpoint_ask), so the rounds are minted here from the
        certificates of the places' majority, the stakes of the others are covered and this place prevotes their bodies
        again. Why the money of an island view is not kept: it exists in nobody else's list; what the network holds for me
        comes back with the pages. A checkpoint of an own device (trusted) or one the derived committee certifies is taken
        as for a fresh node (docs/NOTARY.md)."""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        old = self.ledger
        if old is None:
            return {"ok": False, "text": "no ledger"}
        moved = []
        with self._save_lock:
            if self._journal_f is not None:
                self._journal_f.close()   # Windows: an open file cannot be renamed
                self._journal_f = None
            for name in ["ledger.json"] + [f for f in os.listdir(self.data_dir) if f.startswith("ledger-") and f.endswith(".journal")]:
                src = os.path.join(self.data_dir, name)
                if os.path.exists(src):
                    try:
                        os.replace(src, f"{src}.island-{stamp}")
                        moved.append(name)
                    except OSError as e:
                        self.event("error", f"resync: {name} could not be set aside: {e}")
            self._journal["gen"] = None   # the next save writes a snapshot of the new ledger
        self._load_ledger()               # a fresh ledger of the same network (ledger.json is gone)
        new = self.ledger
        with old.lock:
            counter = int(old.counter)
            mine = list((old.stakes or {}).get(self.account.id) or [])
            voted, cp_voted = dict(old.voted), dict(old.cp_voted)
        with new.lock:
            new.counter = max(new.counter, counter)
            # 0.176 (release watch run 20, 31.12.2026 18:43): the vote memory goes with the list. The PC and the LTE phone
            # resynced at 18:42, voted again for the other version of the slots they had voted for before the resync, and
            # the network slashed both within a minute («voted for two versions of one payment»). One vote per slot per
            # epoch is a promise of the DEVICE, not of its list: the records come along, like the counter.
            new.voted.update(voted)
            new.cp_voted.update(cp_voted)
        for st in mine:
            try:
                new.take_stake(st)   # covered later by the minted rounds, parked until then (retry_stakes every minute)
            except Exception:   # noqa: BLE001
                pass
        self.stake_parked_by.clear()
        self._cp_epoch = None
        self._cp_asked = 0
        self.save_ledger(full=True)
        rr = self.rounds.resync_rounds(stamp)
        moved += rr.get("moved", [])
        self._wire_places()               # the places hook of the new ledger
        state = {"t": time.time(), "why": why, "stamp": stamp, "moved": moved, "counter": counter, "n": 1}
        try:
            with open(self._resync_path(), encoding="utf-8") as f:
                state["n"] = int((json.load(f) or {}).get("n", 0)) + 1
        except (OSError, ValueError):
            pass
        try:
            with open(self._resync_path(), "w", encoding="utf-8") as f:
                json.dump(state, f)
        except OSError:
            pass
        self.event("resync", f"Ledger started over from the network's certificates ({why}); my own counter {counter} kept, "
                             f"{len(moved)} file(s) set aside as *.island-{stamp}; asking {len(self.links)} neighbour(s) for "
                             f"their ledger and the certified rounds", stamp=stamp, counter=counter)
        for x in list(self.links.values()):
            try:
                x.send({"type": "ledger_ask"})
                x.send({"type": "checkpoint_ask", "since": -1, "have": []})
            except OSError:
                pass
        return {"ok": True, "stamp": stamp, "moved": moved, "counter": counter, "why": why}

    def _read_loop(self, l):
        self.stall.reader_begin(l)   # the stall watch sees how long this reader works on one message (mesh/stall.py)
        try:
            while self.running and l.open:
                header, raw = l.receive()
                # while this reader works on a message it reads nothing: that silence is mine, not the neighbour's.
                # A message may wait for another, busy link (passing shares/offers on behind a Bluetooth ledger page):
                # the heartbeat must not count that as a dead way (0.54/0.55: Wi-Fi links fell every 8 s, task c14c)
                l.busy = time.time()   # since when (heartbeat_once: BUSY_MAX_S)
                try:
                    self.fair.on_frame(l, header)   # over its share: only this link waits
                    self._message(l, header, raw)
                except Exception as e:   # noqa: BLE001
                    self.event("error", f"message {header.get('type')} from {l.peer['name']}: {e}")
                    traceback.print_exc()
                finally:
                    l.busy = False
                    l.last_rx = max(l.last_rx, time.time() - 1)   # back to reading: whatever waited in the socket counts from now
        except (ConnectionError, OSError, CryptoError) as e:
            if l.open:
                self.event("disconnected", f"connection to {l.peer['name']} ({l.kind}) lost: {e}")
            elif getattr(l, "close_reason", None):
                self.event("disconnected", f"connection to {l.peer['name']} ({l.kind}) lost: {l.close_reason}")
        finally:
            l.open = False
            self.stall.reader_end(l)
            with self.lock:
                gone = self.links.get(l.id) is l
                if gone:
                    del self.links[l.id]
                    self.last_seen[l.id] = {"t": l.last_rx, "kind": l.kind, "name": l.peer.get("name", "")}
            for k, w in list(self.pending.items()):
                if k[0] == l.id:
                    w["error"] = "Connection lost"
                    w["done"].set()
            if gone and self.running:   # tell the neighbours at once (not at the next 5 s tick): their routes move now
                self._send_offer()

    @staticmethod
    def internet_way(l):
        """A link over the internet: kind "internet", or dialed as "wifi" but running over a tunnel (device net, WireGuard)."""
        return l.kind == "internet" or getattr(l, "way", None) == "internet"

    @staticmethod
    def eco_link(l):
        """A link that spares the battery (task 5ad1): over the internet (mobile data, a tunnel), or the neighbour said it is one
        on its side (`pace` with eco): the same rule for every device, no special case."""
        return Node.internet_way(l) or bool(getattr(l, "peer_eco", False))

    @staticmethod
    def beat_of(l):
        """Seconds between my signs of life on this link. An eco link beats once in ECO_S, but only towards a neighbour that
        announced its own pace (it knows `pace` and will stretch its silence limit); an older one gets the 0.134 beat."""
        if Node.eco_link(l):
            return ECO_S if getattr(l, "peer_hb", None) is not None else HEARTBEAT_INTERNET_S
        return HEARTBEAT_S

    @staticmethod
    def dead_after(kind):
        return LINK_DEAD_SLOW.get(kind, LINK_DEAD_S)

    @staticmethod
    def silence_limit(l):
        """Seconds of silence after which this link counts as dead: the fixed limit of its way, or more when the way is
        measurably slow. The Phone A hotspot (15.12.2026 18:40, task cab7) carried the PC's whole internet: 1-3 s round trip
        and 40 % ping loss at the access point; two lost TCP segments in a row took longer than LINK_DEAD_S = 8 s, and
        every Wi-Fi link through it fell and came back every 10-30 s (the owner: «eins, dann zwei, dann wieder eins»). The
        limit follows the round trip of the heartbeat pongs (like TCP's own timeout: mean + 4 x spread), so a dead way
        is still found fast on a good Wi-Fi and a slow but living one is not cut."""
        base = Node.dead_after(l.kind)
        if l.kind == "wifi" and getattr(l, "way", None) == "internet":   # dialed as "wifi" but running over a tunnel (an
            base = max(base, Node.dead_after("internet"))                 # older dialer): the internet's time, not Wi-Fi's 8 s
        if l.kind == "wifi" and Node.over_hotspot(l):   # a phone hotspot loses bursts: see HOTSPOT_DEAD_S
            base = max(base, HOTSPOT_DEAD_S)
        srtt = getattr(l, "srtt", None)
        if srtt is None:   # no pong yet: the handshake took a few round trips
            hs = getattr(l, "hs_s", 0) or 0
            srtt, var = hs / 2, hs / 4
        else:
            var = getattr(l, "rttvar", 0) or 0
        limit = max(base, min(RTT_TIMES * (srtt + 4 * var), SILENCE_MAX_S))
        peer_hb = getattr(l, "peer_hb", None)
        if peer_hb and peer_hb > HEARTBEAT_S:   # the neighbour announced a slow beat (`pace`): three of them and a margin
            limit = max(limit, 3 * peer_hb + 5)
        if not l.bytes_in and l.kind not in SLOW_HEARTBEAT:   # nothing at all since the handshake: the other side dropped it
            limit = min(limit, max(FIRST_SIGN_S, 3 * (getattr(l, "hs_s", 0) or 0)))
        return limit

    @staticmethod
    def over_hotspot(l):
        """Does this Wi-Fi link run over a hotspot (one end is the access point x.x.x.1 of a hotspot range)?"""
        try:
            ips = (l.sock.getsockname()[0], l.sock.getpeername()[0])
        except (OSError, AttributeError, IndexError, TypeError):
            return False
        return any(isinstance(ip, str) and ip.startswith(Node.HOTSPOT_NETS) and ip.rsplit(".", 1)[-1] == "1" for ip in ips)

    @staticmethod
    def note_rtt(l, rtt):
        """Smoothed round trip and its spread from the heartbeat pongs (RFC 6298 weights)."""
        if rtt < 0 or rtt > 120:
            return
        if getattr(l, "srtt", None) is None:
            l.srtt, l.rttvar = rtt, rtt / 2
        else:
            l.rttvar = 0.75 * l.rttvar + 0.25 * abs(l.srtt - rtt)
            l.srtt = 0.875 * l.srtt + 0.125 * rtt

    def _heartbeat(self):
        """Every link shows a sign of life every HEARTBEAT_S; a link silent for dead_after(kind) seconds is closed at once.
        A TCP link over a way that vanished (Wi-Fi switched off on the other device, out of range) gets no FIN and would
        stay "connected" for minutes: the silence is the only honest sign."""
        while self.running:
            self.heartbeat_once()
            self.clock_check()
            time.sleep(0.5 if any(not Node.eco_link(l) for l in list(self.links.values())) else 2)   # only eco links: nothing is due within 2 s

    def clock_state(self):
        """How far this device's clock is from its neighbours' (their heartbeats carry their time): the median of the
        offsets over the open links, seconds, positive = the neighbours are ahead = this clock runs behind. `warn` when the
        median is past CLOCK_DRIFT_WARN_S: rounds, commits and reveals go by the clock (docs/REWARD.md), a device an hour
        off misses them. Only a display, no money rule (task 909d, finding N7)."""
        offs = sorted(l.clock_off for l in list(self.links.values()) if l.open and getattr(l, "clock_off", None) is not None)
        if not offs:
            return {"drift_s": None, "n": 0, "warn": False}
        mid = offs[len(offs) // 2] if len(offs) % 2 else (offs[len(offs) // 2 - 1] + offs[len(offs) // 2]) / 2
        return {"drift_s": round(mid, 1), "n": len(offs), "warn": abs(mid) > CLOCK_DRIFT_WARN_S}

    def clock_check(self):
        """One event line when the clock warning begins or ends, never one per heartbeat."""
        c = self.clock_state()
        if c["n"] == 0 or c["warn"] == self._clock_said or (self._clock_said is None and not c["warn"]):
            if c["n"] and self._clock_said is None:
                self._clock_said = c["warn"]   # the first reading agrees: nothing to say
            return
        self._clock_said = c["warn"]
        if c["warn"]:
            self.event("clock", f"Check this device's clock: it is about {abs(c['drift_s']):.0f} s "
                                f"{'behind' if c['drift_s'] > 0 else 'ahead of'} {c['n']} neighbour{'s' if c['n'] != 1 else ''}; "
                                "rounds and reveals go by the clock")
        else:
            self.event("clock", f"Clock agrees with {c['n']} neighbour{'s' if c['n'] != 1 else ''} again")

    def heartbeat_once(self):
        nb = getattr(self, "nearby", None)
        if nb and nb.owner_set:
            nb._enforce()   # the owner's switches hold also while the surroundings scan is off (bridges dial in over 127.0.0.1)
        if not self.internet_transport:
            for l in self.internet_links():
                l.close()
        t = time.time()
        for l in [l for l in list(self.links.values()) if l.open]:
            busy = getattr(l, "busy", False)
            if busy and t - busy < BUSY_MAX_S:   # my reader is working on a message, not waiting for the neighbour ...
                continue                         # ... but a reader stuck behind another link for a minute is no excuse
            silent = t - (l.last_life() if hasattr(l, "last_life") else l.last_rx)   # a piece of an own frame leaving counts too
            limit = self.silence_limit(l)
            if silent > limit:
                self.event("disconnected", f"connection to {l.peer['name']} ({l.kind}) lost: no sign of life for {silent:.0f} s"
                           + (f" (my own reader busy for {t - busy:.0f} s: the node, not the way; see stall.txt)" if busy else ""),
                           neighbor=l.peer["name"], kind=l.kind)
                l.close()
                continue
            if l.kind in SLOW_HEARTBEAT:
                continue
            want = self.beat_of(l)
            if getattr(l, "hb_announced", None) != want:   # tell the neighbour how often I show a sign of life (its silence limit)
                try:
                    if l.send({"type": "pace", "hb": want, "eco": Node.internet_way(l)}, wait=False):   # busy: again next tick
                        l.hb_announced = want
                except OSError:
                    l.close()
                    continue
                if getattr(l, "hb_announced", None) != want:
                    continue   # the slower beat only after the neighbour knows it
            if t - getattr(l, "hb_tx", 0) < want:
                continue
            try:
                if l.send({"type": "ping", "t": t, "nr": "hb"}, wait=False):   # busy sending a big frame: try again next tick
                    l.hb_tx = t
            except OSError:
                l.close()
        watch = getattr(self, "stall", None)   # test doubles built without __init__ have none
        if watch is not None:
            watch.check()   # readers / syncs stuck for a minute: thread dump; for three: the node restarts itself (task 7f64)

    @staticmethod
    def _measure_wait(l, nr, secs):
        """True when the pong `nr` of the running probe arrived within `secs`. A stray pong (the late answer to an earlier
        probe) sets the event too: before task 7f64 that was a KeyError and the measuring thread of the link died."""
        end = time.time() + secs
        while nr not in l._measure_times:
            left = end - time.time()
            if left <= 0 or not l._measure_event.wait(left):
                return False
            l._measure_event.clear()
        return True

    def _measure(self, l):
        """Small ping (round trip), then 48 kB (throughput). Every 30 s while the connection lives."""
        while self.running and l.open:
            try:
                l._measure_times = {}
                l._measure_event = threading.Event()
                t0 = time.time()
                l.send({"type": "ping", "t": t0, "nr": 0})
                if not self._measure_wait(l, 0, 10):
                    raise TimeoutError
                rtt = (l._measure_times[0] - t0) * 1000
                l._measure_event.clear()
                if l.kind.startswith("call"):   # a voice line carries a few hundred bit/s: no 48 kB probe, the modem knows its rate
                    l.rtt_ms = round(rtt, 1)
                    l.kbit = max(1, round(getattr(l.sock, "rate_bps", 300) / 1000, 1))
                    return
                if Node.internet_way(l) and t0 - getattr(l, "bulk_t", 0) < MEASURE_BULK_INTERNET_S:
                    l.rtt_ms = round(rtt, 1) if l.rtt_ms is None else round(0.5 * l.rtt_ms + 0.5 * rtt, 1)   # the small ping alone
                    raise TimeoutError   # no probe this time (only the 30 s wait below)
                l.bulk_t = t0
                t1 = time.time()
                l.send({"type": "ping", "t": t1, "nr": 1}, os.urandom(MEASURE_BYTES))
                if not self._measure_wait(l, 1, 20):
                    raise TimeoutError
                duration = max((l._measure_times[1] - t1) * 1000 - rtt / 2, 1)
                kbit = MEASURE_BYTES * 8 / duration
                l.rtt_ms = round(rtt, 1) if l.rtt_ms is None else round(0.5 * l.rtt_ms + 0.5 * rtt, 1)
                l.kbit = round(kbit) if l.kbit is None else round(0.5 * l.kbit + 0.5 * kbit)
                self._note_measurement({"time": now(), "neighbor": l.peer["name"], "kind": l.kind,
                                          "rtt_ms": round(rtt, 1), "kbit": round(kbit)})
                del self.measurements[:-100]
            except (TimeoutError, OSError):
                pass
            for _ in range(MEASURE_ECO_S if Node.eco_link(l) else 30):
                if not l.open:
                    return
                time.sleep(1)

    def direct_only(self):
        """Internet only for direct neighbors (relaying forbidden). Default: on when it is shared for free."""
        ex = self.cfg.get("exit") or {}
        v = ex.get("direct_only")
        return int(ex.get("price", 0)) == 0 if v is None else bool(v)

    # ---------- Hosting: whole sites served over the BYTE channel (crawler, browser) ----------
    def host_rate(self):
        """What this node takes per byte it delivers from its sites (what visitors pay): cfg "host" {wage_bp, free}, 1:1 by
        default, 0 when free (mesh/pricing.py host_rate; an old block {markup, free} reads as 1:1 + markup)."""
        return pricing.host_rate(self.cfg.get("host"))

    def hosted_sites(self, limit=50):
        """Site ids (Shares of kind page, public) this node can serve completely: its own and full republished copies."""
        out = []
        for sid, it in list(self.shares.store.items.items()):
            if len(out) >= limit:
                break
            c = it.get("card")
            if (crawlermod.is_site(c) and not it.get("blocked") and (it.get("manifest") or {}).get("vis") == "public"
                    and (it.get("state") == "own" or (it.get("state") == "saved" and self.shares.store.progress(sid).get("done")))):
                out.append(sid)
        return out

    def host_offer(self):
        sites = self.hosted_sites()
        apps = self.programs.ids16() if hasattr(self, "programs") else []   # running programs that answer the network
        if not sites and not apps:
            return None
        o = {"rate": self.host_rate(), "sites": [x[:16] for x in sites]}
        if apps:
            o["apps"] = apps
        return o

    def site_file(self, sid, path):
        """({"files", "title"}, bytes) of one file of a site this node hosts; path "" = index.html."""
        if sid not in self.hosted_sites(500):
            raise ValueError("This site is not hosted here")
        v = self.shares.store.view(sid)
        names = [f["name"] for f in v["files"]]
        p = (path or "").lstrip("/") or "index.html"
        p = p if p in names else (p.rstrip("/") + "/index.html" if p.rstrip("/") + "/index.html" in names else p)
        f = next((f for f in v["files"] if f["name"] == p), None)
        if f is None:
            raise ValueError("No such page on this site")
        return {"files": names[:500], "title": v.get("title", ""), "path": p}, self.shares.store.read(sid, f["i"])

    # ---------- Visitor price: a site of another device comes over the paid way (task 37d2, owner 1.1.2027 16:01) ----------
    # «Earn for every visit»: whoever hosts a site (or holds a full copy) gets its visitor price per byte it delivers, the
    # relays on the way their wage: the same request kind `site` the crawler pays (routes_for / browse / _dest_want), now for
    # the app's browser too. Until 0.191 the app read sites over the free Share flood (sh_frage / sh_stueck_frage), so the
    # host never saw a BYTE; since then the flood hands out no piece of a priced site (shares.ShareNode._ask).
    def site_hosts(self, sid):
        """[(node id, rate)] of the devices whose signed offer names this site (`host.sites`), cheapest first; never this node."""
        out = []
        # the publisher named on the site's card counts as a host as long as it is in reach with a host block, even before
        # its next offer lists the new site (the app opens a site seconds after it went online; the host answers «not hosted
        # here» if it is not, and the next host or the neighbours' copies are tried)
        card_host = ((self.shares.store.items.get(str(sid)) or {}).get("card") or {}).get("host")
        for kid, a in list(self.topo.items()):
            if kid == self.signing_key.id:
                continue
            h = a.get("host")
            if isinstance(h, dict) and (str(sid)[:16] in (h.get("sites") or []) or kid == card_host):
                try:
                    out.append((kid, int(h.get("rate", 0))))
                except (TypeError, ValueError):
                    continue
        out.sort(key=lambda x: (x[1], x[0] != card_host))
        return out

    def _site_size(self, sid, path=None):
        """Bytes of the whole site, or of one file of it (`path`), from the manifest this node holds; 0 when unknown. A site the
        app opens is known here (its card or its manifest over the free flood: only the pieces are paid)."""
        try:
            it = self.shares.store.items.get(sid)
            if not it:
                return 0
            v = self.shares.store.view(sid)   # names and sizes together (the manifest keeps the names apart from the sizes);
            # the whole site's size comes from its card too, before the manifest is here (the quote before the first page)
            if path is not None:
                p = path.lstrip("/") or "index.html"
                for f in v.get("files") or []:
                    if f.get("name") in (p, p.rstrip("/") + "/index.html"):
                        return int(f.get("size", 0))
                return 0
            return int(v.get("size") or 0)
        except (sharesmod.ShareError, KeyError, TypeError, ValueError, IndexError):
            return 0

    def site_quote(self, sid, relays=None):
        """What a visit of this site costs, before anything is loaded: the app asks «About N BYTE for this site · Load» like
        for a page through an internet gateway, and asks nothing at a price of 0. `own`: hosted here or a full copy is here
        (nothing travels, nothing is paid). Else the hosts in reach (cheapest first), the route to the first one with its
        price per byte (host rate + relay wages, BYTE per byte) and `cost` = that price for the whole site (BYTE); `note`
        says why there is no way (nobody hosts it, too few relays)."""
        sid = str(sid)
        own = sid in self.hosted_sites(500)
        hosts = [] if own else self.site_hosts(sid)
        size = self._site_size(sid)
        q = {"id": sid, "own": own, "size": size, "hosts": [{"node": k, "name": self.name_of(k), "rate": r} for k, r in hosts],
             "node": None, "host": None, "price_per_byte": 0, "cost": 0, "route": [], "relays": 0, "note": ""}
        if own or not hosts:
            if not own:
                q["note"] = "Nobody in reach hosts this site right now"
            return q
        est = max(size, 3000)
        r = self.routes_for("browse", {"type": "site", "node": hosts[0][0], "sid": sid, "bytes": est}, est, relays)
        w = r.get("chosen")
        if not w:
            pv = r.get("privacy") or {}
            q["note"] = " ".join(x for x in (pv.get("short") or r.get("note"), pv.get("why")) if x) or "No way to the host right now"
            q["privacy"] = pv
            return q
        q.update(node=hosts[0][0], host=self.name_of(hosts[0][0]), price_per_byte=w.get("price_per_byte", 0),
                 route=[self.name] + list(w.get("names") or []), relays=max(0, len(w["hops"]) - 1),
                 cost=pricing.to_byte(int(w.get("rate", 0)) * size))
        return q

    def site_fetch(self, sid, path, node=None, relays=None):
        """One file of another device's site over the paid way: {"head": {path, files, title}, "data": base64, "stat":
        {bytes, cost (BYTE), route, duration_ms, cached | own}}. The host checks the promise against its visitor price
        (_dest_want), the relays their wage; the visitor pays per byte delivered, as every delivery in BYTE. A copy held here
        (own site, full republished copy) is read for nothing. A page fetched within SITE_CACHE_S comes from the visit cache
        (`cached`, cost 0): opening it again or reloading pays nothing twice; a changed site is a new publication with a new
        id, so the cache never passes an old page off as the new one. `node`: the host the app chose (the quote's), else the
        cheapest host in reach, the next one when a host fails."""
        sid, path = str(sid), (str(path or "").lstrip("/") or "index.html")
        if sid in self.hosted_sites(500):
            head, raw = self.site_file(sid, path)
            return {"head": head, "data": base64.b64encode(raw).decode(),
                    "stat": {"bytes": 0, "cost": 0, "route": [self.name], "duration_ms": 0, "own": True}}
        key = sid + "/" + path
        with self.lock:
            c = self._site_cache.get(key)
        if c and time.time() - c[0] < SITE_CACHE_S:
            return {"head": c[1], "data": base64.b64encode(c[2]).decode(), "stat": dict(c[3], cached=True, cost=0, bytes=0)}
        hosts = [(node, 0)] if node else self.site_hosts(sid)
        if not hosts:
            raise ValueError("Nobody in reach hosts this site right now")
        if sid not in self.shares.store.items or not (self.shares.store.items[sid].get("manifest")):
            try:
                self.shares.resolve(sid, None, "feed")   # the manifest (file list and sizes) over the free flood: metadata only
            except sharesmod.ShareError:
                pass
        size = self._site_size(sid, path)
        est = size if size else 64 * 1024   # unknown size: a 1 MB promise first, browse falls back to BROWSE_SMALL by itself
        # the promise covers the largest allowed reply (the visitor needs that much balance): the file, gzip's worst case
        # and the head with the site's file names, not more. A 1 kB page of a site with 5 files needs about 3 kB of BYTE at 1:1
        nfiles = len((self.shares.store.view(sid).get("files") or [])) if sid in self.shares.store.items else 500
        cap = (size + size // 50 + 2048 + 48 * max(1, nfiles)) if size else 1024 * 1024
        err = None
        for kid, _ in hosts:
            try:
                r = self.browse({"type": "site", "node": kid, "sid": sid, "bytes": est, "max_response": cap},
                                path, "bytes", relays=relays)
                break
            except (ValueError, NoRoute) as e:   # this host failed: the next one, the last error is the one told
                err = e
        else:
            raise ValueError(str(err) if err else "No host answered")
        head, raw, stat = r["head"], r["raw"], r["stat"]
        paidvisits.of(self).visited(sid, stat)   # a paid visit for «Popular in BYTE» (mesh/paidvisits.py)
        self.visitpay.got(sid, head.get("visit_ticket"))   # the host's visit ticket: the visit reward asks with it (mesh/visitpay.py)
        head = {k: head[k] for k in ("files", "title", "path") if k in head}
        stat = {k: stat.get(k) for k in ("bytes", "cost", "route", "duration_ms", "price_per_byte")}
        with self.lock:
            self._site_cache[key] = (time.time(), head, raw, stat)
            total = sum(len(v[2]) for v in self._site_cache.values())
            for k in sorted(self._site_cache, key=lambda k: self._site_cache[k][0]):
                if total <= SITE_CACHE_MAX:
                    break
                total -= len(self._site_cache[k][2])
                del self._site_cache[k]
        self.event("browser", f"Site page {head.get('path', path)} of {self.name_of(kid)} loaded and paid: "
                   f"{stat['cost']} BYTE for {stat['bytes']} B", bytes=stat["bytes"], cost=stat["cost"])
        return {"head": head, "data": base64.b64encode(raw).decode(), "stat": stat}

    # ---------- Offers (link state) ----------
    def offer(self):
        a = {"id": self.signing_key.id, "x": self.sealer.pub, "name": self.public_name, "seq": self.seq,
             "time": int(time.time()), "price": int(self.cfg.get("price", 0)),
             "exit": ({"price": int(self.cfg["exit"].get("price", 0)), "direct_only": self.direct_only(), "up": self.internet_up}
                      if self.exit_on() else None),   # `up`: the own internet (TCP + name lookup every 20 s) works right now   # no exit in the offer while the Relay switch is off (exit_on)
             "popular": self.popular.published() if self.exit_on() else [],
             "services": [{"name": d["name"], "title": d["title"], "price": int(d.get("price", 0))}
                          for d in self.cfg.get("services", [])],
             "host": self.host_offer(),
             "visit_pay": self.visitpay.offer(),   # «This site pays you X BYTE for visiting» (mesh/visitpay.py)
             "search": self.search_service.offer(),   # «I run a search»: title, @handle, rate for answers (mesh/search_service.py)
             "live": self.live.offer(),   # live channels of this device: name, kind, rate (docs/LIVE.md)
             "account": self.account.id if self.ledger else None,
             # the account's own word that it belongs to this node (task dc24): the offer is signed by the node key only, so
             # until 0.116 a chipless node could write a public chip account into its offer and was drawn as a chip relay
             # (privacy.chip_place looked the account up). A node without this field is simply no chip relay candidate on
             # nodes with this code until it is updated (privacy.chip_place / _route_map)
             "account_sig": self._account_proof() if self.ledger else None,
             "network": self.ledger.network if self.ledger else None,   # data only between nodes of one network (0.64)
             "contact_fee": self.contact_book.fee(),   # my price for a friend request of a stranger (docs/CONTACTS.md)
             "cell": self.cfg.get("map_cell"),   # rough region (2-degree cell), only when the owner opted in
             # 0.111 (task 803e, release check): no `net` tag per link any more. It was sha256(public address)[:12] of the
             # neighbour, reversible for IPv4 by trying all addresses (mesh/places.py says so itself), and since the line
             # rule left the route choice (0.68, task b17c) nobody read it. The tag stays local (witness.py, places.py).
             "links": [{"to": l.id, "kind": l.kind, "way": self.link_way(l), "kbit": l.kbit, "rtt_ms": l.rtt_ms}
                       for l in list(self.links.values()) if l.open]}
        a.update(self._offer_extra())
        if self.cfg.get("pause_relay"):   # the owner's "Relay" switch is off: senders must not plan routes through me
            a["relay_paused"] = True
        # No `owner` field (0.111, task 803e): it carried the own-devices group id (= the founding account) and told every
        # node which devices belong to one wallet. owner 22.12.2026 17:49 (HART): no owner information anywhere, relays
        # are devices; mesh/privacy.py stopped reading it in 0.100, nothing else did. Old nodes accept an offer without it.
        t_now = time.time()
        self.relay_times = [x for x in self.relay_times if t_now - x < 60]
        a["load"] = len(self.relay_times)
        if self.cfg.get("relay_ways") is not None:   # relays only for links of these kinds (docs/RELAY-WAYS.md)
            a["relay_kinds"] = relayways.kinds(self.cfg["relay_ways"])
            # ... and the neighbours whose link is one of these ways as _relay checks it (0.190, release watch run 26):
            # the kinds alone cannot tell Wi-Fi from cable or hotspot, senders planned routes this node then refused
            a["relay_from"] = sorted(l.id for l in list(self.links.values())
                                     if l.open and relayways.allows(self.cfg["relay_ways"], self._link_ways(l)))
        if self.cfg.get("way_prices"):   # own price per way (mesh/pricing.py), keyed like links[].way
            a["way_prices"] = dict(self.cfg["way_prices"])
        a["sig"] = self.signing_key.sign(b"BYTE-offer|" + canonical({k: v for k, v in a.items() if k != "sig"}))
        return a

    def _net_tag(self, l):
        """Sybil guard (owner 12.12. 07:24, mesh/privacy.py): the network attachment of a neighbour as THIS node sees it,
        as a short hash, never the address itself. Same public address = same internet connection; a private address = its
        /24 seen from here (the same hotspot or home network); loopback = the same device as me. Over Bluetooth, sound,
        a call there is no address: no tag. Many keys/wallets on one device or behind one connection share a tag, and a
        privacy chain never takes two relays with a common tag (privacy.attachments)."""
        if l.kind not in ("wifi", "internet", "cable"):
            return None
        try:
            ip = l.sock.getpeername()[0]
        except (OSError, AttributeError, IndexError, TypeError):
            return None
        me = self.signing_key.id
        if ip.startswith("127.") or ip == "::1":
            if self.cfg.get("lab_loopback"):   # tests: many nodes on one machine stand for many devices
                return None
            return "d:" + hashlib.sha256(me.encode()).hexdigest()[:12]
        if ":" in ip:   # IPv6: one connection holds a whole prefix (2^64 addresses and more), so the prefix is the line
            try:
                a = ipaddress.ip_address(ip.split("%")[0])
                if a.ipv4_mapped:
                    ip = str(a.ipv4_mapped)
                elif internet_exit.public_ip(ip):
                    return "p:" + hashlib.sha256(str(ipaddress.ip_network(f"{a}/48", strict=False)).encode()).hexdigest()[:12]
                else:
                    return "n:" + hashlib.sha256((me + "|" + str(ipaddress.ip_network(f"{a}/64", strict=False))).encode()).hexdigest()[:12]
            except ValueError:
                pass
        if internet_exit.public_ip(ip):
            return "p:" + hashlib.sha256(ip.encode()).hexdigest()[:12]
        return "n:" + hashlib.sha256((me + "|" + ip.rsplit(".", 1)[0]).encode()).hexdigest()[:12]

    def _offer_extra(self):
        """More signed fields for the offer (the web gateway lists the web users it hosts: mesh/webgate.py)."""
        return {}

    def _account_proof(self):
        """account.sign(ACCOUNT_PROOF_TEXT + node id): the account vouches for the node that names it (task dc24). Account and
        node key never change while the node runs, so the signature is made once."""
        if self.__dict__.get("_account_proof_sig") is None:
            self._account_proof_sig = self.account.sign(ACCOUNT_PROOF_TEXT + self.signing_key.id.encode())
        return self._account_proof_sig

    @staticmethod
    def account_proven(a) -> bool:
        """Whether the offer's `account` signed for the offer's node (`account_sig`); an offer without an account is fine."""
        acc, sig = a.get("account"), a.get("account_sig")
        if not acc:
            return True
        return isinstance(sig, str) and verify(acc, ACCOUNT_PROOF_TEXT + str(a.get("id", "")).encode(), sig)

    def member_host(self, mid):
        """Web user (browser key, no node of its own) hosted by a gateway: (gateway id, {id, name}) or (None, None)."""
        for kid, a in list({**self.known_offers, **self.topo}.items()):
            for m in a.get("members") or []:
                if m.get("id") == mid and kid in self.topo:
                    return kid, m
        return None, None

    def _send_offer(self, l=None):
        self.seq += 1
        a = self.offer()
        with self.lock:
            self.topo[a["id"]] = a
        if l:
            try:
                l.send({"type": "offers", "list": [a]})
            except OSError:
                pass
            return
        self._gossip({"type": "offers", "list": [a]})

    def _gossip(self, header, skip=None):
        """Offers to every link without waiting for a busy one: a link that is sending a big frame (a ledger page over
        Bluetooth) gets the next round (every 5 s). Waiting here held the reader threads of all other links, they read
        nothing and their Wi-Fi links fell after 8 s of silence, again and again (15.12. 0.54, task c14c)."""
        for x in list(self.links.values()):
            if skip is not None and x.id == skip:
                continue
            if header.get("type") == "offers" and Node.eco_link(x) and getattr(x, "peer_hb", None) is not None:
                q = x.__dict__.setdefault("eco_q", {})   # held back: the newest offer of each node goes out with the next beat
                for a in header["list"]:
                    q[a["id"]] = a
                continue
            try:
                x.send(header, wait=False)
            except OSError:
                pass

    @staticmethod
    def _eco_held(l):
        """An eco link whose neighbour announced its pace: offers and heads wait for the beat (_eco_beat)."""
        return Node.eco_link(l) and getattr(l, "peer_hb", None) is not None

    def _eco_beat(self):
        """The beat of every eco link (task 5ad1): the offers held back, my list head and the sign of life in ONE burst each
        ECO_S, so the modem wakes once. Called by the 5 s tick."""
        t = time.time()
        for l in [l for l in list(self.links.values()) if l.open and l.kind not in SLOW_HEARTBEAT and Node.eco_link(l)]:
            if getattr(l, "peer_hb", None) is None or t - getattr(l, "eco_tx", 0) < ECO_S - 2.5:
                continue   # a neighbour that has not announced `pace` still gets everything at once (_gossip, heartbeat_once)
            q = l.__dict__.get("eco_q")
            try:
                if q:
                    l.eco_q = {}
                    items = list(q.values())
                    for i in range(0, len(items), OFFERS_PAGE):
                        l.send({"type": "offers", "list": items[i:i + OFFERS_PAGE]}, wait=False)
                else:
                    l.send({"type": "ping", "t": t, "nr": "hb"}, wait=False)
                if self.ledger and t - getattr(l, "head_tx", 0) >= ECO_HEAD_S - 2.5:
                    l.head_tx = t
                    self._send_head(l)
            except OSError:
                continue
            l.eco_tx = l.hb_tx = t

    def _take_offers(self, source, offers):
        new = []
        for a in offers[:OFFERS_PAGE] if isinstance(offers, list) else []:
            if not offer_shape_ok(a) or a["id"] == self.signing_key.id:   # a wrong shape is never kept nor passed on
                continue
            old = self.topo.get(a["id"])
            if old and old["seq"] >= a["seq"]:
                continue   # known already: before the signature check (security audit 6373: repeats cost nothing)
            body = canonical({k: v for k, v in a.items() if k != "sig"})
            if len(body) > OFFER_MAX_BYTES or not verify(a["id"], b"BYTE-offer|" + body, a["sig"]):   # too big: not kept (dc24)
                continue
            # the account named in the offer counts (chip relay place, mesh/privacy.py) only with the account's own signature
            # for this node; the offer itself stays as signed (it is passed on), the route map hides the unproven account
            proven = self.account_proven(a)
            with self.lock:
                if proven:
                    self.account_unproven.discard(a["id"])
                else:
                    self.account_unproven.add(a["id"])
                self.topo[a["id"]] = a
                self.offer_bytes[a["id"]] = len(body)   # for the byte bound of the map (_bound_map, task 3812)
                self.known_offers.pop(a["id"], None)   # newest at the end: the bound forgets the oldest first
                self.known_offers[a["id"]] = a
                self.offer_taken[a["id"]] = time.time()
                self.first_seen.setdefault(a["id"], time.time())
                self._bound_map()
            new.append(a)
        if new:
            self._gossip({"type": "offers", "list": new}, skip=source.id)

    def _bound_map(self):
        """Keeps the network map within TOPO_MAX / KNOWN_MAX (memory only, see TOPO_MAX); caller holds self.lock.
        The own offer and the offers of open links always stay."""
        me = self.signing_key.id
        if len(self.topo) > TOPO_MAX:
            keep = {me} | {l.id for l in list(self.links.values())}
            old = sorted((k for k in self.topo if k not in keep), key=lambda k: self.offer_taken.get(k, 0))
            for k in old[:len(self.topo) - TOPO_MAX * 9 // 10]:   # a tenth of room at once: no sort per offer in a flood
                del self.topo[k]
                self.offer_taken.pop(k, None)
        # the map is bounded in bytes too (security audit 6373 E4, task 3812): TOPO_MAX counted offers, and 20,000 offers
        # of 64 kB were 1.3 GB. The sizes are summed from the per-offer figure kept at intake (offer_bytes); the sum is
        # only taken once more offers are here than could fit at full size, so an honest map (2 kB offers) never pays it.
        if len(self.topo) > route_selection.TOPO_MAX_BYTES // OFFER_MAX_BYTES:
            size = sum(self.offer_bytes.get(k, OFFER_MAX_BYTES) for k in self.topo)
            if size > route_selection.TOPO_MAX_BYTES:
                keep = {me} | {l.id for l in list(self.links.values())}
                old = sorted((k for k in self.topo if k not in keep), key=lambda k: self.offer_taken.get(k, 0))
                for k in old:   # oldest first until a tenth of the room is free again
                    if size <= route_selection.TOPO_MAX_BYTES * 9 // 10:
                        break
                    size -= self.offer_bytes.get(k, OFFER_MAX_BYTES)
                    del self.topo[k]
                    self.offer_taken.pop(k, None)
        if len(self.offer_bytes) > KNOWN_MAX + TOPO_MAX:
            self.offer_bytes = {k: v for k, v in self.offer_bytes.items() if k in self.topo}
        while len(self.known_offers) > KNOWN_MAX:
            k = next(iter(self.known_offers))
            del self.known_offers[k]
        if len(self.first_seen) > KNOWN_MAX + TOPO_MAX:
            self.first_seen = {k: v for k, v in self.first_seen.items()
                               if k in self.topo or k in self.known_offers or k in self.links}

    def _expire_offers(self, t_now):
        """Orphaned offers (older than 60 s) leave the map. The age counts from the sender's own time, but never from later
        than the moment this node took the offer: an offer stamped in the future (a wrong clock, or on purpose) used to stay
        for ever after its sender was gone (task 61b2); a living sender sends a new one every 5 s anyway."""
        with self.lock:
            for k in [k for k, a in self.topo.items() if k != self.signing_key.id
                      and t_now - min(a["time"], self.offer_taken.get(k, a["time"])) > OFFER_LIFE_S]:
                del self.topo[k]
                self.offer_taken.pop(k, None)
            self.account_unproven.intersection_update(self.topo)

    def _tick(self):
        while self.running:
            self._send_offer()
            self._eco_beat()
            t_now = time.time()
            self._expire_offers(t_now)
            with self.lock:   # old return paths
                for k in [k for k, w in self.circuits.items() if t_now - w["t"] > 600]:
                    del self.circuits[k]
                for k in [k for k, w in self.addr_seen.items() if t_now - w[0] > 60]:
                    del self.addr_seen[k]
                for k in [k for k, w in self.name_seen.items() if t_now - w[0] > 60]:
                    del self.name_seen[k]
            for e in list(self.outbox):
                if e.get("sending"):   # one try at a time: a slow try must not send the message twice
                    continue
                # a growing pause between tries (10 s ... 5 min); the moment the peer shows up in the mesh again ONE try
                # goes out at once, then the pause counts again. Before 16.12. (task b17c, 0.68) a present peer that kept
                # refusing the message was tried every 5 s for days: a route search, an onion over three relays with
                # invoices and a chat.json write each time, which kept the whole mesh busy.
                present = e.get("peer_id") in self.topo or e.get("via") in self.topo
                if present and not e.get("_present"):
                    e["_present"] = True
                elif e.get("_next", 0) > t_now:
                    if not present:
                        e.pop("_present", None)
                    continue
                threading.Thread(target=self._send_chat, args=(e,), daemon=True).start()
            for rid in self.contact_book.offline_fees():   # a request fee checked online meanwhile: secure now
                if self._receipt_secure(rid):
                    self.contact_book.fee_secure(rid)
            for dev in self.contact_book.waiting():   # my requests until the other side confirms them (backoff, mesh/contacts.py)
                if self.contact_book.out_due(dev):
                    threading.Thread(target=self._out_try, args=(dev,), daemon=True).start()
            for dev in self.contact_book.answers_due():   # my yes / no that found no way yet (task 6246)
                threading.Thread(target=self._answer_try, args=(dev,), daemon=True).start()
            for peer in [p for p in list(self.read_out) if not p.startswith("_busy_")]:
                threading.Thread(target=self._send_read, args=(peer,), daemon=True).start()
            self._own_tick()   # chat copies and the contact book for my own devices that were out of reach
            self._stake_live_tick()   # «stake:live»: my statement stays fresh (task 4616)
            self._stake_retry_tick()  # parked stake statements whose money is here by now (task 532c)
            until = self.cfg.get("until")
            if until and t_now > until:
                self.event("end", "run time over, node is shutting down")
                self.save_ledger()
                os._exit(0)
            time.sleep(5)

    # ---------- Updates: versions of anybody, the device's own follow list (docs/UPDATE.md, docs/UPDATE-OPEN.md) ----------
    def _line(self, l):
        """The network line a message came over (Sybil rule: many keys behind one connection are one line)."""
        return self._net_tag(l) or "l:" + l.id

    def _take_manifest(self, m, source=None):
        before = self.updates.target
        if self.updates.offer(m, self._line(source) if source else None):
            self._manifest_changed(source, m)
        elif self.updates.target != before:
            self._peer_update_soon()

    def _take_rebuild(self, r, source=None):
        before = self.updates.target
        if self.updates.add_rebuild(r, self._line(source) if source else None):
            for l in list(self.links.values()):
                if l is not source and l.open:
                    try:
                        l.send({"type": "upd_rebuild", "r": r})
                    except OSError:
                        pass
            if self.updates.target != before:
                self._peer_update_soon()

    def _send_versions(self, l):
        """A new neighbour gets every version this node knows (nodes up to 0.58 take only the ones of the first publisher,
        the others fail their check there), every rebuild note and every key retirement."""
        for x in list(self.updates.versions.values()):
            l.send({"type": "manifest", "m": x["m"]})
        for r in self.updates.notes():
            l.send({"type": "upd_rebuild", "r": r})
        for r in self.updates.retirements():
            l.send({"type": "upd_retire", "r": r})

    def _take_retire(self, r, source=None):
        """«This key signs no more versions» (mesh/update.py sign_retire): kept, passed on once to every other neighbour."""
        before = self.updates.target
        if self.updates.take_retire(r):
            self.event("update", f"publisher key {update.short(r.get('pub', ''))} retired"
                                 + (f", it names {update.short(r['successor'])} as its successor (follow it with a tap)" if r.get("successor") else ""))
            for l in list(self.links.values()):
                if l is not source and l.open:
                    try:
                        l.send({"type": "upd_retire", "r": r})
                    except OSError:
                        pass
            if self.updates.target != before:
                self._peer_update_soon()

    def _manifest_changed(self, source=None, m=None):
        """A new version (m) or a new target: tell the neighbours, load what this device follows. Nobody is cut off."""
        m = m or self.updates.manifest
        for l in list(self.links.values()):
            if l is not source and l.open and m:
                try:
                    l.send({"type": "manifest", "m": m})
                except OSError:
                    pass
        self._peer_update_soon()

    def update_check(self):
        """«Check now»: looks for a newer signed release on every way this device has and returns the update state.
        1. Release holder (config update_dir): reads the folder again, so a release put there later is taken without a restart.
        2. update_url (only with the Internet as a transport): fetches the manifest and the checked file.
        3. Neighbours over BYTE: asks them for the file of the known manifest (the usual way; no server, nothing online).
        Without any source the state says so; a device with no update_url is the normal case, not an error."""
        news = False
        if self.cfg.get("update_dir"):
            try:
                news = self.updates.load_release(self.cfg["update_dir"])
            except (OSError, ValueError) as e:
                self.updates.error = f"update_dir: {e}"
        url = self.cfg.get("update_url")
        if url and not self.internet_transport:
            self.updates.error = "Internet as a transport is off: updates come only from BYTE neighbours"
        elif url:
            try:
                news = self.updates.fetch(url) or news
                self.updates.download(url, os.path.join(self.data_dir, "update"))
            except Exception as e:   # noqa: BLE001
                self.updates.error = str(e)
        if self.updates.github_on:   # the GitHub releases as a second source (task 8e40): the switch is the user's, off by default
            if not self.internet_transport:
                self.updates.github_last = {"t": int(time.time()), "error": "Internet as a transport is off"}
            else:
                try:
                    base = self.updates.fetch_github()
                    if base and self.updates.wanted():
                        news = True
                        self.updates.download(base, os.path.join(self.data_dir, "update"))
                except Exception:   # noqa: BLE001  github_last names it; the BYTE neighbours stay the way
                    pass
        if url or self.updates.github_on:
            pass
        elif not self.updates.body:
            self.updates.error = "no release known yet: it comes from one of your devices over BYTE"
        elif self.updates.error in ("no update_url configured", "no release known yet: it comes from one of your devices over BYTE"):
            self.updates.error = None
        if news:
            self._manifest_changed()
        else:
            self._peer_update_soon()
        return self.updates.state()

    def update_api(self, path, d):
        """POST /api/update/<what>: the user's own choices (follow, pick, install, skip, auto, gift) and own rebuilds."""
        u, what = self.updates, path.rsplit("/", 1)[-1]
        if what == "follow":   # {"id", "on", "label"?}: follow a publisher or builder for updates, or stop
            u.set_follow(str(d.get("id", "")), bool(d.get("on", True)), str(d.get("label", "")))
        elif what == "nobody":   # the user's choice: follow nobody, every version is «not checked», all by hand
            u.follow_nobody()
        elif what == "keep":   # the user's first-start choice: keep the start list as the own list
            u.keep_start()
        elif what == "choose":   # {"version": id or null}: pick a version by hand (after the app's warning for «not checked»)
            u.choose(d.get("version") or None)
        elif what == "install":   # {"version"?}: the user's tap «Install»
            u.install(d.get("version") or None, os.path.join(self.data_dir, "update"))
        elif what == "skip":
            u.skip_version(str(d.get("version", "")))
        elif what == "auto":   # {"mode": "off" | "recommended"}
            u.set_auto(d.get("mode"))
        elif what == "gift":   # {"gift": "everyone" | "contacts" | "own" | "off"}: whom this device gives copies to
            u.set_gift(d.get("gift"))
        elif what == "github":   # {"on": bool}: also ask the GitHub releases (task 8e40); switched on, it asks at once
            u.set_github(bool(d.get("on")))
            if u.github_on:
                self._update_tick_ensure()
        elif what == "beta":   # {"on": bool} «Receive beta versions» (task de75): on takes pre-releases too; asks at once
            if not isinstance(d.get("on"), bool):
                raise ValueError("beta: {\"on\": true | false}")
            u.set_beta(d["on"])
            if u.github_on:
                threading.Thread(target=self.update_check, daemon=True).start()
        elif what == "retire":   # {"r": a signed retirement (tools/retire_key.py)} or {"successor"?, "note"?}: THIS node's key retires
            r = d.get("r") if isinstance(d.get("r"), dict) else update.sign_retire(self.signing_key, d.get("successor") or None, d.get("note", ""))
            if not update.check_retire(r):
                raise ValueError("retirement: bad signature or form")
            self._take_retire(r)
        elif what == "rebuild":   # {"version", "files": {platform: sha256, "source": sha256}, "reviewed"}: I built it myself
            r = u.sign_rebuild(self.signing_key, str(d.get("version", "")), dict(d.get("files") or {}), bool(d.get("reviewed")))
            for l in list(self.links.values()):
                if l.open:
                    try:
                        l.send({"type": "upd_rebuild", "r": r})
                    except OSError:
                        pass
        else:
            raise ValueError("unknown update action")
        self._peer_update_soon()
        return u.state()

    # ---------- Update over a BYTE link (no internet, no server: a neighbour that holds the checked file serves it) ----------
    def _peer_update_soon(self):
        if self.updates.wanted() and self.updates.release_dir:   # the release holder itself: its own folder has the file
            try:
                if self.updates.take_local(os.path.join(self.data_dir, "update")):
                    self.event("update", f"update {update.version_name(self.updates.body['latest_app'])} taken from the own release folder and checked")
                    return
            except OSError as e:
                self.updates.error = str(e)
        if self.updates.wanted() and not self._upd_busy.locked() and self.cfg.get("update_over_mesh", True):
            threading.Thread(target=self._peer_update, daemon=True).start()

    def _upd_sources(self):
        """Open links that may serve this device's update: not the slow voice way; config update_from "own" = own devices only."""
        own = self.own.members() if self.cfg.get("update_from") == "own" else None
        return [l for l in list(self.links.values()) if l.open and l.kind != "call" and (own is None or l.id in own)]

    def _upd_relay_sources(self):
        """Devices that are not neighbours but reachable over relays (a hotspot hub in between, owner 15.12.: Phone A saw only
        the hub, which did not hold the file). Own devices and contacts first, then the rest of the network map; at most 8."""
        if self.cfg.get("update_over_relays", True) is False:
            return []
        me, direct = self.signing_key.id, {l.id for l in self._upd_sources()}
        own = set(self.own.members())
        if self.cfg.get("update_from") == "own":
            cands = [k for k in own if k in self.topo]
        else:
            cands = list(self.topo)
        cands = [k for k in cands if k != me and k not in direct]
        cands.sort(key=lambda k: (k not in own, not self.contact_book.is_accepted(k)))
        return [("relay", k) for k in cands[:8]]

    def upd_source_label(self, dev):
        """Who the update comes from, as the app may show it: never the network name of a stranger (owner 15.12.: anonymity,
        no list of people nearby). own = one of my devices, contact = a contact (its name from MY contact book), other."""
        if dev in self.own.members():
            return {"via": "own"}
        if self.contact_book.is_accepted(dev):
            return {"via": "contact", "name": (self.contact_book.items.get(dev) or {}).get("name", "")}
        return {"via": "other"}

    def _peer_update(self):
        """Loads the file of the signed manifest piece by piece (mesh/transfer.py): every piece checked on arrival, the part
        and its piece list stay on disk, a broken link or a restart continues at the missing pieces, the neighbours that hold
        the file take turns, and when no neighbour has it, devices over relays are asked. At the end the SHA-256 of the
        signed manifest decides (UpdateState.accept)."""
        if not self._upd_busy.acquire(blocking=False):
            return
        try:
            b, art = self.updates.body, self.updates.artifact()
            if not b or not art:
                return
            size, vid, plat = art[2], b["id"], self.updates.platform
            src = self._upd_src
            if getattr(src, "serial", None) != vid:
                src = self._upd_src = transfer.Sources()
                src.serial = vid

            def on_piece(dev, got):
                self.updates.peer = dict(self.upd_source_label(dev) if dev else {}, got=got, size=size)

            tmp = self._upd_pull(plat, art[1], size, "apk" if art[3] == "apk" else "zip", src, self.updates.wanted, on_piece)
            if tmp and self.updates.accept(tmp, os.path.join(self.data_dir, "update")):
                self.updates.error = None
                self.event("update", f"update {update.version_name(b['latest_app'])} loaded over BYTE and checked")
        finally:
            self._upd_busy.release()
            self.updates.peer = None

    def _upd_pull(self, plat, sha, size, ext, src, wanted, on_piece=None, own=True):
        """Pieces of one file of the signed release from the neighbours that hold it, then from devices over relays. The
        finished file (whole SHA-256 checked) or None. own=False: a file this node only hands on, no error in the app."""
        b = self.updates.body
        serial, vid = b["serial"], b["id"]
        pf = transfer.PieceFile(os.path.join(self.data_dir, "update", f"byte-{plat}-{b['latest_app']}.{ext}.mesh"),
                                size, sha, update.PART)
        if on_piece:
            on_piece(None, pf.got())

        def keys():
            # relays are paid: only the own update the user asked for may cost money; a file this node merely hands on for
            # a neighbour (own=False, _seed) comes from direct links or not at all (until 0.116 a free `upd_get` of any
            # neighbour made this node fetch a whole release over paid relays for a stranger, task dc24)
            return [l.id for l in self._upd_sources()] + (self._upd_relay_sources() if own else [])

        def fetch(k, i):
            if isinstance(k, tuple):
                return self._upd_fetch_relay(k[1], serial, plat, i, vid, own)
            l = self.links.get(k)
            if l is None or not l.open:
                return None
            return self._upd_fetch_link(l, serial, plat, i, vid)

        def piece(k, i):
            if on_piece:
                on_piece(k[1] if isinstance(k, tuple) else k, pf.got())

        ok = transfer.pull(pf, src, keys, fetch, piece,
                           stop=lambda: not self.running or not wanted() or self.updates.target != vid)
        if not ok:
            if pf.got() and own:
                self.updates.error = f"update loaded {pf.got() * 100 // size} %: it continues when a source is reachable again"
            return None
        tmp = pf.finish(src)   # a whole-file mismatch rests every source that delivered a piece (transfer.py, task dc24)
        if not tmp and own:
            self.updates.error = "the loaded file did not match the signed release: it is loaded again"
        return tmp

    def _seed_soon(self, plat):
        """A neighbour asked for a file of the current release this node does not hold (another platform, or its own version
        installed without the file): load it once, checked against the signed SHA-256, and hand it on from then on, like a
        torrent. So an update walks over every device of a chain, also over a computer between two phones (owner 15.12.)."""
        if (plat not in update.PLATFORMS or plat in self._seed_busy or self.cfg.get("update_seed", True) is False
                or self.cfg.get("update_over_mesh", True) is False or not self.updates.entry(plat)
                or (plat == self.updates.platform and self.updates.wanted())   # the own update loads anyway
                or self.updates.local_file(plat)):
            return
        self._seed_busy.add(plat)
        threading.Thread(target=self._seed, args=(plat,), daemon=True).start()

    def _seed(self, plat):
        try:
            vid = self.updates.target
            _url, sha, size = self.updates.entry(plat)
            src = self._seed_src.get(plat)   # kept per platform: a source whose pieces broke the whole file stays rested
            if getattr(src, "serial", None) != vid:
                src = self._seed_src[plat] = transfer.Sources()
                src.serial = vid
            tmp = self._upd_pull(plat, sha, size, "apk" if plat == "android" else "zip", src,
                                 lambda: self.updates.target == vid and not self.updates.local_file(plat),
                                 own=False)
            if tmp and self.updates.keep_for_others(tmp, plat):
                self.event("update", f"update {update.version_name(self.updates.body['latest_app'])} for {plat} loaded over BYTE "
                                     "and checked: handed on to the neighbours from now on")
        except Exception as e:   # noqa: BLE001
            self.event("error", f"update for {plat}: {e}")
        finally:
            self._seed_busy.discard(plat)

    def _upd_fetch_link(self, l, serial, plat, i, vid=None):
        """One piece from a neighbour (upd_get/upd_part, offsets in update.PART). (raw, sha or None) or None. The limit
        counts from the last sign of life of the link, not from the ask: a 192 KB piece over Bluetooth (~13 kB/s, Phone A
        Phone A 15.12.) takes longer than 20 s, and it was still arriving when the receiver gave up on it."""
        off = i * update.PART
        key = (l.id, serial, plat, off)
        w = {"ev": threading.Event(), "data": None, "h": None}
        self._upd_waits[key] = w
        try:
            l.send(dict({"type": "upd_get", "s": serial, "p": plat, "o": off}, **({"v": vid} if vid else {})))
            limit, t0 = float(self.cfg.get("update_part_wait_s", 20)), time.time()
            while not w["ev"].wait(0.5):
                if not l.open or time.time() - max(t0, l.last_rx) > limit or time.time() - t0 > 30 * limit:
                    return None
            if not w["data"]:
                return None
            return w["data"], w["h"]
        finally:
            self._upd_waits.pop(key, None)

    def _upd_fetch_relay(self, dev, serial, plat, i, vid=None, own=True):
        """One piece over relays (onion kind "update"): paid to the relays like every delivery, the holder takes nothing.
        The Relays setting first; when no chain of that length exists, the shortest route: the piece is the same signed
        public file for everybody and tells nothing about the user. With the factory setting (3 relays) a small network had
        no route at all and the update never came (Phone A at 0.58 behind the hotspot of a 0.57 phone, 15.12., f678)."""
        target = {"type": "update", "node": dev}
        r = self.routes_for("send", target, update.PART)
        w = r.get("chosen") or self.routes_for("send", target, update.PART, relays=0).get("chosen")
        if not w:
            return None
        dest_price = w["rate"] - sum(int(self.topo[h].get("price", 0)) for h in w["hops"][:-1])
        try:
            head, raw, _stat = self.request(w["hops"], max(0, dest_price), dict({"kind": "update", "s": serial, "p": plat, "o": i * update.PART}, **({"v": vid} if vid else {})),
                                            update.PART + 4096, time_limit=60)
        except ValueError as e:
            # no credit: a balance below one piece over the relays stopped every round in silence and the app showed
            # «Loading» for ever (Phone A, 30 102 BYTE for 22 MB at 1.01 BYTE per byte, 15.12., task 605f)
            if own and str(e).startswith("Balance is not enough"):
                art = self.updates.artifact()
                self.updates.error = (f"the update over relays costs about {units.fmt(w['rate'] * (art[2] if art else update.PART))} "
                                      "BYTE, more than the balance here: it comes free from a device that is directly connected")
            raise
        if not head.get("ok") or not raw:
            return None
        return raw, head.get("h")

    def _upd_get_soon(self, l, h):
        """A neighbour asks a piece for free. The giver decides whom it gives to (Settings > Updates «Give copies»:
        everyone / contacts / own devices / off, owner 15.12.2026 18:23); own devices always. Pieces wait in the giver's
        order (versions.GiftQueue: first copies of a line before repeats, then who asked first; no limit, no period), at
        most one leaves per link at a time, each in its own thread, never from the reader of the link (15.12., task f678).
        A neighbour that asks again for a piece that waits or leaves right now gets it once."""
        key = (l.id, h.get("s"), h.get("p"), h.get("o"))
        if key in self._upd_serving:
            return
        accepted = {k for k, v in list(self.contact_book.items.items()) if (v or {}).get("state") == "accepted"}
        if versions.may_gift({"gift": self.updates.gift}, l.id, own=set(self.own.members()), contacts=accepted) is None:
            l.send({"type": "upd_part", "s": h.get("s"), "p": h.get("p"), "o": h.get("o"), "n": 0})
            return
        self._upd_serving.add(key)
        line = "own" if l.id in self.own.members() else self._line(l)
        with self._gift_lock:
            self._gifts.ask(line, (l, h, key), (h.get("v") or h.get("s"), h.get("p"), h.get("o")))
        self._gift_pump()

    def _gift_pump(self):
        with self._gift_lock:
            while True:
                w = self._gifts.next(skip=lambda item: item[0].id in self._gift_busy)
                if w is None:
                    return
                line, (l, h, key), piece = w
                self._gift_busy.add(l.id)
                threading.Thread(target=self._gift_serve, args=(line, l, h, key, piece), daemon=True).start()

    def _gift_serve(self, line, l, h, key, piece):
        try:
            if l.open:
                self._upd_get(l, h)
        except OSError:
            pass
        except Exception as e:   # noqa: BLE001
            self.event("error", f"message upd_get from {l.peer['name']}: {e}")
        finally:
            with self._gift_lock:
                self._gifts.gave(line, piece)
                self._gift_busy.discard(l.id)
            self._upd_serving.discard(key)
            self._gift_pump()

    def _upd_get(self, l, h):
        r = self.updates.read_part(h.get("s"), h.get("p"), h.get("o"), h.get("v"))
        if r is None:
            b = self.updates.body
            if b and (h.get("v") == b["id"] or (not h.get("v") and h.get("s") == b["serial"])):
                self._seed_soon(h.get("p"))   # not here yet: load it once and hand it on
            l.send({"type": "upd_part", "s": h.get("s"), "p": h.get("p"), "o": h.get("o"), "n": 0})
        else:   # "h": SHA-256 of the piece, checked by the receiver before writing (older receivers ignore it)
            raw = r[0]
            if l.kind in SLOW_UPD_KINDS and int((l.version or {}).get("app", 0) or 0) < update.TRANSFER_APP:
                # a receiver before 0.47 continues at offset+len and starts from zero after any break: over Bluetooth a
                # 192 KB send held the link past its 15 s limit (Phone A 0.44, 15.12.), small pieces keep it alive
                raw = raw[:SLOW_UPD_PART]
            l.send({"type": "upd_part", "s": h.get("s"), "p": h.get("p"), "o": h.get("o"), "n": r[1],
                    "h": hashlib.sha256(raw).hexdigest()}, raw)

    def _upd_part(self, l, h, raw):
        w = self._upd_waits.get((l.id, h.get("s"), h.get("p"), h.get("o")))
        if w:
            w["data"] = raw if h.get("n") else None
            w["h"] = h.get("h") if isinstance(h.get("h"), str) else None
            w["ev"].set()

    def _update_tick_ensure(self):
        """The periodic check (every update_check_s) runs once GitHub is switched on at runtime too, not only when it was on
        at start (task 1084); already running, it checks once now."""
        if getattr(self, "_update_ticking", False):
            threading.Thread(target=self.update_check, daemon=True).start()
            return
        self._update_ticking = True
        threading.Thread(target=self._update_tick, daemon=True).start()

    def _update_tick(self):
        while self.running:
            self.update_check()
            time.sleep(int(self.cfg.get("update_check_s", 6 * 3600)))

    def internet_check(self) -> bool:
        """Is this device's own internet usable for pages right now: a TCP connection to 1.1.1.1 AND a name lookup (a box
        with a route but no DNS is no gateway, task e4bf). Tests override it on the instance."""
        try:
            socket.create_connection(("1.1.1.1", 443), timeout=4).close()
        except OSError:
            return False
        return internet_exit.names_resolve()

    def _online_tick(self):
        while self.running:
            t_in = time.time()
            if self.internet_up is True and t_in - self.__dict__.get("_inet_t", 0) < ONLINE_QUIET_S:
                on = True   # up and checked a minute ago: no new connection to 1.1.1.1 (a modem wake-up) yet
            else:
                on = self.internet_check()
                self._inet_t = t_in
            if on != self.internet_up:
                self.internet_up = on
                self.event("internet", "internet up" if on else "internet down")
                if self.exit_on():   # the offer's exit says `up`: tell the neighbours at once, not with the next offer
                    try:
                        self._send_offer()
                    except Exception:   # noqa: BLE001
                        pass
            if self.ledger:   # my signed list head to the neighbours: their witness of my list (mesh/witness.py)
                self._send_head()
                self._ask_vouch()   # receipts without a chip that still lack countersignatures
                if self.online:
                    self._waiting_accepted(self.ledger.check_waiting(True))
                try:   # confirmers: certificates for waiting offline payments, the checkpoint of this epoch, open rounds
                    self._ask_checkpoint()
                    self._ask_certs_for_waiting()
                    self._ask_history_for_waiting()   # a linked payer is asked for the history a waiting payment lacks (task 4357)
                    self._note_uncovered()
                    self._checkpoint_round()
                    self._round_round()
                    threading.Thread(target=self._names_certify_tick, daemon=True).start()
                    if self.free_name_auto and not self.__dict__.get("_free_name_tried"):
                        self._free_name_tried = True
                        threading.Thread(target=self.names_free, daemon=True).start()
                except Exception as e:   # noqa: BLE001
                    self.event("error", f"confirmers: {e}")
                for rid, p in list(self.pay_out.items())[-50:]:   # my offline payments: ask a direct neighbour for free
                    if p.get("state") == balance.OFFLINE and p.get("to_node") in self.links:
                        try:
                            self.pay_check(rid, auto=True)
                        except Exception:   # noqa: BLE001
                            pass
            self._upd_tries = getattr(self, "_upd_tries", 0) + 1
            if self._upd_tries % 3 == 0:   # every minute: a wanted update file is asked again from the neighbours (a link that failed earlier)
                self._peer_update_soon()
            time.sleep(20)

    # ---------- Messages ----------
    def same_network(self, l) -> bool:
        """The neighbour's offer names my network (a node before 0.64 names none: the old test network)."""
        if not self.ledger:
            return False
        a = self.topo.get(l.id) or self.known_offers.get(l.id) or {}
        return a.get("network") == self.ledger.network

    def _message(self, l, header, raw):
        type_ = header.get("type")
        if type_ in NET_BOUND and not self.same_network(l):
            return   # data of another network (mesh/network.py): never mixed into mine
        if type_ == "ping":   # a heartbeat answer never waits for a busy link: the reader would read nothing meanwhile (task f678)
            if isinstance(header.get("t"), (int, float)) and header.get("nr") == "hb":
                # the neighbour's clock in its heartbeat (sent «now» on its side): how far its clock is from mine, give or
                # take the one-way delay (seconds); status.clock says when the neighbours agree that mine is off (task 909d, N7)
                l.clock_off = float(header["t"]) - time.time()
            l.send({"type": "pong", "t": header["t"], "nr": header["nr"]}, wait=header.get("nr") != "hb")
        elif type_ == "pong":
            if header.get("nr") == "hb":   # heartbeat answer: receive() already noted the sign of life
                if isinstance(header.get("t"), (int, float)):   # my own clock in the ping: the round trip of the way
                    self.note_rtt(l, time.time() - header["t"])
                return
            if hasattr(l, "_measure_times"):
                l._measure_times[header["nr"]] = time.time()
                l._measure_event.set()
        elif type_ == "offers":
            self._take_offers(l, header.get("list", []))
        elif type_ == "pace":   # the neighbour's sign-of-life beat and whether its link spares the battery (task 5ad1)
            hb = header.get("hb")
            if isinstance(hb, (int, float)) and not isinstance(hb, bool) and 0 < hb <= 120:
                l.peer_hb = float(hb)
            l.peer_eco = header.get("eco") is True
        elif type_ == "hub":   # the hotspot device in the middle relays for its clients (mesh/hub.py)
            self.hub.on_message(l, header)
        elif type_ == "bt_addr":   # the neighbour's Bluetooth address (mesh/bt_rfcomm.py)
            rf = getattr(self.nearby, "rfcomm", None)
            if rf is not None:
                rf.learn(header.get("mac"), l.id, l.peer.get("name", ""))
        elif isinstance(type_, str) and type_.startswith("call_"):
            self.calls.on_message(l, header, raw)
        elif type_ == "ledger":
            self._ledger_list(l, header.get("entries", []))
        elif type_ == "head":   # a neighbour's signed list head (mesh/witness.py)
            self._head(l, header)
        elif type_ == "proofs":   # fraud proofs (mesh/fraud.py)
            self._proofs(l, header)
        elif type_ == "stake":    # stake statements of confirmers (mesh/notary.py)
            self._stake_msg(l, header)
        elif type_ == "stake_ack":   # a neighbour parks or counts my statement (task a256)
            self._stake_ack_msg(l, header)
        elif type_ == "attest":   # Android key attestation records: one place per phone (mesh/attest.py)
            self._attest_msg(l, header)
        elif type_ == "tpm_bind":   # stamped TPM purse bindings (mesh/tpmchip.Book, task 96c3)
            self._tpm_bind_msg(l, header)
        elif type_ == "beacon":   # round beacon: commitments and reveals of the relays (mesh/rounds.py)
            self.rounds.on_message(l, header)
        elif type_ == "slashes":  # proofs against double-voting confirmers
            self._slashes_msg(l, header)
        elif type_ == "vote_ask":   # somebody collects votes for a receipt (or a checkpoint)
            self._vote_ask(l, header)
        elif type_ == "vote":
            self._vote(l, header)
        elif type_ == "cert":       # certificates: the confirmers settled these receipts
            self._cert_msg(l, header)
        elif type_ == "checkpoint":
            self._checkpoint_msg(l, header)
        elif type_ == "checkpoint_ask":   # a neighbour without a checkpoint asks for mine (task 5874)
            if self.ledger and self.ledger.checkpoint:
                l.send({"type": "checkpoint", "cert": self.ledger.checkpoint})
            if self.ledger and getattr(self, "rounds", None) and type(header.get("since")) is int:
                # ... and for the certified rounds it lacks, from round 0, out of my archive (task 909d): it mints them
                # itself and checks my checkpoint against the committee it derives; `hist` = not passed on by it
                for c in self.rounds.archived(header["since"], header.get("have") or []):
                    l.send({"type": "round", "cert": c, "hist": True})
        elif type_ == "round":      # the confirmers' certificate of a round's inputs (mesh/rounds.py, audit K4)
            self._round_msg(l, header)
        elif type_ == "ledger_ask":   # a neighbour started its ledger over (task 4357): the fresh-link pages again
            self._ledger_ask_msg(l, header)
        elif type_ == "history_ask":  # the recipient of a waiting payment asks me, the payer, for my purse history (task 4357)
            self._history_ask_msg(l, header)
        elif type_ == "vouch_ask":
            self._vouch_ask(l, header)
        elif type_ == "pay_ok":   # the recipient of one of my payments holds it as secure now (owner 14.12. 18:14)
            self._pay_ok(l, header)
        elif type_ == "vouch_reply":
            self._vouch_reply(l, header)
        elif type_ in ("search_query", "search_reply", "sh_receipt"):
            self.finder.on_message(l, header)
        elif isinstance(type_, str) and type_.startswith("sh_"):
            self.shares.on_message(l, type_, header, raw)
        elif type_ == "addresses":
            self._take_addresses(l, header.get("cards", []))
        elif type_ == "manifest":
            self._take_manifest(header.get("m"), l)
        elif type_ == "upd_rebuild":   # «I built version X and got these hashes» (mesh/versions.py)
            self._take_rebuild(header.get("r"), l)
        elif type_ == "upd_retire":   # «this publisher key signs no more versions» (mesh/update.py, variant B)
            self._take_retire(header.get("r"), l)
        elif type_ == "rule_signal":   # a confirmer carries these ledger rules (mesh/versions.py, active with > 2/3 stake)
            self._take_signal(header.get("s"), l)
        elif type_ == "upd_get":
            self._upd_get_soon(l, header)
        elif type_ == "upd_part":
            self._upd_part(l, header, raw)
        elif type_ == "addr_query":
            self._addr_query(l, header)
        elif type_ == "idcards":   # identity cards: the short addresses three-words.id.byte and their paths (mesh/identity.py)
            self._take_idcards(l, header.get("cards", []))
        elif type_ == "idcard_query":
            self._idcard_query(l, header)
        elif type_ == "idcard_reply":
            self._idcard_reply(l, header)
        elif type_ == "own_chat":   # chat entries and the contact book from one of my own devices (mesh/idnode.py)
            self._own_chat_in(l.id, header)
        elif type_ == "addr_reply":
            self._addr_reply(l, header)
        elif type_ == "names":
            self._take_names(l, header.get("recs", []))
        elif type_ == "name_certs":   # certified name records (the confirmers settled these slots)
            self._name_certs_msg(l, header)
        elif type_ == "names_query":
            self._names_query(l, header)
        elif type_ == "names_reply":
            self._names_reply(l, header)
        elif type_ == "seller_cards":   # seller cards and ratings by gossip (mesh/seller.py): new ones go on to the other neighbours
            self._seller_take(l, header)
        elif type_ == "seller_query":   # «what do you know about seller X?» (a buyer who just scanned a request)
            self._seller_query(l, header)
        elif type_ == "seller_reply":
            self._seller_reply(l, header)
        elif type_ == "own_ask":
            nonce = str(header.get("nonce", ""))[:40]
            inv = self.own.check_invite(nonce, l.id, str(header.get("proof", ""))) if header.get("proof") else None
            if header.get("proof") and not inv:
                return      # an invitation of somebody else, sent to every neighbor: not a request for this device
            self.own.asked_by(l.id, str(header.get("name", ""))[:40], str(header.get("os", ""))[:20], nonce)
            if inv and inv[1]:      # QR: the owner handed it out here, consent enough; a short code still needs the click
                self.own.use_invite(inv[0])
                cert, certs, revokes = self.own.grant(l.id)
                l.send({"type": "own_grant", "cert": cert, "certs": certs, "revokes": revokes})
                self.event("own", f"{l.peer['name']} joined with the QR code")
        elif type_ == "own_grant":
            try:
                cert = self.own.accept_grant(header["cert"], header.get("certs", []), header.get("revokes", []), l.id)
            except ValueError as e:
                self.event("own", f"Joining {l.peer['name']} failed: {e}")
                return
            l.send({"type": "own_done", "cert": cert})
            self.event("own", f"{l.peer['name']} added this device to its devices")
        elif type_ == "own_done":
            c = header.get("cert") if isinstance(header.get("cert"), dict) else {}
            # only the certificate this device issued for this very neighbour (own_grant): anything else from any link
            # was merged before, so a stranger could fill the list (wallet audit 22.12.2026, task eedf)
            if c.get("device") == l.id and c.get("by") == self.signing_key.id and self.own.merge([c], []):
                self.event("own", f"{l.peer['name']} is now one of my devices")
                self._own_sync()
        elif type_ == "own_sync":
            n_rev = len(self.own.revokes)
            if l.id in self.own.members() and self.own.merge(header.get("certs", []), header.get("revokes", [])):
                if len(self.own.revokes) > n_rev:
                    self.p2p.rotate()   # a device left the group: it must not keep the internet-way secret
                self._own_sync()
                self._p2p_sync()
        elif type_ == "p2p_sync":   # internet way: addresses and group secret, between own devices only (mesh/p2p.py)
            if self.p2p.on_sync(l, header, l.id in self.own.members()):
                self._p2p_sync()   # I took over the older secret: my other devices get it too
        elif type_ == "p2p_meet":   # a neighbour with a reachable connection: a meeting point for the internet way
            self.p2p.learn_meet(header.get("eps") or [], l.id)
        elif isinstance(type_, str) and type_.startswith("contact_"):
            self._contact_message(l, type_, header)
        elif type_ == "visible":   # «Visible to people nearby» of an older node (gone since 15.12.): ignored, nothing kept
            pass
        elif type_ == "data":
            self._data(l, header, raw)
        elif type_ == "reply":
            self._reply(l, header, raw)
        elif type_ == "error":
            self._error_back(l, header)
        elif type_ == "stored":
            self._stored(l, header)
        elif type_ == "invoice":
            self._invoice(l, header)
        elif type_ == "payment":
            self._payment_received(l, header)

    # ---------- own devices ----------
    def _p2p_sync(self, only=None):
        """Tells my own devices among the neighbours my internet addresses and the group secret (mesh/p2p.py)."""
        members = self.own.members()
        if not members:
            return
        for x in ([only] if only else list(self.links.values())):
            if x.open and x.id in members:   # the secret never goes to anybody else
                try:
                    x.send(self.p2p.sync_message())
                except OSError:
                    pass

    def _own_sync(self, only=None):
        """Hands the pairing certificates to the member devices among my neighbors (the others never see them)."""
        members = self.own.members()
        if not members:
            return
        certs, revokes = self.own.snapshot()
        told = set(members) | {r["device"] for r in revokes}      # a removed device hears of its removal, too
        for x in ([only] if only else list(self.links.values())):
            if x.open and x.id in told:
                try:
                    x.send({"type": "own_sync", "certs": certs, "revokes": revokes})
                except OSError:
                    pass

    def own_status(self):
        with self.lock:
            members = self.own.members()
            now = time.time()
            direct = {l.id: l for l in self.links.values() if l.open}
            def online(i):
                return i == self.signing_key.id or i in direct or (i in self.topo and now - self.topo[i].get("time", 0) < 20)
            place_of = self._relay_place_of()
            def chip(i):
                """Does this device hold a verified chip place (so it is drawn as a relay and earns the round reward)?
                True / False, None while nothing is known about it here (not in the map). owner 25.12.2026 (task 16d3):
                My devices listed six devices «connected» while only two could relay; the card now says which."""
                if i == self.signing_key.id:
                    return bool(self._cached("place", 5, self.place_state).get("own_place"))
                if i not in self.topo:
                    return None
                return bool(privacymod.chip_place(self.topo[i], place_of))
            devices = [{"id": i, "name": c["name"], "os": c["os"], "self": i == self.signing_key.id, "online": online(i),
                        "root": bool(c.get("root")),   # the first device: it alone adds and removes (owndevices.py)
                        "chip": chip(i),
                        "address": (direct[i].address.rsplit(":", 1)[0] if i in direct else None)} for i, c in members.items()]
            near = []    # no list of devices nearby (owner 15.12. 01:26): an own device joins by QR code or short code
        asked_me, asked = self.own.pending()
        group = self.own.group()
        # `wallet` = the group's name (the account of the first device), kept for older apps; the group shares NO money:
        # every device keeps its own account, key and balance (wallet audit 22.12.2026, task eedf; `shared_money` says so)
        return {"group": group, "wallet": group, "wallet_balance": (self.ledger.balance(group) if group and self.ledger else None),
                "shared_money": False,
                "id": self.signing_key.id, "name": self.name, "devices": devices, "near": near, "root": self.own.is_root(),
                "requests": asked_me, "waiting": asked}

    def own_ask(self, to):
        with self.lock:
            l = self.links.get(to)
        if not l or not l.open:
            raise ValueError("This device is not a neighbor right now")
        nonce = random_bytes(8).hex()
        self.own.ask(to, nonce)
        l.send({"type": "own_ask", "name": self.name, "os": platform.system().lower(), "nonce": nonce})
        return self.own_status()

    def _lan_addresses(self):
        """host:port pairs a device in the same Wi-Fi can dial to reach this node."""
        ips = set()
        try:
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.connect(("10.255.255.255", 1))
            ips.add(u.getsockname()[0])
            u.close()
        except OSError:
            pass
        out = []
        for h in self.cfg.get("listen", []):
            for ip in (ips if h["host"] in ("0.0.0.0", "") else [h["host"]]):
                out.append(f"{ip}:{h['port']}")
        return out

    def own_invite(self, qr=True):
        """Invitation for a device that is not a neighbor yet: QR text (carries the address, joins without a second
        click) or a short code of 8 characters (for neighbors, the owner confirms here)."""
        secret = self.own.invite(qr)
        out = {"qr": qr, "expires_in": owndevices.INVITE_TTL}
        if qr:
            addrs = ','.join(self._lan_addresses())
            out["text"] = f"byte-own:1:{self.signing_key.id}:{addrs}:{secret}"
            # the same invitation as a link: opened on the other device (Android: a tap on it opens BYTE, or a tool sends
            # it to the app), it joins like the QR code without typing (task cb9a, 21.12.2026)
            out["link"] = f"byte://own/1/{self.signing_key.id}/{addrs}/{secret}"
        else:
            out["code"] = f"{secret[:4]}-{secret[4:]}"
        return out

    def _dial_once(self, host, port):
        try:
            c = socket.create_connection((host, int(port)), timeout=6)
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            return
        self._new_link(c, True, "wifi", f"{host}:{port}")

    @staticmethod
    def _own_parse(text):
        """The invitation as typed, scanned or tapped -> ("qr", device id, [host:port, ...], secret) for the QR text /
        link, ("code", None, [], secret) for the 8-character short code. Raises ValueError with the sentence for the page."""
        t = str(text or "").strip()
        if t.startswith("byte://own/"):   # the invitation as a link (own_invite "link"): the same fields, / instead of :
            t = "byte-own:" + ":".join(t[len("byte://own/"):].split("/"))
        if t.startswith("byte-own:"):
            parts = t.split(":")
            if len(parts) < 5:      # byte-own:1:<device>:<host:port,...>:<secret>; the address list may be empty (no listen address)
                raise ValueError("This is not a BYTE invitation")
            ver, dev, addrs, secret = parts[1], parts[2], ":".join(parts[3:-1]), parts[-1]
            if ver != "1" or len(dev) != 64:
                raise ValueError("This is not a BYTE invitation")
            return "qr", dev, [a for a in addrs.split(",") if a][:6], secret
        secret = "".join(ch for ch in t.upper() if ch in owndevices.ALPHABET)
        if len(secret) != 8:
            raise ValueError("The code has 8 characters")
        return "code", None, [], secret

    def own_preview(self, text):
        """Who would get this device (security audit 6373 D5, task 3812): reads the invitation WITHOUT joining, so the
        page can ask «Join the devices of <name>?» first. Scanning a stranger's QR code used to join at once, and the join
        hands chat, contacts, the internet-way secret and the first checkpoint to the inviter. The QR text carries the
        inviter's device id; its name is what this node knows of it (a neighbour, the topology) or its anonymous BYTE
        name (anonname.anon), never a lookup in the network. A short code names no device: it goes to every neighbour."""
        kind, dev, addrs, _secret = self._own_parse(text)
        if kind == "code":
            with self.lock:
                n = sum(1 for l in self.links.values() if l.open)
            return {"kind": "code", "neighbors": n}
        if dev == self.signing_key.id:
            raise ValueError("This is the invitation of this device")
        with self.lock:
            l = self.links.get(dev)
            known = dev in self.links or dev in self.topo
        name = self.name_of(dev) if known else anonname.anon(dev)
        return {"kind": "qr", "device": dev, "short": dev[:8], "name": name, "known": known,
                "reachable": bool(l and l.open), "addresses": addrs, "member": dev in self.own.members()}

    def own_join(self, text):
        """Joins with a QR text or a short code typed in: asks the inviting device with proof of the secret."""
        kind, dev, addrs, secret = self._own_parse(text)
        targets = []
        if kind == "qr":
            if dev == self.signing_key.id:
                raise ValueError("This is the invitation of this device")
            for a in addrs:
                if dev not in self.links and ":" in a:
                    host, port = a.rsplit(":", 1)
                    threading.Thread(target=self._dial_once, args=(host, port), daemon=True).start()
            t0 = time.time()
            while time.time() - t0 < 10 and not (dev in self.links and self.links[dev].open):
                time.sleep(0.2)
            if dev not in self.links or not self.links[dev].open:
                raise ValueError("The inviting device is not reachable (same Wi-Fi?)")
            targets = [dev]
        else:
            with self.lock:
                targets = [i for i, l in self.links.items() if l.open]
            if not targets:
                raise ValueError("No neighbor right now")
        for dev in targets:
            nonce = random_bytes(8).hex()
            self.own.ask(dev, nonce)
            with self.lock:
                l = self.links.get(dev)
            if l and l.open:
                l.send({"type": "own_ask", "name": self.name, "os": platform.system().lower(), "nonce": nonce,
                        "proof": owndevices.invite_proof(secret, nonce, self.signing_key.id)})
        return self.own_status()

    def own_accept(self, dev):
        with self.lock:
            l = self.links.get(dev)
        if not l or not l.open:
            raise ValueError("This device is not a neighbor right now")
        cert, certs, revokes = self.own.grant(dev)
        l.send({"type": "own_grant", "cert": cert, "certs": certs, "revokes": revokes})
        return self.own_status()

    def own_remove(self, dev):
        self.own.revoke(dev)
        self.p2p.rotate()   # the removed device must not keep the internet-way secret (mesh/p2p.py)
        self._own_sync()
        return self.own_status()

    def own_leave(self):
        """This device leaves its group by itself (the way out when the first device is lost; owndevices.leave)."""
        members, group = self.own.members(), self.own.group()
        self.own.leave()
        certs = [c for c in self.own.certs if c["group"] == group]
        revokes = [r for r in self.own.revokes if r["group"] == group]
        for x in list(self.links.values()):   # the members among my neighbours hear it now, the rest by their sync
            if x.open and x.id in members:
                try:
                    x.send({"type": "own_sync", "certs": certs, "revokes": revokes})
                except OSError:
                    pass
        self.p2p.rotate()
        self.event("own", "This device left its group of devices")
        return self.own_status()

    # ---------- contacts: friend requests, the gate for calls and chat (docs/CONTACTS.md) ----------
    def may_talk(self, dev):
        """Calls and chat only between confirmed contacts; own devices always count as contacts."""
        if not self.cfg.get("contacts_only", True):
            return True
        if not dev or self.contact_book.is_blocked(dev):
            return False
        return self.contact_book.is_accepted(dev) or dev in self.own.members() or self.identity_accepted(dev)

    def _contact_accounts(self):
        """Wallet accounts of my contacts and own devices: the only ones whose payments this device takes."""
        devs = [i for i, e in self.contact_book.list().items() if e.get("state") == "accepted"] + list(self.own.members())
        devs += [x for d in list(devs) for x in self.identity_devices(d) if x != d]   # the other devices of each person
        out = set(self.contact_book.accounts())
        out.update(a for a in ((self.topo.get(d) or {}).get("account") for d in devs) if a)
        out.add(self.account.id)
        return out

    def _blocked_accounts(self):
        """Wallet accounts of the devices this device blocked: the only payments it turns away (owner 1.1.2027 15:43:
        BYTE to a @name need no contact any more; chat and calls keep the contact gate, `may_talk`)."""
        devs = [i for i, e in self.contact_book.list().items() if e.get("state") == "blocked"]
        devs += [x for d in list(devs) for x in self.identity_devices(d) if x != d]   # the other devices of that person
        out = {e.get("account") for i, e in self.contact_book.list().items() if e.get("state") == "blocked" and e.get("account")}
        out.update(a for a in ((self.topo.get(d) or {}).get("account") for d in devs) if a)
        return out

    def _receipt_secure(self, rid):
        """A secure payment here (checked online / chip), not an offline payment (owner 14.12. 18:14, task cb43)."""
        ids = getattr(self.ledger, "final_ids", None) if self.ledger else None
        return bool(self.ledger) and rid in (ids if ids is not None else self.ledger.checked)

    # «Visible to people nearby» (14.12. 18:50) is gone (owner 15.12.2026 01:26): a list of who is around destroys the
    # anonymity. Contacts come only by QR code / invitation or BYTE name (@name). The links nearby stay as transport and
    # carry only the anonymous node name and key, never the profile name or picture (docs/CONTACTS.md).
    NEARBY_GONE = "There is no list of people nearby any more: add a contact by QR code, invitation or BYTE name"

    def set_visible(self, minutes):
        raise ValueError(self.NEARBY_GONE)

    def contact_price(self, dev):
        """What a friend request to this device costs (its price; 0 for devices that ask for none or are already known)."""
        st = self.contact_book.state(dev)
        if st in ("accepted", "pending_in") or dev in self.own.members():
            return 0     # a contact, or it asked me first: my request is its yes, nothing to pay
        v = (self.topo.get(dev) or {}).get("contact_fee")
        try:
            return contactsmod.clean_fee(v or 0)
        except (TypeError, ValueError):
            return 0

    def contacts_price(self, text=None, dev=None):
        """For the app before it sends: {"fee", "name", "balance"}; @name resolves to the device that would get the request."""
        t = str(text or "").strip()
        if not dev and t.startswith(names.NICK):
            devs = [d for d in self.nick_devices(t) if d != self.signing_key.id]
            dev = devs[0] if devs else None
        if not dev:
            return {"fee": 0, "name": "", "balance": self._spendable()}
        name = self.name_of(dev)
        fee = self.contact_price(dev)   # no upper limit (15.12. 19:24): `fee_text` stays exact past what a JS number holds
        return {"id": dev, "fee": fee, "fee_text": str(fee), "name": name, "balance": self._spendable()}

    def _spendable(self):
        if not self.ledger:
            return 0
        f = getattr(self.ledger, "available", None)
        return f() if f else self.ledger.balance()

    def _pay_fee(self, dev, nonce, fee):
        """The receipt of a friend request fee to `dev`'s wallet, bound to this request."""
        acct = (self.topo.get(dev) or {}).get("account")
        if not self.ledger or not acct:
            raise ValueError("This device takes no BYTE right now: try again when it is in reach")
        try:
            q = self.ledger.pay(acct, int(fee), contactsmod.fee_reference(nonce))
        except Rejected as e:
            raise ValueError(f"A friend request to this person costs {units.fmt(fee)} BYTE: {e}") from e
        self.save_ledger()
        self._spread([q])   # like every payment: the others can cover what the recipient pays from it (task 06ed)
        self.event("sent", f"Friend request fee {units.fmt(fee)} BYTE to {self.name_of(dev)}", amount=int(fee),
                   state=balance.OFFLINE, rid=receipt_id(q))   # not checked online here: an offline payment until then
        return q

    def _take_fee(self, dev, name, body):
        """Receiver: the fee of a stranger's request. Returns the fee entry, None (free), or False (drop the request)."""
        price = self.contact_book.fee()
        if price <= 0:
            return None
        q, nonce = body.get("fee"), str(body.get("nonce", ""))[:40]
        ok = (isinstance(q, dict) and self.ledger and q.get("to") == self.account.id and isinstance(q.get("amount"), int)
              and q.get("reference") == contactsmod.fee_reference(nonce) and nonce)
        if not ok or q["amount"] < price:
            self.event("contacts", f"Friend request from {name} dropped: it did not pay the price of {units.fmt(price)} BYTE")
            self._contact_try(dev, "contact_decline", reason="fee", price=price)
            return False
        rid = f"{q['from']}:{q['counter']}"
        if self.contact_book.fee_used(rid):
            return False     # the same receipt a second time: one request per fee
        try:
            self.ledger.accept(q, self.online)
            state = "secure" if self._receipt_secure(rid) or q.get("chip") else "offline"
        except Rejected as e:
            if e.reason != "offline":
                self.event("contacts", f"Friend request from {name} dropped: its fee was not accepted ({e})")
                # the sender is told why (owner 15.12. 01:24: the request shows its real state; 19.12. real devices: a
                # receipt of the previous network was dropped here without a word and the PC showed «Delivered», task 6246)
                self._contact_try(dev, "contact_decline", reason="fee_refused", why=str(e)[:160], nonce=nonce)
                return False
            if not self._fee_covered(q):
                # an offline fee must at least be covered by the payer's money in my list (security audit 6373, A6; task
                # 3812): until 0.129 a stranger with an empty key filled the waiting queue and got every request delivered
                self.event("contacts", f"Friend request from {name} dropped: its fee is not covered by the payer's balance")
                self._contact_try(dev, "contact_decline", reason="fee_refused", why="fee not covered by the payer's balance",
                                  nonce=nonce)
                return False
            state = "offline"    # an offline payment: the request shows it, the mark goes once it is checked online
        self.save_ledger()
        self.contact_book.fee_used(rid, mark=True)
        self.event("received", f"Friend request fee received: {units.fmt(q['amount'])} from {name}"
                   + ("" if state == "secure" else " (offline payment, not confirmed yet)"), amount=q["amount"], state=state, rid=rid)
        return {"amount": q["amount"], "state": state, "rid": rid}

    def _fee_covered(self, q) -> bool:
        """Whether an OFFLINE fee receipt (friend request, search submission) is covered by the payer's money in my list
        (`Ledger._covered`: incoming minus spent and locked; security audit 6373, A6; task 3812). A chip receipt is
        taken as before (its history is checked by the ledger). Coverage by the list is the gossip rule, not finality:
        the request still shows «offline payment» until the fee is secure."""
        if not self.ledger:
            return False
        if isinstance(q.get("chip"), dict):
            return True
        try:
            with self.ledger.lock:
                return bool(self.ledger._covered(q))
        except (KeyError, TypeError):
            return False

    class ContactWayError(ValueError):
        """No way for a contact message right now; `privacy` = the route's privacy info (too few relays: «Send with X»)."""
        def __init__(self, text, privacy=None):
            super().__init__(text)
            self.privacy = privacy or None

    def _contact_send(self, dev, type_, relays=None, **kw):
        """A signed contact message: over the direct link, or (a person found by @name or an invitation, docs/CONTACTS.md)
        as an onion over the route to that device; the body is the same and signed the same, relays see nothing of it.
        Returns "direct" (handed to the link: the receiver confirms with its answer) or "routed" (the receiver took it:
        the onion's answer is its confirmation). `relays`: the one-time «Send with X relays» of the user."""
        with self.lock:
            l = self.links.get(dev)
        p = self.contact_book.my_profile()
        body = dict(kw, type=type_, to=dev, name=p["name"], pic=p["pic"])
        if self.ledger:
            body["account"] = self.account.id   # contacts know my wallet: BYTE only between contacts (may_pay)
        own = self._own_proof(idnode.PROOF_MAX) if type_ in ("contact_req", "contact_accept", "contact_profile") else None
        if own:
            body["own"] = own   # my devices: a contact of one of them is a contact of all (one identity, 16.12.)
        body["from"] = self.signing_key.id
        signed = contactsmod.sign_msg(self.signing_key, body)
        if l and l.open:
            try:
                l.send(signed)
                return "direct"
            except (OSError, ValueError, AttributeError):
                if dev not in self.topo:
                    raise
        r = (self.routes_for("send", {"type": "payment", "node": dev}, 2500, relays) if dev in self.topo
             else {"chosen": None, "note": None})
        pv = r.get("privacy") or {}
        poss = pv.get("possible") or {}
        if not r["chosen"] and relays is not None and poss.get("hops") and int(poss.get("relays", 99)) <= int(relays):
            # the user chose «Send with X» from what IS reachable: exactly that way (its level was shown), also when its
            # relays share a line with one end and so count less (privacy.candidates)
            r = {"chosen": {"hops": list(poss["hops"])}, "note": None}
        if not r["chosen"]:
            raise self.ContactWayError(pv.get("short") or r["note"] or "Not in reach right now",
                                       {k: pv.get(k) for k in ("fallback", "possible", "short", "relays", "set")}
                                       if pv.get("fallback") == "too_few" else None)
        # over relays a contact message is a small control packet like a payment: flat price (PAY_UNITS per relay), so no
        # picture in it (15.12., real devices: a request with the picture was 3464 B and asked up to 6997 BYTE of relay fees,
        # «Balance is not enough» on the Phone C); the picture comes over a direct link or with the next profile message
        if body.get("pic"):
            signed = contactsmod.sign_msg(self.signing_key, dict(body, pic=""))
        header, _, _ = self.request(r["chosen"]["hops"], 0, {"kind": "contact", "body": signed}, pricing.PAY_REPLY_MAX,
                                    flat=True)
        if not header.get("ok"):
            raise ValueError(header.get("text") or "The contact message did not arrive")
        for ans in (header.get("answers") or [])[:4]:     # its answer came back in the reply (contact_got / accept / decline)
            if isinstance(ans, dict) and ans.get("from") == dev and str(ans.get("type", "")).startswith("contact_"):
                try:
                    self._contact_message(self._RoutedPeer(dev, str(ans.get("name", ""))[:40] or self.name_of(dev)),
                                          str(ans["type"]), ans)
                except Exception:   # noqa: BLE001
                    pass
        return "routed"

    class _RoutedPeer:
        """Stands in for the link when a contact message arrives as an onion: id + name, nothing else is needed."""
        def __init__(self, dev, name):
            self.id, self.peer = dev, {"name": name}

    def _contact_routed(self, a):
        body = a.get("body") or {}
        dev, type_ = str(body.get("from", "")), str(body.get("type", ""))
        if len(dev) != 64 or type_ not in ("contact_req", "contact_got", "contact_accept", "contact_decline", "contact_remove",
                                           "contact_profile"):
            raise ValueError("Not a contact message")
        if contactsmod.check_msg(body, dev, self.signing_key.id) is None:
            raise ValueError("Contact message not signed by its sender")
        # my answers (got / yes / no) ride back in the onion's reply: the way back needs no route of its own (with the
        # Relays setting 3 and one relay in reach the answer found none, 15.12.)
        _CONTACT_REPLY.box = (dev, [])
        try:
            self._contact_message(self._RoutedPeer(dev, str(body.get("name", ""))[:40] or self.name_of(dev)), type_, body)
            answers = _CONTACT_REPLY.box[1]
        finally:
            _CONTACT_REPLY.box = None
        while answers and len(json.dumps(answers)) > pricing.PAY_REPLY_MAX - 200:   # the reply stays a flat-priced one
            answers = answers[:-1]
        return {"delivered": True, **({"answers": answers} if answers else {})}

    def _contact_message(self, l, type_, header):
        body = contactsmod.check_msg(header, l.id, self.signing_key.id)
        if body is None:
            return
        cb, dev = self.contact_book, l.id
        name, pic = str(body.get("name", ""))[:40] or l.peer.get("name", ""), body.get("pic", "")
        acct = body.get("account") if isinstance(body.get("account"), str) and len(body.get("account")) == 64 else None
        if cb.is_blocked(dev) or (cb.is_declined(dev) and type_ != "contact_remove"):
            return                     # blocked or declined: dropped without a word
        self._learn_proof(dev, body.get("own"))   # the sender's devices (one identity): remembered with the entry
        try:
            self._contact_message2(l, type_, body, cb, dev, name, pic, acct)
        finally:
            if body.get("own") and cb.state(dev):
                self._learn_proof(dev, body.get("own"))

    def _contact_message2(self, l, type_, body, cb, dev, name, pic, acct):
        if type_ == "contact_req":
            nonce = str(body.get("nonce", ""))[:40]
            if not cb.allow_request(dev, nonce):
                return
            if cb.state(dev) == "accepted":
                self._answer_try(dev, "contact_accept")   # asked again (my yes got lost on the way): the yes once more
                return
            if cb.state(dev) == "pending_in":
                self._contact_try(dev, "contact_got", nonce=nonce)   # the same request again: it is here, my answer follows
                return
            inv = cb.check_invite(nonce, dev, str(body.get("proof", ""))) if body.get("proof") else None
            if body.get("proof") and not inv and cb.state(dev) != "pending_out":
                if body.get("inv") == "link":   # my QR / invitation link, used up or too old: the sender is told
                    self._contact_try(dev, "contact_decline", reason="invite", nonce=nonce)
                return                 # (a short code goes to every neighbour: the others stay silent)
            fee = None
            if not inv and cb.state(dev) not in ("accepted", "pending_out", "pending_in") and dev not in self.own.members():
                fee = self._take_fee(dev, name, body)    # a stranger pays my price; invitations I handed out are free
                if fee is False:
                    return
            st = cb.request_in(dev, name, pic, auto=bool(inv and inv[1]), fee=fee, account=acct)
            if st == "accepted":
                self._answer_try(dev, "contact_accept")
                self.event("contacts", f"{name} is now a contact")
            elif st == "pending_in":
                if inv:
                    with cb.lock:
                        cb.items[dev]["code"] = True      # came with my short code
                        cb._save()
                self._contact_try(dev, "contact_got", nonce=nonce)   # the sender sees «delivered» and stops trying
                self.event("contacts", f"Contact request from {name}")
        elif type_ == "contact_got":    # my request arrived there: delivered, the answer follows
            if cb.out_done(dev, str(body.get("nonce", ""))[:40]):
                self.event("contacts", f"Friend request to {name}: delivered, waiting for the answer")
        elif type_ == "contact_accept":
            if cb.got_accept(dev, name, pic, account=acct):
                self.event("contacts", f"{name} accepted: now a contact")
        elif type_ == "contact_decline":
            if body.get("reason") == "fee":     # the price was higher than what I paid: ask again with the new price
                price = int(body.get("price") or 0)
                if cb.out_done(dev, None, state="failed", note=f"Not taken: {name} asks {units.fmt(price)} BYTE for a friend "
                               "request, more than this one paid. Ask again with that price"):
                    self.event("contacts", f"{name} asks {units.fmt(price)} BYTE for a friend request")
            elif body.get("reason") == "fee_refused":   # its ledger refused my fee receipt (task 6246)
                why = str(body.get("why") or "refused")[:160]
                k = cb.kept(dev) or {}
                if k.get("nonce") and body.get("nonce") and str(body["nonce"])[:40] != k["nonce"]:
                    return      # about an older request
                note = (f"Not taken: {name} did not accept the fee ({why}). "
                        + ("Try again: the same fee goes along, nothing is paid twice" if self._fee_here(k.get("fee"))
                           else "That fee was never paid in this network: ask again, the fee is paid once"))
                if cb.out_done(dev, None, state="failed", note=note):
                    self.event("contacts", f"Friend request to {name}: the fee was not accepted ({why})")
            elif body.get("reason") == "invite":   # my invitation proof was used up or too old there
                if cb.out_done(dev, None, state="failed",
                               note="Not taken: this invitation was already used or is too old. Ask your friend for a new one"):
                    self.event("contacts", f"Friend request to {name}: the invitation was used up or too old")
            elif cb.got_decline(dev):
                self.event("contacts", f"{name} declined the contact request")
        elif type_ == "contact_remove":
            cb.drop(dev, ("accepted", "pending_in", "pending_out"))
        elif type_ == "contact_profile":
            cb.update_profile(dev, name, pic, account=acct)

    def phone_way(self):
        """The way «Phone call» (voice line, docs/PHONE_CALL.md): a switch like the others, default off (mesh/phone/way.py)."""
        return self.phone.way()

    HOTSPOT_NETS = ("192.168.137.", "10.42.0.", "192.168.43.", "192.168.49.", "192.168.71.")   # Windows, Linux, Android, Wi-Fi Direct, ESP32

    def link_way(self, l):
        """The way a link really runs over, as the app names it: bluetooth, hotspot (one side opened it), wifi, lan, ..."""
        if l.kind != "wifi":
            return l.kind
        ips = []
        try:
            ips.append(l.sock.getsockname()[0])
            ips.append(l.sock.getpeername()[0])
        except (OSError, AttributeError, IndexError, TypeError):
            pass
        if any(ip.startswith(self.HOTSPOT_NETS) and ip.rsplit(".", 1)[-1] == "1" for ip in ips if isinstance(ip, str)):
            return "hotspot"
        w = getattr(l, "way", None)
        if not w and nearby.way_of_sock(l.sock) == "internet":   # over a tunnel: the app shows it under Internet, not Wi-Fi
            w = "internet"
        return w or "wifi"

    def route_info(self, to):
        """[{"id", "name", "way"}] hop by hop from this device to `to` over the live topology ([] = no route)."""
        try:
            hops = self.calls.route_to(to) or []
        except Exception:   # noqa: BLE001
            return []
        out, prev = [], self.signing_key.id
        for h in hops:
            if prev == self.signing_key.id:
                l = self.links.get(h)
                way = self.link_way(l) if l else "mesh"
            else:
                e = next((x for x in (self.topo.get(prev) or {}).get("links") or [] if x.get("to") == h), {})
                way = e.get("way") or e.get("kind") or "mesh"
            out.append({"id": h, "name": self.name_of(h), "way": way})
            prev = h
        return out

    def contacts_status(self):
        cb, now, me = self.contact_book, time.time(), self.signing_key.id
        with self.lock:
            direct = {l.id: l for l in self.links.values() if l.open}
        own = {i: c for i, c in self.own.members().items() if i != me}
        phone_on = "call" in self.nearby.allowed
        # this device is never its own contact (task 4c8f, G19: the PC listed «BYTE-Brook06 · online» = itself under Send and
        # New chat): an entry under the own id (a pairing or an invitation that came back) stays out of every list
        items = {i: e for i, e in cb.list().items() if i != me}

        def card(i, e, state, is_own=False):
            online = i in direct or (i in self.topo and now - self.topo[i].get("time", 0) < 20)
            ways = [self.link_way(direct[i])] if i in direct else (["mesh"] if online else [])
            route = self.route_info(i) if online else []
            if phone_on:
                ways.append("call")
            return {"id": i, "name": e.get("name") or self.name_of(i), "pic": e.get("pic", ""), "state": state, "own": is_own,
                    "online": bool(online), "ways": ways, "phone": phone_on, "since": e.get("t"), "code": bool(e.get("code")),
                    "route": route, "nick": self.names.nick_of_device(i),
                    **({"fee": e["fee"]} if isinstance(e.get("fee"), dict) else {}), **({"by": e["by"]} if e.get("by") else {}),
                    **({"send": {k: v for k, v in e["send"].items() if k in ("state", "note", "privacy", "tries", "t0")}}
                       if state == "pending_out" and isinstance(e.get("send"), dict) else {}),
                    **({"answer": {k: v for k, v in e["answer"].items() if k in ("type", "state", "note", "privacy", "tries",
                                                                                   "t0")}}
                       if isinstance(e.get("answer"), dict) else {})}
        contacts = [card(i, {"name": (items.get(i) or {}).get("name") or c["name"], "pic": (items.get(i) or {}).get("pic", "")},
                         "accepted", True) for i, c in own.items()]
        contacts += [card(i, e, "accepted") for i, e in items.items() if e["state"] == "accepted" and i not in own]
        contacts.sort(key=lambda c: (not c["online"], c["name"].lower()))
        return {"id": me, "profile": dict(cb.my_profile(), nick=self.names.nick_of_wallet(self.account.id),
                                          seller=self.sellers.is_seller(self.account.id)), "contacts": contacts,
                "incoming": [card(i, e, "pending_in") for i, e in items.items() if e["state"] == "pending_in"],
                "outgoing": [card(i, e, "pending_out") for i, e in items.items() if e["state"] == "pending_out"],
                "blocked": [card(i, e, "blocked") for i, e in items.items() if e["state"] == "blocked"],
                "declined": [card(i, e, "declined") for i, e in items.items() if e["state"] == "declined"],
                # no list of people nearby (owner 15.12. 01:26): neighbours relaying in the background stay out of every list
                "fee": cb.fee(), "fee_presets": list(contactsmod.PRESETS), "fee_default": contactsmod.DEFAULT_FEE,
                "balance": self._spendable(),
                "phone_way": self.phone_way(), "contacts_only": bool(self.cfg.get("contacts_only", True))}

    def contacts_invite(self, qr=True, link=False):
        """My contact code: QR text (carries my address, the scan makes us contacts at once), a short code of
        8 characters for a neighbour (I still confirm the request), or an invitation link byte://add/<id>/<secret>
        (owner 14.12.: Copy / Share over WhatsApp, SMS, mail; no server, no address, no name in it; single use, a week)."""
        if link:
            secret = self.contact_book.invite(False, link=True)
            return {"link": True, "text": f"{contactsmod.LINK_PREFIX}{self.signing_key.id}/{secret}",
                    "expires_in": contactsmod.LINK_TTL}
        secret = self.contact_book.invite(qr)
        out = {"qr": qr, "expires_in": contactsmod.INVITE_TTL}
        if qr:
            out["text"] = f"byte-contact:1:{self.signing_key.id}:{','.join(self._lan_addresses())}:{secret}"
        else:
            out["code"] = f"{secret[:4]}-{secret[4:]}"
        return out

    def contacts_request(self, text=None, dev=None, pay=None):
        """Friend request: to a device nearby (dev, picked from the list), from a QR text, or with a short code.
        Without an invitation of the other side it costs its price (contact_price): `pay` = the amount the user confirmed."""
        t = str(text or "").strip()
        secret = None
        if dev:
            # a device id is 64 hex digits: a cut one («3437b9d45c05») became a request nobody can ever receive, tried
            # 1372 times in 7 days on the owner's PC next to the accepted contact with the full id (task c716)
            dev = str(dev).strip().lower()
            if not contactsmod.is_device_id(dev):
                raise ValueError("Unknown device: pick it from your contacts or use its invitation")
            if self.contact_book.is_accepted(dev):
                raise ValueError("Already a contact")
            targets = [dev]
        elif t.startswith(names.NICK):      # «@hanspeter»: the devices the owner named behind the handle
            targets = self.nick_devices(t)
            if not targets:
                raise ValueError(f"{names.display(names.parse(t)[0]) if names.parse(t) else t} is not in reach right now")
            targets = targets[:1] if self.signing_key.id in targets else targets
            if targets == [self.signing_key.id]:
                raise ValueError("This is your own nickname")
            targets = targets[:1]     # one paid request to the person, not one per device
        elif contactsmod.LINK_PREFIX in t.lower():
            parts = t[t.lower().index(contactsmod.LINK_PREFIX):].split()[0][len(contactsmod.LINK_PREFIX):].strip("/ .,").split("/")
            if len(parts) != 2 or len(parts[0]) != 64 or len(parts[1]) != 32:
                raise ValueError("This is not a BYTE invitation")
            dev, secret = parts[0].lower(), parts[1].upper()
            if dev == self.signing_key.id:
                raise ValueError("This is your own invitation: share it with a friend")
            return self._link_request(dev, secret)
        elif t.startswith("byte-contact:"):
            parts = t.split(":")
            if len(parts) < 5 or parts[1] != "1" or len(parts[2]) != 64:
                raise ValueError("This is not a BYTE contact code")
            dev, addrs, secret = parts[2], ":".join(parts[3:-1]), parts[-1]
            if dev == self.signing_key.id:
                raise ValueError("This is your own code")
            for a in [a for a in addrs.split(",") if a][:6]:
                if dev not in self.links and ":" in a:
                    host, port = a.rsplit(":", 1)
                    threading.Thread(target=self._dial_once, args=(host, port), daemon=True).start()
            t0 = time.time()
            while time.time() - t0 < 10 and not (dev in self.links and self.links[dev].open):
                time.sleep(0.2)
            targets = [dev]
        elif t:
            secret = "".join(ch for ch in t.upper() if ch in contactsmod.ALPHABET)
            if len(secret) != 8:
                raise ValueError("The code has 8 characters")
            with self.lock:
                targets = [i for i, l in self.links.items() if l.open and not self.contact_book.is_accepted(i)]
            if not targets:
                raise ValueError("No device nearby right now")
        else:
            raise ValueError("Pick a device nearby or scan its code")
        out = []
        for d in targets:
            if d == self.signing_key.id or self.contact_book.is_blocked(d):
                continue
            # a short code goes to every neighbour; only the one that handed it out answers. Mark them all as asked:
            # the others never answer and the entry can be withdrawn.
            fee = 0 if secret else self.contact_price(d)
            # my request to it is already out (waiting, or delivered without an answer) with a fee of this network that
            # covers the price: that same request goes again, same nonce and receipt, no second fee (19.12. real devices,
            # the PC paid the Phone B twice, task 6246)
            k = None if secret else self.contact_book.kept(d)
            if k and not k.get("proof") and ((not fee and not k.get("fee")) or (
                    self._fee_here(k.get("fee")) and isinstance(k["fee"].get("amount"), int) and k["fee"]["amount"] >= fee)):
                self.contact_book.out_again(d)
                out.append(d)
                continue
            if fee and (pay is None or contactsmod.clean_fee(pay) < fee):
                raise ValueError(f"A friend request to this person costs {units.fmt(fee)} BYTE")
            if fee and self._spendable() < fee:
                raise ValueError(f"A friend request to this person costs {units.fmt(fee)} BYTE, you have "
                                 f"{units.fmt(self._spendable())} BYTE")
            if self.contact_book.asked(d, self.name_of(d)) == "accepted":
                continue
            nonce = random_bytes(8).hex()
            kw = {"nonce": nonce}
            if secret:
                kw["proof"] = contactsmod.invite_proof(secret, nonce, self.signing_key.id)
                if len(targets) == 1 and t.startswith("byte-contact:"):
                    kw["inv"] = "link"      # a QR is meant for this one device: it tells me when it is used up
            if fee:
                try:
                    kw["fee"] = self._pay_fee(d, nonce, fee)
                except ValueError:
                    self.contact_book.drop(d, ("pending_out",))
                    raise
            self.contact_book.out_start(d, kw)
            out.append(d)
        for d in out:      # short code: every neighbour at once
            threading.Thread(target=self._out_try, args=(d,), daemon=True).start()
        return self._out_answer(out[:1], wait=0 if secret and len(out) > 1 else 4)

    def _out_answer(self, devs, wait=4):
        """The contacts status with `request` = the real state of my new request (owner 15.12. 01:24: never «sent» when it
        did not arrive): accepted, delivered, underway with the reason, or failed with the reason. Waits up to `wait`
        seconds for the first answer, so the app can say «you are contacts now» or «delivered» right away."""
        cb = self.contact_book
        t0 = time.time()
        while devs and time.time() - t0 < wait:
            st = cb.state(devs[0])
            if st != "pending_out" or ((cb.items.get(devs[0]) or {}).get("send") or {}).get("state") != "underway":
                break
            time.sleep(0.2)
        out = self.contacts_status()
        if devs:
            e = cb.items.get(devs[0]) or {}
            st = e.get("state")
            snd = dict(e.get("send") or {})
            out["request"] = ({"id": devs[0], "state": "accepted", "note": "You are contacts now"} if st == "accepted"
                              else {"id": devs[0], "state": "declined", "note": "This person declined"} if st == "declined"
                              else dict({k: v for k, v in snd.items() if k in ("state", "note", "privacy", "tries")}, id=devs[0]))
        return out

    def _link_request(self, dev, secret):
        """Request with the proof of an invitation link: at once if the inviting device is in reach (direct or over the
        mesh), else it stays «underway» with the reason and goes out as soon as a way is there (no server)."""
        cb = self.contact_book
        if cb.is_accepted(dev):
            return dict(self.contacts_status(), note="Already a contact",
                        request={"id": dev, "state": "accepted", "note": "Already a contact"})
        nonce = random_bytes(8).hex()
        wait = {"nonce": nonce, "proof": contactsmod.invite_proof(secret, nonce, self.signing_key.id), "inv": "link"}
        if cb.asked(dev, self.name_of(dev) if dev in self.topo else "Invited friend") == "accepted":
            return dict(self.contacts_status(), request={"id": dev, "state": "accepted", "note": "You are contacts now"})
        cb.out_start(dev, wait)
        self._out_try(dev)
        out = self._out_answer([dev])
        r = out.get("request") or {}
        out["note"] = (None if r.get("state") == "accepted"
                       else "Delivered: waiting for the answer" if r.get("state") == "delivered"
                       else f"Not delivered: {r.get('note')}" if r.get("state") == "failed"
                       else f"Underway, not delivered yet: {r.get('note') or 'no way to this device right now'}. BYTE keeps trying")
        return out

    def _out_try(self, dev, force=False):
        """One try of my waiting request (tick: when due by the backoff; force: «Try again» of the user). The state the
        app shows follows every try: underway + reason, or delivered once the other side confirms it."""
        cb = self.contact_book
        e = cb.items.get(dev) or {}
        w = e.get("wait")
        if not w or e.get("state") != "pending_out":
            return False
        if not force and not cb.out_due(dev):
            return False
        if w.get("fee") and not self._fee_here(w["fee"]):
            # paid in another network (before a network switch): worthless there, never sent (19.12. real devices, task 6246)
            cb.out_done(dev, None, state="failed", note="Not sent: its fee was paid in another network, nothing of it counts "
                        "here. Ask again, the fee is paid once in this network")
            return False
        with cb.lock:
            snd = e.setdefault("send", {"t0": time.time(), "tries": 0})
            if snd.get("busy") and time.time() - snd["busy"] < 30:
                return False
            snd["busy"] = time.time()
        try:
            how = self._contact_send(dev, "contact_req", relays=e.get("relays"),
                                     **{k: w[k] for k in ("nonce", "proof", "fee", "inv") if k in w})
        except self.ContactWayError as ex:
            cb.out_set(dev, state="underway", note=str(ex)[:200], privacy=ex.privacy, t_try=time.time(),
                       tries=snd.get("tries", 0) + 1, busy=0)
            return False
        except (ValueError, OSError) as ex:
            cb.out_set(dev, state="underway", note=(str(ex) or "No answer")[:200], privacy=None, t_try=time.time(),
                       tries=snd.get("tries", 0) + 1, busy=0)
            return False
        if how == "routed":     # the onion's answer: the other device took it
            cb.out_set(dev, busy=0, t_try=time.time(), tries=snd.get("tries", 0) + 1)
            # its answers in the reply came first (_contact_send): a decline («failed» with the reason, e.g. a refused fee)
            # or a yes is never overwritten with «delivered» (task 6246)
            if (cb.items.get(dev) or {}).get("wait") and cb.out_done(dev, w.get("nonce")):
                self.event("contacts", f"Friend request to {self.name_of(dev)}: delivered over the mesh, waiting for the answer")
        elif (cb.items.get(dev) or {}).get("wait"):   # handed to the link: «delivered» only with its contact_got / answer
            cb.out_set(dev, state="underway", note="Sent over the direct link, waiting for the confirmation", privacy=None,
                       t_try=time.time(), tries=snd.get("tries", 0) + 1, busy=0)
        else:                   # its answer was faster than this line: keep what it said
            cb.out_set(dev, t_try=time.time(), tries=snd.get("tries", 0) + 1, busy=0)
        return True

    def contacts_retry(self, dev, relays=None):
        """«Try again» / «Send with X relays» on my waiting request (X: once below the Relays setting, the user saw the level),
        on my delivered request that got no answer (the same request again: same nonce and fee, no second fee), and on my
        yes / no that did not go out (task 6246)."""
        cb = self.contact_book
        e = cb.items.get(dev)
        if e and e.get("state") != "pending_out" and isinstance(e.get("answer"), dict):
            if relays is not None:
                with cb.lock:
                    e["relays"] = max(0, min(privacymod.MAX_RELAYS, int(relays)))
                    cb._save()
            self._answer_try(dev, force=True)
            a = (cb.items.get(dev) or {}).get("answer")
            return dict(self.contacts_status(), answer=dict(a if isinstance(a, dict) else {"state": "sent", "note": "Sent"},
                                                            id=dev))
        if not e or e.get("state") != "pending_out":
            raise ValueError("No request of yours to this device")
        if relays is not None:
            with cb.lock:
                e["relays"] = max(0, min(privacymod.MAX_RELAYS, int(relays)))
                cb._save()
        if not e.get("wait"):
            # delivered (or refused) and no answer came: the same request once more, same nonce and fee receipt; the other
            # side answers again (a yes rides back in the reply), nothing is paid twice (19.12. real devices: the Phone B's yes
            # was lost, «Try again» said «already delivered» and only a second paid request helped, task 6246)
            k = cb.kept(dev)
            if not k:
                raise ValueError("Nothing to send again: ask again")
            if k.get("fee") and not self._fee_here(k["fee"]):
                raise ValueError("This request's fee was paid in another network: ask again, the fee is paid once here")
            cb.out_again(dev)
        self._out_try(dev, force=True)
        return self._out_answer([dev])

    def contacts_action(self, action, dev):
        cb = self.contact_book
        if action == "accept":
            cb.accept(dev)
            self._answer_try(dev, "contact_accept")
        elif action == "decline":
            if cb.decline(dev):      # stays «declined»: its next requests are dropped; the fee stays here
                self._answer_try(dev, "contact_decline")
            elif cb.drop(dev, ("pending_out",)):      # withdraw my own request
                self._contact_try(dev, "contact_remove")
        elif action == "remove":
            if cb.drop(dev, ("accepted", "pending_in", "pending_out")):
                self._contact_try(dev, "contact_remove")
        elif action == "block":
            self._contact_try(dev, "contact_remove")
            cb.block(dev, (cb.items.get(dev) or {}).get("name") or self.name_of(dev))
            c = self.calls.call
            if c and c.peer == dev and c.state in ("calling", "ringing", "incoming", "active"):
                self.calls.hangup()
        elif action == "unblock":
            cb.unblock(dev)
        else:
            raise ValueError("unknown contact action")
        return self.contacts_status()

    def _fee_here(self, q):
        """Is this fee receipt of the network this device is in now (a receipt of an earlier network is worth nothing here)?"""
        return isinstance(q, dict) and bool(self.ledger) and q.get("network") == getattr(self.ledger, "network", None)

    def _answer_try(self, dev, type_=None, force=False):
        """My yes / no to a request: kept in the outbox until it went out (19.12. real devices: the Phone B's yes found no way
        with Relays 3 and four devices, `_contact_try` dropped it without a word and the PC paid a second request, task 6246).
        Not out: «underway» with the real reason (privacy info for «Send with X»), tried again by the tick (backoff RETRY)."""
        cb = self.contact_book
        e = cb.items.get(dev) or {}
        a = e.get("answer") if isinstance(e.get("answer"), dict) else {}
        type_ = type_ or a.get("type")
        if type_ not in ("contact_accept", "contact_decline"):
            return False
        if e.get("state") != ("accepted" if type_ == "contact_accept" else "declined"):
            cb.ans_done(dev)    # meanwhile removed, blocked or allowed again: that answer is gone
            return False
        box = getattr(_CONTACT_REPLY, "box", None)
        if box and box[0] == dev:      # the request came as an onion: the answer rides back in its reply
            self._contact_try(dev, type_)
            cb.ans_done(dev)
            return True
        if a.get("busy") and time.time() - a["busy"] < 30 and not force:
            return False
        tries = int(a.get("tries") or 0) + 1
        if a:
            cb.ans_set(dev, type_, busy=time.time())   # one try at a time (a routed send can take longer than the backoff)
        try:
            self._contact_send(dev, type_, relays=e.get("relays"))
        except self.ContactWayError as ex:
            cb.ans_set(dev, type_, state="underway", note=str(ex)[:200], privacy=ex.privacy, t_try=time.time(), tries=tries,
                       busy=0)
            return False
        except (ValueError, OSError) as ex:
            cb.ans_set(dev, type_, state="underway", note=(str(ex) or "No answer")[:200], privacy=None, t_try=time.time(),
                       tries=tries, busy=0)
            return False
        cb.ans_done(dev)
        return True

    def _contact_try(self, dev, type_, **kw):
        box = getattr(_CONTACT_REPLY, "box", None)
        if box and box[0] == dev:     # answering a contact message that came as an onion: back in its reply
            p = self.contact_book.my_profile()
            body = dict(kw, type=type_, to=dev, name=p["name"], pic="", **({"account": self.account.id} if self.ledger else {}))
            own = self._own_proof(idnode.PROOF_MAX) if type_ == "contact_accept" else None
            if own:
                body["own"] = own
            body["from"] = self.signing_key.id
            box[1].append(contactsmod.sign_msg(self.signing_key, body))
            return
        try:
            self._contact_send(dev, type_, **kw)
        except (ValueError, OSError):
            pass     # not connected now: the other side keeps its state until it asks again

    def set_profile(self, d):
        p = self.contact_book.set_profile(d.get("name"), d.get("pic"), d.get("fee"))
        if d.get("fee") is not None:
            self.seq += 1    # the new price goes out with the next offer
        members = self.own.members()
        for i, e in self.contact_book.list().items():
            if e["state"] == "accepted":
                self._contact_try(i, "contact_profile")
        for i in members:
            if i != self.signing_key.id and not self.contact_book.is_accepted(i):
                self._contact_try(i, "contact_profile")
        return p

    def _ledger_list(self, l, entries):
        if not self.ledger:
            return
        r = self.ledger.absorb_list(entries)
        self.rounds.park(entries)   # wage tickets not covered yet here: tried again before their round is settled
        if r.get("new"):
            self.save_ledger()
            self.event("reconcile", f"Reconciliation with {l.peer['name']}: {r['new']} new receipts"
                       + (f", {r['conflicts']} duplicates discarded" if r.get("conflicts") else ""),
                       new=r["new"], neighbor=l.peer["name"])
            new = [q for q in entries if self.ledger.redeemed.get(f"{q['from']}:{q['counter']}", {}).get("sig") == q["sig"]]
            self._spread(new, except_id=l.id)
            self._waiting_accepted(self.ledger.check_waiting(self.online))
            self._seller_recheck()   # a rating that waited for one of these receipts counts now (mesh/seller.py)
            for q in new:
                if q.get("to") == self.account.id:
                    self.sellers.note_paid(q)   # a payment on one of my requests that came by gossip
        if r.get("conflicts"):
            self.save_ledger()
            self._spread_proofs()   # a second version of a number seen in gossip = a proof, if the pair proves it

    # ---------- Addresses (three-word address, directory without a central place) ----------
    def _take_addresses(self, source, cards):
        new = []
        for k in cards[:200]:
            r = self.directory.add(k)
            if r in ("new", "collision"):
                new.append(k)
                if r == "collision":
                    self.event("address", f"Mix-up: two devices with the address {address.text(address.derive(k['id']))}")
        for x in list(self.links.values()):
            if new and (source is None or x.id != source.id):
                try:
                    x.send({"type": "addresses", "cards": new})
                except OSError:
                    pass

    def _addr_query(self, l, header):
        rid = header.get("rid")
        if not rid or rid in self.addr_seen:
            return
        self._seen_room(self.addr_seen)
        self.addr_seen[rid] = (time.time(), l)
        idx = tuple(header["idx"])
        hits = self.directory.search(idx)
        if hits:
            l.send({"type": "addr_reply", "rid": rid, "cards": hits})
        if header.get("ttl", 0) > 1:
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "addr_query", "rid": rid, "idx": list(idx), "ttl": header["ttl"] - 1})
                    except OSError:
                        pass

    @staticmethod
    def _seen_room(seen):
        """Room for one more query id: the oldest make way (the dict keeps arrival order), like vote_seen. Until 0.116 the
        2001st id within 60 s stopped every address / name query network-wide (`len(...) > 2000: return`, task dc24)."""
        while len(seen) >= QUERY_SEEN_MAX:
            try:
                del seen[next(iter(seen))]
            except (StopIteration, KeyError, RuntimeError):   # emptied or changed by another reader thread
                break

    def _addr_reply(self, l, header):
        rid = header.get("rid")
        if rid in self.addr_replies:      # my own query
            for k in header.get("cards", [])[:8]:
                if self.directory.add(k) != "invalid":
                    self.addr_replies[rid].append(k)
            return
        back = self.addr_seen.get(rid)
        if back and back[1].open:
            back[1].send({"type": "addr_reply", "rid": rid, "cards": header.get("cards", [])[:8]})

    def resolve(self, user_input, wait=2.5):
        """Three words or BYTE code -> {status, cards, warning}. First locally (directory, contacts), then ask neighbors."""
        user_input = (user_input or "").strip()
        if user_input.startswith(address.QR_PREFIX):
            card = address.qr_decode(user_input)          # raises on forgery
            self._take_addresses(None, [card])
            return address.assess([card], self.contacts)
        candidates = address.parse_input(user_input)
        hits = {}
        for idx in candidates:
            for k in self.directory.search(idx):
                hits[k["id"]] = k
            for c in self.contacts.by_address(idx):
                hits.setdefault(c["id"], {"v": 1, "id": c["id"], "x": c["x"], "sig": c["sig"]})
        if not hits and self.links:
            rid = random_bytes(8).hex()
            self.addr_replies[rid] = []
            for idx in candidates:
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "addr_query", "rid": rid, "idx": list(idx), "ttl": 4})
                    except OSError:
                        pass
            end = time.time() + wait
            while time.time() < end and not self.addr_replies[rid]:
                time.sleep(0.05)
            time.sleep(0.15)
            for k in self.addr_replies.pop(rid):
                if address.card_valid(k) and address.derive(k["id"]) in candidates:
                    hits[k["id"]] = k
        return address.assess(list(hits.values()), self.contacts)

    # ---------- BYTE Names (readable names that belong to the wallet) ----------
    def _names_fee_ok(self, q):
        """A fee receipt counts only if the ledger knows it (or can take it over covered): no fee from an empty account."""
        if not self.ledger:
            return False
        old = self.ledger.redeemed.get(f"{q['from']}:{q['counter']}")
        if old is not None:
            return old["sig"] == q["sig"]
        self.ledger.absorb_list([q])
        self.save_ledger()
        old = self.ledger.redeemed.get(f"{q['from']}:{q['counter']}")
        return old is not None and old["sig"] == q["sig"]

    def _names_send(self, recs, except_id=None):
        for x in list(self.links.values()):
            if x.id != except_id and x.open:
                try:
                    x.send({"type": "names", "recs": recs})
                except OSError:
                    pass

    def _take_names(self, source, recs):
        new = []
        for r in recs[:400]:
            if self.names.add(r) == "new":
                new.append(r)
        if new:
            self._names_send(new, source.id if source else None)

    def _names_query(self, l, header):
        rid, name = header.get("rid"), str(header.get("name", ""))
        if not rid or rid in self.name_seen or names.check_name(name):
            return
        self._seen_room(self.name_seen)
        self.name_seen[rid] = (time.time(), l)
        recs, certs = self.names.proof(name), self.names.bundles(name, names.MAX_RECS_PER_NAME)
        if not names.is_nick(name):   # word.byte may be the site of the name @word (one name, 15.12.2026): send both
            recs, certs = recs + self.names.proof(names.NICK + name), certs + self.names.bundles(names.NICK + name, names.MAX_RECS_PER_NAME)
        if recs:
            l.send({"type": "names_reply", "rid": rid, "recs": recs[:names.MAX_RECS_PER_NAME], "certs": certs[:names.MAX_RECS_PER_NAME]})
        if header.get("ttl", 0) > 1:
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "names_query", "rid": rid, "name": name, "ttl": header["ttl"] - 1})
                    except OSError:
                        pass

    def _names_reply(self, l, header):
        rid = header.get("rid")
        recs = header.get("recs", [])[:names.MAX_RECS_PER_NAME]
        certs = (header.get("certs") or [])[:names.MAX_RECS_PER_NAME]
        for b in certs:   # certified records check themselves: taken over at once, also when only passing through
            self.names.add_bundle(b)
        if rid in self.name_replies:
            self.name_replies[rid].extend(recs)
            return
        back = self.name_seen.get(rid)
        if back and back[1].open:
            back[1].send({"type": "names_reply", "rid": rid, "recs": recs, "certs": certs})

    # ---------- Seller mode (mesh/seller.py, docs/SELLER.md, task 6d91) ----------
    def _seller_send(self, d, except_id=None):
        """New seller cards / ratings to every neighbour (they check each one themselves and pass it on)."""
        cards, ratings = d.get("cards") or [], d.get("ratings") or []
        if not (cards or ratings):
            return
        for x in list(self.links.values()):
            if x.id != except_id and x.open:
                try:
                    x.send({"type": "seller_cards", "cards": cards, "ratings": ratings})
                except OSError:
                    pass

    def _seller_take(self, l, header):
        new = self.sellers.take(header, self.ledger, self.account.id)
        self._seller_send(new, l.id if l else None)

    def _seller_recheck(self):
        """Receipts arrived: a parked rating whose payment is here now counts, and goes on to the neighbours."""
        try:
            new = self.sellers.recheck(self.ledger)
        except Exception as e:   # noqa: BLE001  (a rating never breaks the ledger path)
            return self.event("error", f"seller ratings: {e}")
        if new:
            self._seller_send({"ratings": new})

    def _seller_query(self, l, header):
        rid, owner = header.get("rid"), str(header.get("owner", ""))
        if not rid or rid in self.name_seen or not sellermod._HEX64.match(owner):
            return
        self._seen_room(self.name_seen)
        self.name_seen[rid] = (time.time(), l)
        d = self.sellers.items_of(owner)
        if d["cards"]:
            l.send({"type": "seller_reply", "rid": rid, **d})
        if header.get("ttl", 0) > 1:
            for x in list(self.links.values()):
                if x.id != l.id:
                    try:
                        x.send({"type": "seller_query", "rid": rid, "owner": owner, "ttl": header["ttl"] - 1})
                    except OSError:
                        pass

    def _seller_reply(self, l, header):
        rid = header.get("rid")
        self.sellers.take(header, self.ledger, self.account.id)   # checked here, whether the answer is mine or passing through
        if rid in self.seller_replies:
            self.seller_replies[rid].append(1)
            return
        back = self.name_seen.get(rid)
        if back and back[1].open:
            back[1].send({"type": "seller_reply", "rid": rid, "cards": (header.get("cards") or [])[:sellermod.SYNC_MAX],
                          "ratings": (header.get("ratings") or [])[:sellermod.SYNC_MAX]})

    def seller_ask(self, owner, wait=2.0):
        """Ask the neighbours for a seller's card and ratings when nothing is known here yet (the first scan of a code)."""
        if not self.links or wait <= 0 or not sellermod._HEX64.match(str(owner)):
            return
        rid = random_bytes(8).hex()
        self.seller_replies[rid] = []
        for x in list(self.links.values()):
            try:
                x.send({"type": "seller_query", "rid": rid, "owner": owner, "ttl": 3})
            except OSError:
                pass
        end = time.time() + wait
        while time.time() < end and not self.seller_replies[rid]:
            time.sleep(0.05)
        time.sleep(0.15)
        self.seller_replies.pop(rid, None)

    def _request_view(self, e):
        r, paid = e["request"], []
        for k in e.get("paid", []):
            q = self.ledger.redeemed.get(k) if self.ledger else None
            paid.append({"rid": k, "amount": q["amount"] if q else None, "from": self.account_name(q["from"]) if q else "",
                         "state": self.ledger.receipt_state(q) if q else None, "rated": k in self.sellers.ratings})
        return {"id": r["r"], "item": r["i"], "amount": r["a"], "t": r["t"], "link": e["link"], "paid": paid}

    def seller_state(self):
        """GET /api/seller: my seller mode, my rating as buyers see it, my payment requests with what was paid on them."""
        me = self.account.id
        return {"on": self.sellers.is_seller(me), "nick": self.names.nick_of_wallet(me),
                "summary": self.sellers.summary(me, self.ledger, recent=20),
                "requests": [self._request_view(e) for e in self.sellers.my_requests()],
                "item_max": sellermod.ITEM_MAX, "text_max": sellermod.TEXT_MAX, "rating_fee": sellermod.RATING_FEE}

    def seller_set(self, on):
        """POST /api/seller {on}: a new signed seller card, kept here and told to the neighbours."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        old = self.sellers.card(self.account.id)
        t = max(int(time.time()), (old["t"] + 1) if old else 0)   # two switches in one second still order
        c = sellermod.make_card(self.account, bool(on), t)
        res = self.sellers.add_card(c, self.account.id)
        if res == "bad":
            raise ValueError("Could not sign the seller card")
        if res == "new":
            self._seller_send({"cards": [c]})
        self.event("seller", "Seller mode on: buyers see what they pay for and may rate you" if on else "Seller mode off")
        return self.seller_state()

    def seller_request(self, amount, item):
        """POST /api/seller/request {amount (units, digits; 0 or empty = the buyer types it), item}: a signed payment
        request with its link / QR text. Only while Seller mode is on."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        if not self.sellers.is_seller(self.account.id):
            raise ValueError("Turn on Seller mode first (My profile)")
        a = units.parse_units(amount) if amount not in (None, "", 0, "0") else 0
        r = sellermod.make_request(self.account, self.names.nick_of_wallet(self.account.id), a, item)
        e = self.sellers.own_request(r)
        self.event("seller", f"Payment request made: {r['i']}" + (f" · {units.fmt(r['a'])} BYTE" if r["a"] else ""))
        return self._request_view(e)

    def _device_online(self, dev):
        return bool(dev) and (dev in self.links or (dev in self.topo and time.time() - self.topo[dev].get("time", 0) < 20))

    def seller_preview(self, text, wait=2.0):
        """POST /api/seller/preview {text}: what a scanned code, a pasted link or a typed @name means for the buyer before
        anything is paid: the seller (name, account, its rating), the request (item, amount), the device to pay, or what
        is wrong with it in plain words (`error`). Nothing is paid here."""
        p = sellermod.parse_link(text)
        if p is None:
            return {"error": "Not a BYTE payment code or @name"}
        out = {"name": p["name"], "request": None, "amount": p["amount"], "seller": None, "device": None, "online": False}
        req, account = p["request"], None
        if req is not None:
            why = sellermod.request_check(req)
            if why:
                return dict(out, error=why)
            out["request"] = {"id": req["r"], "item": req["i"], "amount": req["a"], "t": req["t"], "account": req["s"],
                              "link": sellermod.request_link(req)}
            out["amount"] = req["a"] or None
            account = req["s"]
        if p["name"]:
            r = self.names_resolve(p["name"], wait)
            if r.get("status") in ("active", "grace"):
                if account and r["owner"] != account:
                    return dict(out, error=f"This code was not made by the owner of {p['name']}")
                account = r["owner"]
                devs = self.nick_devices(p["name"], 0)
                out["device"] = devs[0] if devs else None
            elif not account:
                return dict(out, error=f"{p['name']} is not known or not in reach right now")
        if not account:
            return dict(out, error="The code names no seller")
        out["account"] = account
        if account == self.account.id:
            return dict(out, error="That is your own code")
        if out["device"] is None:
            out["device"] = next((k for k, a in self.topo.items() if a.get("account") == account), None)
        out["online"] = self._device_online(out["device"])
        if account not in self.sellers.cards:
            self.seller_ask(account, wait)
        out["seller"] = self.sellers.summary(account, self.ledger)
        if not out["online"]:
            out["error"] = "The seller's device is not in reach right now"
        return out

    def seller_lookup(self, account=None, name=None, wait=1.0):
        """POST /api/seller/lookup {account | name}: a seller's summary for a profile (asks the neighbours once if unknown)."""
        if name and not account:
            r = self.names_resolve(str(name), wait)
            if r.get("status") not in ("active", "grace"):
                return {"error": f"{name} is not known"}
            account = r["owner"]
        if not (isinstance(account, str) and sellermod._HEX64.match(account)):
            return {"error": "No account named"}
        if account not in self.sellers.cards:
            self.seller_ask(account, wait)
        return self.sellers.summary(account, self.ledger, recent=20)

    def seller_rate(self, rid, stars, text=""):
        """POST /api/seller/rate {rid, stars, text}: rate the seller of one of MY payments, once per payment (a new rating
        of the same payment replaces the old one). Kept here, told to the neighbours, checked by everybody."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        q = self.ledger.redeemed.get(str(rid or ""))
        if q is None or q.get("from") != self.account.id:
            raise ValueError("Not one of your payments")
        if not self.sellers.card(q["to"]):
            self.seller_ask(q["to"], 1.5)
        if not self.sellers.card(q["to"]):
            raise ValueError("The recipient of this payment is not a seller")
        try:
            stars = int(stars)
        except (TypeError, ValueError) as e:
            raise ValueError("Stars are 1 to 5") from e
        old = self.sellers.rating_for(str(rid))
        t = max(int(time.time()), (old["t"] + 1) if old else 0)   # a changed rating in the same second still wins
        r = sellermod.make_rating(self.account, q, stars, text, (self.pay_out.get(str(rid)) or {}).get("item", ""), t)
        res = self.sellers.add_rating(r, self.ledger)
        if res.startswith("bad"):
            raise ValueError(res[5:])
        if res == "parked":
            raise ValueError("This payment is not confirmed here yet")
        if res == "new":
            self._seller_send({"ratings": [r]})
        self.event("rating", f"You rated {self.account_name(q['to'])} {r['stars']} of 5" + (f" · «{r['text']}»" if r["text"] else ""),
                   rid=r["rid"], stars=r["stars"])
        return {"ok": True, "rating": {"rid": r["rid"], "stars": r["stars"], "text": r["text"], "t": r["t"]},
                "summary": self.sellers.summary(q["to"], self.ledger)}

    def names_resolve(self, text, wait=2.0):
        """name.byte -> targets. First from the local state; if the name is unknown, ask the neighbors (answers are the
        signed records themselves, so a neighbor cannot make anything up). Works offline from the cache."""
        if identity.parse(text):   # three-words.id.byte: the automatic short address of an identity (mesh/identity.py)
            return self.id_resolve(text, wait)
        p = names.parse(text)
        if not p or names.check_name(p[0]):
            return {"status": "invalid", "text": text, "reason": names.check_name(p[0]) if p else "Not a BYTE name"}
        r = self.names.resolve(text)
        if r["status"] == "free" and self.links and wait > 0:   # wait 0: only what this device knows, nobody is asked
            rid = random_bytes(8).hex()
            self.name_replies[rid] = []
            for x in list(self.links.values()):
                try:
                    x.send({"type": "names_query", "rid": rid, "name": p[0], "ttl": 3})
                except OSError:
                    pass
            end = time.time() + wait
            while time.time() < end and not self.name_replies[rid]:
                time.sleep(0.05)
            time.sleep(0.15)
            self._take_names(None, self.name_replies.pop(rid))
            r = self.names.resolve(text)
        elif r["status"] not in ("free", "invalid") and self.links:
            checked = self.__dict__.setdefault("_name_checked", {})
            if time.time() - checked.get(p[0], 0) > NAME_RECHECK_S:   # cache: answer now, ask the neighbours in the background
                checked[p[0]] = time.time()
                rid = random_bytes(8).hex()
                self.name_replies[rid] = []
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "names_query", "rid": rid, "name": p[0], "ttl": VOTE_TTL})
                    except OSError:
                        pass
                threading.Timer(2.0, lambda: self._take_names(None, self.name_replies.pop(rid, []))).start()
        return r

    def _names_chained(self) -> bool:
        """New records take the confirmed form once confirmers exist (like payments: before the first stake the older
        rule stays)."""
        return bool(self.ledger) and self.ledger.committee_active()

    def _relay_wage(self, r0: int, r1: int) -> tuple:
        """What the rule paid to relay places in rounds r0..r1-1 from THIS node's own reward receipts (roles relay and
        start; mesh/reward.py): (units, distinct accounts, rounds with such receipts). The basis of the name price
        (mesh/nameprice.py): every node that derived the same receipts computes the same price."""
        led = self.ledger
        if not led or r1 <= r0:
            return 0, 0, 0
        total, places, rounds_ = 0, set(), set()
        with led.lock:
            # the ledger's wage table (Ledger.rule_day, filled with every relay/start receipt it records) outlives the
            # checkpoints that prune the rule receipts of settled rounds (audit dc24: read from the list, the day's wage
            # was gone after the first checkpoint and the price jumped to the whole pot on those nodes)
            for r in range(r0, r1):
                d = led.rule_day.get(r)
                if d:
                    total += sum(d.values())
                    places.update(d)
                    rounds_.add(r)
        return total, len(places), len(rounds_)

    def _relay_places(self, r_now: int) -> int:
        """How many verified relay places the network has at reference round r_now, the denominator of the EXPECTED daily
        wage while the rule receipts of the reference day name nobody (mesh/nameprice.py day_wage, owner 1.1.2027 15:50:
        day 0 of a network, or a day the network stood still). Deterministic where it can be: the distinct accounts the rule
        paid in the LAST settled round with receipts before r_now (every node derives the same receipts); before the first
        settled round the chip places this node saw revealing in the beacon (rounds.remembered_places: the same reveals
        that make the seed every node agrees on), its own place included. 0 = nothing known, the caller divides by one."""
        led = self.ledger
        end = int(r_now) - nameprice.SETTLED_BACK
        if led:
            with led.lock:
                paid = [r for r, d in led.rule_day.items() if r < end and d]
                if paid:
                    return len(led.rule_day[max(paid)])
        rd = getattr(self, "rounds", None)
        if rd is not None and rd.on:
            try:
                seen = dict(rd.remembered_places(int(r_now)))
                if self.account and rd.place_of(self.account.id):
                    seen.setdefault(self.account.id, "own")
                return len(seen)
            except Exception:   # noqa: BLE001 - the price never breaks on a place lookup
                return 0
        return 0

    def _reward_round(self, t) -> int:
        """Round number of the reward at unix time t in this network (lab rounds of a developer block included)."""
        rd = getattr(self, "rounds", None)
        if rd is not None and rd.on:
            return reward.round_of(t, rd.start, rd.round_s)
        return reward.round_of(t)

    def _names_reveal(self, h) -> str:
        """Commit-reveal, second step: my commit `h` is certified (else certify it now); once it is one epoch old the claim
        is published with commit and salt and certified at once (then the fee, names_certify). Returns the stage."""
        m = self.names.mine.get(h)
        if not m or not self.ledger:
            return "lost"
        rec = (self.names.commits.get(h) or {}).get("record")
        if rec is None:
            self.names.forget_commit(h)
            return "lost"
        if not self.names.commit_bundle(h):
            if self.collect_name_cert(rec) is None:
                return "reserved"
        e = self.ledger.now_epoch()
        if not self.names.commit_ready(h, e):
            b = self.names.commit_bundle(h)
            if b and e > b["cert"]["epoch"] + names.COMMIT_EPOCHS:
                self.names.forget_commit(h)
                return "lost"
            return "reserved"
        if self.names.state(m["name"]).get("owner") == self.account.id:
            self.names.forget_commit(h)   # already mine (a second tap, a retry): nothing to reveal
            return "confirmed"
        why = self.names.can_claim(m["name"], self.account.id)
        if why:
            self.names.forget_commit(h)
            self.event("name", f"{names.display(m['name'])}: {why}; the reservation was free, nothing was charged")
            return "lost"
        self._give_other_nick(m["name"])
        r, stage = self._names_new("claim", m["name"], commit=h, salt=m["salt"])
        self.names.forget_commit(h)
        entries = self._nick_entries(m["name"], None)
        if entries:
            self.names_set(m["name"], entries)
        return stage

    def _give_other_nick(self, name) -> str:
        """ONE @name per wallet (owner 1.1.2027 16:38): before this wallet claims the handle `name`, the handle it holds now
        is given up (record op «give»: free for everybody from then on; the wallet's free random name can be taken back
        for nothing at any time). Web names (word.byte) are not touched. Returns the handle given up, or ""."""
        if not names.is_nick(name):
            return ""
        old = self.names.other_nick(self.account.id, name)
        if not old:
            return ""
        if self._names_chained() and self.names.head(old, certified_only=True):
            self._names_new("give", old)   # the confirmed form: the give chains onto the certified head and is certified
        else:
            # the older form: a name the confirmers never certified (the free name is claimed at the first start, before any
            # stake exists) gets no vote for a chained give (its certified state is «free»), so the give is of the older form
            # too: it applies on every node that holds the record and never waits for a certificate (lab 1.1.2027, run 3)
            self._names_publish(names.sign_record(self.account, "give", old))
        self.event("name", f"{names.display(old)} given up for {names.display(name)}: one @name per device")
        return old

    def _names_new(self, op, name, **kw):
        """Publish a record of the confirmed form (provisional until certified) and try to certify it at once."""
        r = self._names_publish(names.sign_record(self.account, op, name, prev=self.names.head(name), **kw))
        stage = self.names_certify(r) if r["prev"] == self.names.head(name, certified_only=True) else "provisional"
        return r, stage

    def names_info(self):
        mine = self.names.owned_by(self.account.id)
        nicks = self.names.owned_by(self.account.id, nick=True)
        main = self.names.nick_of_wallet(self.account.id)
        for m in mine + nicks:
            m["days_left"] = int((m["expires"] - time.time()) // 86400)
        for m in nicks:   # one name (15.12.2026): @word for contacts, word.byte for the own site
            m["web"] = names.label(m["name"]) + "." + names.TLD
            m["site"] = (names.site_of(m["entries"]) or [None])[0]
            m["main"] = m["name"] == main
            # the name itself is confirmed when its ownership rests on certified records; a pending change (main name, site)
            # waits apart in `pending` and does not make the name look unconfirmed (Phone C 15.12. 11:13)
            m["owner_confirmed"] = self.names.state(m["name"], certified_only=True).get("owner") == self.account.id
        nicks.sort(key=lambda m: (not m["main"], m["since"]))
        for m in mine + nicks:   # what a renewal costs today (price of the day, mesh/nameprice.py) and how long it is valid
            q = self.names.quote(m["name"], self.account.id)
            m["renew_price"], m["renew_days"], m["renew_text"] = q["price"], q["days"], q["days_text"]
            m["never_expires"] = bool(m.get("never_expires"))
        pending = [{k: x[k] for k in ("name", "op", "stage", "fee_due", "t")} for x in self.names.pending(self.account.id)]
        return {"wallet": self.account.id, "mine": mine, "nicks": nicks, "nick": main,
                "pending": pending, "confirmers": self._names_chained(),
                "device": self.signing_key.id, "balance": self.ledger.balance() if self.ledger else None,
                "fee_to": names.FEE_TO, "fee_pot": "reward", "term_days": names.YEAR // names.DAY,
                "free": self.names_free_name(), "identity": self.identity_status()}

    def names_free_name(self) -> str:
        """My free handle (owner 15.12.2026 16:53): the one I hold, else the first of my free names nobody took."""
        mine = [s["name"] for s in self.names.owned_by(self.account.id, nick=True) if names.free_form(s["name"])]
        if mine:
            return mine[0]
        if not self.free_name_auto:
            return ""
        return next((n for n in names.free_names(self.account.id) if self.names.can_claim(n, self.account.id) is None), "")

    def names_free(self):
        """Every wallet gets a random name for free: claimed once, when the wallet holds no handle yet (also offline, then
        provisional until the confirmers certify it). Choosing an own name later costs the fee; the free one stays."""
        if not self.ledger or not self.free_name_auto:
            return None
        if self.names.owned_by(self.account.id, nick=True) or any(
                names.is_nick(p["name"]) and p["op"] == "claim" and p["stage"] != "lost" for p in self.names.pending(self.account.id)):
            return None
        name = self.names_free_name()
        if not name:
            return None
        try:
            return self.names_claim(name)
        except ValueError as e:
            self.event("name", f"free name {name}: {e}")
            return None

    def names_check(self, name, years=1):
        """A typed «word» or «@word» is the wallet's ONE @name (contact address and word.byte site, 15.12.2026; one per
        wallet since 1.1.2027 16:38, a new one replaces the held one, `replaces`); a typed «word.byte» is a web name of its
        own (any number per wallet, `domain` true, the same price). The price
        (owner 16.12.2026 15:33, steps of ten in seconds since 1.1.2027 15:53): 10^5 / 10^6 / 10^7 seconds of the wage of
        a verified relay place of the day before (6+ / 4-5 / 1-3 characters), the same for everybody; `days_text` says
        «≈ 1 day / ≈ 12 days / ≈ 4 months» of relay earnings, `seconds` the step, `known` False while the price rests on the
        expected wage (pot / `places` verified places, day 0), `term_days` how long it is valid (one year from the
        payment). `years` is taken for older apps and ignored."""
        name = (name or "").strip().lower()
        # «word.byte» typed = a web name of its own (owner 1.1.2027 16:38: any number of them, the same price, held by the
        # wallet next to its one @name); «word» and «@word» = the wallet's one @name (it serves word.byte too, 15.12.2026)
        domain = name.endswith("." + names.TLD) and not names.is_nick(name)
        if domain:
            name = name[:-len(names.TLD) - 1]
        word = names.normalize_nick(name)
        name = (word if domain else names.NICK + word) if word else name
        why = self.names.can_claim(name, self.account.id)
        q = self.names.quote(name, self.account.id) if why is None else None
        # one @name per wallet: claiming another handle replaces the one held now (the node gives it up with the claim)
        replaces = self.names.other_nick(self.account.id, name) if why is None and names.is_nick(name) else ""
        return {"name": name, "ok": why is None, "reason": why, "nick": names.is_nick(name), "domain": not names.is_nick(name),
                "replaces": replaces,
                "price": q["price"] if q else None, "price_text": str(q["price"]) if q else None,
                "days": q["days"] if q else None, "days_text": q["days_text"] if q else None, "seconds": q["seconds"] if q else None,
                "wage": q["wage"] if q else None, "places": q["places"] if q else None, "known": q["known"] if q else None,
                "basis": q.get("basis") if q else None,
                "term_days": names.YEAR // names.DAY, "free": bool(q and q["free"]),
                "suggestions": [] if why is None else self.names.suggest(name, self.account.id)}

    def nick_search(self, text, wait=2.0):
        """People by handle, ONLY the exact name (owner 15.12.2026 17:08): «Hans-Peter», «hans peter», «@HansPeter» find
        @hanspeter or @hans-peter (case, spaces, hyphens and the @ do not matter), nothing that merely starts with or contains
        the word and no look-alikes: no suggestions while typing, only who knows the name finds the person (anonymity, like
        «no nearby list»). If the local records do not have it, the neighbours are asked for the exact handle (the answer is
        the signed records). Every hit says whether the person is already a contact, which of the named devices is online
        now, and that it points to a wallet. Nothing found: `hint` says why in plain words («device» = a device name
        like BYTE-Brook2E, which is not a contact name)."""
        q = names.normalize_nick(text)
        exact = lambda: [h for h in (self.names.search_nicks(q) if q else []) if h["match"] == "exact"]   # noqa: E731
        hits = exact()
        if q and not hits and self.links:
            rid = random_bytes(8).hex()
            self.name_replies[rid] = []
            for cand in dict.fromkeys((q, q.replace("-", ""))):
                if names.check_name(names.NICK + cand) is not None:
                    continue
                for x in list(self.links.values()):
                    try:
                        x.send({"type": "names_query", "rid": rid, "name": names.NICK + cand, "ttl": 3})
                    except OSError:
                        pass
            end = time.time() + wait
            while time.time() < end and not self.name_replies[rid]:
                time.sleep(0.05)
            time.sleep(0.15)
            self._take_names(None, self.name_replies.pop(rid))
            hits = exact()
        now_ = time.time()
        for h in hits:
            devs = [t["value"] for t in h["targets"] if t["kind"] == "node"]
            online = [d for d in devs if d in self.links or (d in self.topo and now_ - self.topo[d].get("time", 0) < 20)]
            h["devices"], h["online"] = devs, online
            h["device"] = (online or devs or [None])[0]
            h["mine"] = h["owner"] == self.account.id
            # an own device first: it may also stand in the contact book (linked before it joined the group), and the app
            # said «Already a contact» of the owner's own Ultrabook (1.1.2027, task 0b79)
            st = next((self.contact_book.state(d) for d in devs if self.contact_book.state(d)), None)
            h["contact"] = "own" if any(d in self.own.members() for d in devs) else (st or "")
            h["wallet"] = next((t["value"] for t in h["targets"] if t["kind"] == "wallet"), h["owner"])
            h["seller"] = self.sellers.summary(h["owner"], self.ledger) if self.sellers.is_seller(h["owner"]) else None
        hint = ""
        if not hits:
            hint = "short" if len(q.replace("-", "")) < names.MIN_LEN else "device" if names.device_like(text) else "none"
        return {"text": text, "query": q, "hits": hits, "hint": hint}

    def nick_devices(self, text, wait=2.0):
        """The devices behind «@hanspeter», online ones first (asks the neighbours if the handle is unknown here; wait 0:
        only what this device knows). What the person typed may differ in hyphens or look-alike letters («@Hans-Peter»): a
        handle with the same skeleton is unique in the network (look-alikes cannot be claimed), so that one is meant."""
        q = names.normalize_nick(text)
        r = self.names_resolve(names.NICK + q, wait) if q else {"status": "invalid"}
        if r.get("status") not in ("active", "grace"):
            same = [h for h in self.names.search_nicks(q) if h["match"] in ("exact", "look-alike")] if q else []
            if not same:
                return []
            r = self.names.resolve(same[0]["name"])
        if r.get("status") not in ("active", "grace"):
            return []
        devs = [t["value"] for t in r.get("targets", []) if t["kind"] == "node"]
        now_ = time.time()
        return sorted(devs, key=lambda d: not (d in self.links or (d in self.topo and now_ - self.topo[d].get("time", 0) < 20)))

    def nick_device(self, text):
        """One device to send to for «@hanspeter» (the online one), or ValueError."""
        devs = self.nick_devices(text)
        if not devs:
            p = names.parse(text)
            raise ValueError(f"{names.display(p[0]) if p else text} is not known or not in reach right now")
        return devs[0]

    def _names_publish(self, r):
        res = self.names.add(r)
        if res != "new":
            raise ValueError(f"Record not accepted: {res}")
        self._names_send([r])
        return r

    def names_claim(self, name, years=1, entries=None):
        """Claim a name: valid one year from the payment (`years` is taken for older apps and ignored). Confirmed form,
        paid name: commit-reveal (owner 16.12.2026 15:33): the commit is certified now (stage «reserved», no money, no
        name shown to anybody), the claim itself follows in the next epoch (_names_reveal from the online tick) and
        pays the fee with its certificate. Free name: claimed directly."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        c = self.names_check(name)
        s = self.names.state(c["name"])
        if not c["ok"] and s.get("owner") == self.account.id and time.time() - s.get("since", 0) < 600:
            # the same claim twice (a second tap, a retry after a slow answer): the first one stands, nothing is paid again
            return {"state": s, "price": 0, "stage": "already", "already": True, "confirmed": s.get("confirmed", False)}
        if not c["ok"]:
            raise ValueError(c["reason"])
        if self._names_chained():   # confirmed form: no money now, the fee is due with the certificate
            if c["price"]:
                have = self.names.my_commit(c["name"], self.account.id)
                if have is not None:   # a second tap while the reservation waits: nothing new, nothing paid
                    return {"state": s, "price": c["price"], "stage": "reserved", "already": True, "confirmed": False}
                if self.ledger.available() < c["price"]:   # the confirmers refuse a commit the wallet cannot pay for
                    # (names.vote_for); say it here instead of a reservation that never confirms (lab 16.12., task e6fa)
                    raise ValueError(f"Not enough BYTE for this name: it costs {units.fmt(c['price'])} BYTE "
                                     f"({c['days_text']} of relay earnings), you have {units.fmt(self.ledger.available())} BYTE")
                rec = self.names.commit_record(self.account, c["name"])
                h = rec["name"][len(names.COMMIT):]
                stage = self._names_reveal(h)
                self.event("name", f"{names.display(c['name'])} reserved: the name is revealed and confirmed in the next epoch, "
                                   f"then the fee of {units.fmt(c['price'])} BYTE ({c['days_text']} of relay earnings) is due"
                           if stage == "reserved" else f"Claimed {names.display(c['name'])}: {stage}")
                return {"record": rec, "state": self.names.state(c["name"]), "price": c["price"], "stage": stage,
                        "confirmed": stage == "confirmed", "days_text": c["days_text"]}
            self._give_other_nick(c["name"])
            r, stage = self._names_new("claim", c["name"])
            entries = self._nick_entries(c["name"], entries)
            if entries:
                self.names_set(c["name"], entries)
            self.event("name", f"Claimed {names.display(c['name'])} (free name), " + ("confirmed" if stage == "confirmed" else
                                                                                      "provisional: not confirmed yet"))
            return {"record": r, "state": self.names.state(c["name"]), "price": 0, "stage": stage,
                    "confirmed": stage == "confirmed"}
        q = None
        if c["price"]:   # the fee: to the rule account, into the next round's reward (the own free name costs nothing)
            q = self.ledger.pay(names.FEE_TO, c["price"], reference="name:" + c["name"])
            self.save_ledger()
            self._spread([q])
        self._give_other_nick(c["name"])
        r = self._names_publish(names.sign_record(self.account, "claim", c["name"], **({"fee": q} if q else {})))
        entries = self._nick_entries(c["name"], entries)
        if entries:
            self.names_set(c["name"], entries)
        self.event("name", f"Claimed {names.display(c['name'])} for one year, "
                           + (f"{units.fmt(c['price'])} BYTE into the next round's reward" if q else "free"))
        return {"record": r, "state": self.names.state(c["name"]), "price": c["price"], "days_text": c["days_text"]}

    def _nick_entries(self, name, entries):
        """A handle always points to its person (the wallet and this device); a site given with the claim comes on top."""
        if not names.is_nick(name):
            return entries
        site = names.site_of(entries)[:1]
        return {"": [{"kind": "wallet", "value": self.account.id}, {"kind": "node", "value": self.signing_key.id}] + site}

    def names_renew(self, name, years=1):
        """Renew for one year from today at the price of the day (`years` is taken for older apps and ignored)."""
        s = self.names.state(name)
        if s["status"] not in ("active", "grace") or s["owner"] != self.account.id:
            raise ValueError("Not your name")
        if s.get("never_expires"):
            return {"state": s, "price": 0, "stage": "already", "already": True, "confirmed": s.get("confirmed", False)}
        price = self.names.price(name, self.account.id)
        now = time.time()
        if any(p["name"] == name and p["op"] == "renew" and p["stage"] != "lost" for p in self.names.pending(self.account.id))                 or any(x["r"]["op"] == "renew" and x["r"]["owner"] == self.account.id and now - x["r"]["t"] < 120
                       for x in list(self.names.recs.get(name, {}).values())):
            # a renewal of this name is already on its way (double tap, Phone C 15.12. 09:58: two renewals 7 s apart = paid twice)
            return {"state": s, "price": 0, "stage": "already", "already": True, "confirmed": False}
        if self._names_chained():
            r, stage = self._names_new("renew", name)
            return {"state": self.names.state(name), "price": price, "stage": stage, "confirmed": stage == "confirmed"}
        q = None
        if price:
            q = self.ledger.pay(names.FEE_TO, price, reference="renew:" + name)
            self.save_ledger()
            self._spread([q])
        self._names_publish(names.sign_record(self.account, "renew", name, **({"fee": q} if q else {})))
        return {"state": self.names.state(name), "price": price}

    def names_set(self, name, entries):
        s = self.names.state(name)
        if s["status"] not in ("active", "grace") or s["owner"] != self.account.id:
            raise ValueError("Not your name")
        if not (names.nick_entries_ok if names.is_nick(name) else names.entries_ok)(entries):
            raise ValueError("Entries are not valid")
        if self._names_chained():
            r, stage = self._names_new("set", name, seq=s["seq"] + 1, entries=entries)
            return dict(self.names.state(name), stage=stage)
        self._names_publish(names.sign_record(self.account, "set", name, seq=s["seq"] + 1, entries=entries))
        return self.names.state(name)

    def names_main(self, name):
        """«Use as main name»: a set of the handle with the same entries and «main»: true. Contacts and the own profile show
        this handle from then on; the other handles keep working."""
        s = self.names.state(name)
        if not names.is_nick(name) or s["status"] != "active" or s["owner"] != self.account.id:
            raise ValueError("Not your name")
        ent = s["entries"] or {"": [{"kind": "wallet", "value": self.account.id}, {"kind": "node", "value": self.signing_key.id}]}
        if self._names_chained():
            r, stage = self._names_new("set", name, seq=s["seq"] + 1, entries=ent, main=True)
            return dict(self.names.state(name), stage=stage)
        self._names_publish(names.sign_record(self.account, "set", name, seq=s["seq"] + 1, entries=ent, main=True))
        return self.names.state(name)

    def names_site(self, name, kind="content", value=None):
        """Show a web site at word.byte: the site target of the name @word (or of an older domain) is replaced, the wallet and
        device targets stay. value None takes the site off."""
        name = (name or "").strip().lower()
        if name.endswith("." + names.TLD):
            name = name[:-5]
        if not names.is_nick(name) and self.names.state(name).get("owner") != self.account.id:
            name = names.NICK + name
        s = self.names.state(name)
        if s["status"] not in ("active", "grace") or s["owner"] != self.account.id:
            raise ValueError("Not your name")
        site = [{"kind": kind, "value": value}] if value else []
        # the paths under the name (name.byte/blog, /app/…, /live/…) stay: a set replaces all entries, so before, every
        # republish from Hosting wiped them (task 0f63, 1.1.2027)
        paths = {k: list(v) for k, v in (s["entries"] or {}).items() if k != ""}
        if not names.is_nick(name):
            return self.names_set(name, dict(paths, **{"": site})) if site else self.names.state(name)
        keep = [t for t in (s["entries"] or {}).get("", []) if t["kind"] not in names.SITE_KINDS] or             [{"kind": "wallet", "value": self.account.id}, {"kind": "node", "value": self.signing_key.id}]
        return self.names_set(name, dict(paths, **{"": keep + site}))

    def names_mount(self, name, key, kind="content", value=None):
        """A path under my name (owner 16.12.2026, «like the web»): name.byte/<folder> = another site, /app/<prog> = a
        program, /live/<channel> = a live channel (value «<device>/<channel>»); value None takes the path off. Works for
        the name @word (word.byte) and for an older domain; blog.name.byte and name.byte/blog are the same entry."""
        name = (name or "").strip().lower()
        if name.endswith("." + names.TLD):
            name = name[:-5]
        if not names.is_nick(name) and self.names.state(name).get("owner") != self.account.id:
            name = names.NICK + name
        s = self.names.state(name)
        if s["status"] not in ("active", "grace") or s["owner"] != self.account.id:
            raise ValueError("Not your name")
        key = str(key or "").strip().strip("/").lower()
        if not names.path_key(key):
            raise ValueError("Not a path: a folder name, app/<program> or live/<channel>")
        ent = {k: list(v) for k, v in (s["entries"] or {}).items()}
        if names.is_nick(name) and "" not in ent:
            ent[""] = [{"kind": "wallet", "value": self.account.id}, {"kind": "node", "value": self.signing_key.id}]
        if value:
            ent[key] = [{"kind": kind, "value": str(value)}]
        else:
            ent.pop(key, None)
        if not ent:
            raise ValueError("Nothing left to show under this name")
        return self.names_set(name, ent)

    def names_transfer(self, name, to):
        s = self.names.state(name)
        if s["status"] != "active" or s["owner"] != self.account.id:
            raise ValueError("Not your name")
        if self._names_chained():
            r, stage = self._names_new("transfer", name, to=to)
            return dict(self.names.state(name), stage=stage)
        self._names_publish(names.sign_record(self.account, "transfer", name, to=to))
        return self.names.state(name)

    def my_code(self):
        a = address.all_texts(self.signing_key.id)
        qr = address.qr_encode(self.card)
        return dict(a, id=self.signing_key.id, qr=qr,
                    share=f"My BYTE address: {a['en']} (check characters {a['check']})\n{qr}")

    def address_book(self):
        nearby = []
        with self.lock:
            for l in self.links.values():
                if l.open:
                    nearby.append(dict(address.all_texts(l.id), node=l.id, name=l.peer["name"], kind=l.kind))
        return {"contacts": self.contacts.view(), "nearby": nearby, "known": self.directory.count()}

    def save_contact(self, d):
        if d.get("qr"):
            k = address.qr_decode(d["qr"])
        else:
            k = self.directory.card_of(d.get("id", ""))
        if not k:
            raise ValueError("This device is not known yet.")
        is_new = not self.contacts.find(k["id"])
        c = self.contacts.save(k, d.get("name", ""))
        self.event("contact", f"Contact «{c['name']}» " + ("saved" if is_new else "renamed"))
        return self.address_book()

    def _spread(self, receipts, except_id=None):
        if receipts:
            self._gossip_out("ledger", receipts, except_id)

    # ---------- Forwarding ----------
    def _payable_total(self):
        return sum(self.payable.values())

    def _data(self, l, header, raw):
        try:
            clear = self.sealer.open(raw, b"BYTE-onion")
        except CryptoError:
            return self._error(l, header["rid"], "Onion layer not for me")
        layer, inner = unpack(clear)
        z, b = int(header["promised"]), int(header["bytes"])
        if layer.get("promised") != z or layer.get("bytes") != b:
            return self._error(l, header["rid"], "Promise does not match the layer")
        # a promise below 0 or a size below the onion's real size is no price (task 61b2): `bytes` is what every hop charges
        # for, so 10 announced for 50 kB made a big onion cost like a tiny one; a payment announces PAY_UNITS (checked below)
        if z < 0 or b < 0 or not (header.get("flat") or b >= len(raw))                 or not _is_int(layer.get("max_reply", 0)) or layer.get("max_reply", 0) < 0:
            return self._error(l, header["rid"], f"{self.public_name}: the announced size or price is not true")
        if header.get("flat"):   # a payment: counts as `bytes` whatever its size (PAY_UNITS, or under price:fee as many bytes as it moves
            # whole BYTE, pricing.pay_units; the receiver checks that against the amount), so the packet must really be small (mesh/pricing.py)
            if b < pricing.PAY_UNITS or not pricing.flat_ok(len(raw), layer.get("max_reply", 0), self.pay_max):
                return self._error(l, header["rid"], f"{self.public_name}: not a small packet, the flat payment price does not apply")
        if layer["type"] == "relay":
            return self._relay(l, header, layer, inner, z, b, flat=bool(header.get("flat")))
        if layer["type"] == "dest":
            # one thread per request, bounded per link (security audit 6373, E7; task 3812): the 65th at once gets an
            # error back (the sender picks another way), nothing is dropped in silence
            with self.lock:
                busy = self._dest_busy.get(l.id, 0)
                if busy >= DEST_PER_LINK_MAX:
                    refuse = True
                else:
                    refuse = False
                    self._dest_busy[l.id] = busy + 1
            if refuse:
                return self._error(l, header["rid"], f"{self.public_name}: busy with {busy} requests of this link, try again")
            threading.Thread(target=self._destination_bounded, args=(l, header, layer, inner, z, b), daemon=True).start()

    def _destination_bounded(self, l, header, s, inner, z, b):
        try:
            self._destination(l, header, s, inner, z, b)
        finally:
            with self.lock:
                n = self._dest_busy.get(l.id, 0) - 1
                if n <= 0:
                    self._dest_busy.pop(l.id, None)
                else:
                    self._dest_busy[l.id] = n

    @staticmethod
    def exit_upstream_budget(max_reply) -> int:
        """Bytes the exit may pull from the internet for one page request (security audit 6373, E7; task 3812): a small
        multiple of what the asker pays for (`max_reply`), at least the page itself, never above EXIT_UPSTREAM_MAX
        (also for `max_reply` 0 = no limit). Pictures are shrunk before they go back, so the upstream is larger than the
        reply by design; a factor of 8 keeps every honest page (Wikipedia full: ~5 MB up, 0.9 MB back)."""
        cap = int(max_reply or 0)
        if cap <= 0:
            return EXIT_UPSTREAM_MAX
        return max(EXIT_UPSTREAM_MIN, min(EXIT_UPSTREAM_MAX, cap * EXIT_UPSTREAM_FACTOR))

    def _relay(self, l, header, s, inner, z, b, flat=False):
        to, rp, max_r = s["to"], int(s["relay_price"]), 0 if flat else int(s.get("max_reply", 0))
        if rp < 0:   # a negative price for the next hop passed the price check with a promise of 0 (task 61b2)
            return self._error(l, header["rid"], f"{self.public_name}: price too low")
        if self.cfg.get("pause_relay"):   # mobile cost protection / "Relay" switch off
            return self._error(l, header["rid"], f"{self.public_name}: is not relaying right now")
        ways = self._link_ways(l)
        if not relayways.allows(self.cfg.get("relay_ways"), ways):   # the owner relays only over the ways chosen on Connect
            return self._error(l, header["rid"], f"{self.public_name}: does not relay over this way")
        if z - rp < pricing.rate_for_way(self.cfg, self.link_way(l)):   # the price of the way it came in over
            return self._error(l, header["rid"], f"{self.public_name}: price too low")
        if to not in self.links and not s.get("store"):
            return self._error(l, header["rid"], f"{self.public_name}: next hop not reachable")
        if to not in self.links and not self.fair.may_hold(l.id, len(inner)):
            return self._error(l, header["rid"], f"{self.public_name}: storage share of this link is full")
        if rp:   # no credit: advance payment to the next hop only from own balance
            if not self.ledger or self.ledger.available() < self._payable_total() + rp * (b + max_r):   # both in units
                # the relay's own money is short, not the asker's: say both numbers (task 383a: the phone read «own balance
                # does not cover the relaying» from the dial-in relay with 12 BYTE as its own «not enough balance»)
                have = self.ledger.available() if self.ledger else 0
                need = self._payable_total() + rp * (b + max_r)
                return self._error(l, header["rid"], f"{self.public_name}: own balance does not cover the relaying (this relay "
                                                     f"holds {units.fmt(have)} BYTE, {units.fmt(need)} BYTE needed to pay the next "
                                                     f"hop forward; the asker's balance is not the issue)")
        if self.receivable.get(l.id, 0) + z * (b + max_r) > int(self.cfg.get("max_unpaid", MAX_UNPAID_BYTE)) * pricing.RATE_BASE:
            return self._error(l, header["rid"], f"{self.public_name}: too much unpaid")
        if z and self._unpaid(l):   # credit policy of this relay (task dc24): first the open invoice, then the next onion
            return self._error(l, header["rid"], f"{self.public_name}: unpaid invoice")
        with self.lock:
            self.circuits[(to, s["rid"])] = {"back": l.id, "rid": header["rid"], "z": z, "rp": rp, "t": time.time(),
                                             "bytes": b, "reply": 0, "max": max_r, "flat": flat,
                                             "cap": reply_cap(pricing.PAY_REPLY_MAX if flat else int(s.get("max_reply", 0)))}
            self.receivable[l.id] = self.receivable.get(l.id, 0) + z * b
            self.payable[to] = self.payable.get(to, 0) + rp * b
            self.onward[to] = self.onward.get(to, 0) + rp * b
            self.counters["relayed_bytes"] += len(inner)
            self.counters["relayed_requests"] += 1
            self.relay_flow.append((time.time(), len(inner)))
            self.relay_times.append(time.time())
        self.relay_book.note(l.id, l.peer.get("name", ""), ways, len(inner), (z - rp) * b)   # hundredths of a BYTE
        out = {"type": "data", "rid": s["rid"], "promised": rp, "bytes": b, **({"flat": True} if flat else {})}
        if to not in self.links:   # store and forward: keep until the next hop is in range
            with self.lock:
                self.held.setdefault(to, []).append((out, inner))
                self.circuits[(to, s["rid"])]["t"] = time.time() + 86400
            l.send({"type": "stored", "rid": header["rid"], "at": self.public_name})
            return self.event("stored", f"{self.name_of(to)} not reachable: message stored "
                              f"({len(inner)} B, content unreadable)", bytes=len(inner))
        try:
            nxt = self.links.get(to)
            if nxt is None:
                raise OSError("link closed")
            nxt.send(out, inner)
        except OSError as e:
            # the next hop fell away between the check and the send: until 0.116 the booking stayed (the sender owed this
            # relay for an onion that never left) and nothing went back, so the sender waited 120 s (task dc24)
            with self.lock:
                self.circuits.pop((to, s["rid"]), None)
                self.receivable[l.id] = max(0, self.receivable.get(l.id, 0) - z * b)
                self.payable[to] = max(0, self.payable.get(to, 0) - rp * b)
                self.onward[to] = max(0, self.onward.get(to, 0) - rp * b)
            return self._error(l, header["rid"], f"{self.public_name}: next hop not reachable ({e})")
        self.event("relayed", f"relaying onion: {self.name_of(l.id)} → {self.name_of(to)} "
                   f"({len(inner)} B, content unreadable)", bytes=len(inner))

    def _reply(self, l, header, raw):
        k = (l.id, header["rid"])
        w = self.pending.get(k)
        if w is not None:   # own request
            if w["bytes"] + len(raw) > w.get("cap", float("inf")):   # never pay for more than the largest reply asked for
                w["error"] = "The reply is larger than asked for"
                w["done"].set()
                return
            nr = header.get("nr")
            plain = self._reply_part(w, nr, raw)
            if plain is None:
                # security audit 6373: the first hop (or any relay) could send bytes of its own and the sender booked
                # them as debt before the seal was checked at the end; now a part that is not the destination's sealed
                # answer is never paid for and ends the request
                w["error"] = "The reply was not the destination's (a relay sent bytes of its own)"
                w["done"].set()
                return
            with self.lock:
                if not w.get("flat"):   # a flat-priced payment: the reply is included
                    self.payable[l.id] = self.payable.get(l.id, 0) + w["z1"] * len(raw)
                self.counters["received_bytes"] += len(raw)
            w["parts"].append((nr, plain))
            w["bytes"] += len(raw)
            if header.get("end"):
                w["done"].set()
            return
        sp = self.late.get(k)
        if sp is not None:   # own message delivered late: the confirmation comes back over the return path
            sp["parts"].append((header["nr"], raw))
            if header.get("end"):
                self.late.pop(k, None)
                for c in self.chat:
                    if c.get("seq") == sp["chat_seq"]:
                        c["state"] = "delivered"
                self._save_chat()
                self.event("chat", f"Message to {sp['to']} delivered later")
            return
        kr = self.circuits.get(k)
        if kr is None:
            return
        back = self.links.get(kr["back"])
        if "cap" in kr and kr["reply"] + len(raw) > kr["cap"]:
            # more than the sender promised (max_reply): this relay would owe the next hop for bytes nobody promised to pay
            # (task 61b2). The circuit ends here, the sender hears why.
            with self.lock:   # the tick iterates circuits under the lock: a pop beside it killed the tick thread (dc24)
                self.circuits.pop(k, None)
            if back:
                self._error(back, kr["rid"], f"{self.public_name}: the reply is larger than promised")
            return
        with self.lock:
            kr["reply"] += len(raw)
            if not kr.get("flat"):   # a flat-priced payment: the reply is included
                self.receivable[kr["back"]] = self.receivable.get(kr["back"], 0) + kr["z"] * len(raw)
                self.payable[l.id] = self.payable.get(l.id, 0) + kr["rp"] * len(raw)
                self.onward[l.id] = self.onward.get(l.id, 0) + kr["rp"] * len(raw)
            self.counters["relayed_bytes"] += len(raw)
            self.relay_flow.append((time.time(), len(raw)))
        if back:
            back.send({"type": "reply", "rid": kr["rid"], "nr": header["nr"], "end": header.get("end")}, raw)
        if header.get("end"):
            self.event("relayed", f"Reply back: {self.name_of(l.id)} → {self.name_of(kr['back'])} "
                       f"({kr['reply']} B encrypted)", bytes=kr["reply"])
            with self.lock:
                self.circuits.pop(k, None)
            if back:
                self._send_invoice(back)

    @staticmethod
    def _reply_part(w, nr, raw):
        """The plain text of one reply part of my own request, or None when it is not a fresh part sealed by the
        destination with the request's reply key (security audit 6373)."""
        if type(nr) is not int or nr < 0 or any(p[0] == nr for p in w["parts"]) or w.get("key") is None:
            return None
        try:
            return sym_decrypt(w["key"], nr, raw, b"BYTE-reply")
        except (CryptoError, ValueError, TypeError):
            return None

    def _stored(self, l, header):
        k = (l.id, header["rid"])
        if k in self.pending:
            self.pending[k]["stored"] = header["at"]
            self.pending[k]["done"].set()
            return
        kr = self.circuits.get(k)
        if kr and kr["back"] in self.links:
            self.links[kr["back"]].send({"type": "stored", "rid": kr["rid"], "at": header["at"]})

    def _error(self, l, rid, text):
        self.event("error", text)
        try:
            l.send({"type": "error", "rid": rid, "text": text})
        except OSError:
            pass

    def _error_back(self, l, header):
        k = (l.id, header["rid"])
        text = str(header.get("text", ""))[:300]   # a relay's words, bounded (security audit 6373: 4 MB of any type reached the app)
        if k in self.pending:
            self.pending[k]["error"] = text
            self.pending[k]["done"].set()
            return
        with self.lock:
            kr = self.circuits.pop(k, None)
        if kr and kr["back"] in self.links:
            self.links[kr["back"]].send({"type": "error", "rid": kr["rid"], "text": text})

    # ---------- Destination: exit, pages, payments ----------
    def seen_from(self, l, what, sender=None):
        """The address this device sees for an incoming request or call: the previous hop (the sender itself only with
        0 relays). Kept for the privacy test and shown in the chat."""
        try:
            ip = l.sock.getpeername()[0]
        except (OSError, AttributeError, IndexError, TypeError):
            ip = None
        e = {"time": now(), "what": what, "hop": l.id, "hop_name": self.name_of(l.id), "kind": l.kind, "ip": ip,
             "sender": sender, "sender_name": self.name_of(sender) if sender else None,
             "direct": bool(sender) and sender == l.id}
        with self.lock:
            self.seen_log.append(e)
            del self.seen_log[:-50]
        return e

    def _destination(self, l, header, s, inner, z, b):
        try:
            a = s["request"]
            seen = self.seen_from(l, a.get("kind"), a.get("from") or s.get("sender"))
            key = bytes.fromhex(s["reply_key"])
            if not isinstance(a, dict) or len(key) != 32:
                raise ValueError("form")
        except (KeyError, TypeError, ValueError, AttributeError):
            # security audit 6373: a layer without request or reply key killed this thread before the try below; the
            # sender waited its whole time limit and every relay kept the circuit for ten minutes
            self._error(l, header["rid"], f"{self.public_name}: malformed request")
            return
        t0 = time.time()
        upstream = 0   # bytes the internet exit pulled for this request (fair share, E7)
        # whose page cache (mesh/internet_exit.prepare): the proven sender only; a claimed id without its proof could
        # read somebody else's cache, an unproven request gets none (task 96c3)
        asker = s["sender"] if s.get("sender") and verify(s["sender"], b"BYTE-direct|" + s["reply_key"].encode(),
                                                           s.get("proof", "")) else None
        try:
            kind = a.get("kind")
            if z and self._unpaid(l):   # this host's credit policy, like a relay's (task dc24)
                raise ValueError(f"{self.public_name}: unpaid invoice")
            # one price check for every paid kind (task dc24): until 0.116 only the exit compared the promise with its price;
            # a changed client promised 0 to a page, site, search, program or live channel and got it free
            want = self._dest_want(a, kind)
            if z < want:
                raise ValueError("Promise below my exit price" if kind in ("web", "tcp") else "Promise below my price")
            if a.get("to") and a["to"] != self.signing_key.id:   # for a web user this gateway hosts
                res, text = self._for_member(a)
            elif kind in ("web", "tcp"):
                ex = self.cfg.get("exit", {})
                if not self.exit_on():   # off, or the Relay switch is off: a gateway is always a relay too
                    raise ValueError("The exit to the internet is off here")
                if z < int(ex.get("price", 0)):
                    raise ValueError("Promise below my exit price")
                if self.direct_only() and not (s.get("sender") == l.id and
                                               verify(l.id, b"BYTE-direct|" + s["reply_key"].encode(), s.get("proof", ""))):
                    self.counters["direct_only_refused"] = self.counters.get("direct_only_refused", 0) + 1
                    self.event("rejected", f"Relaying refused: {self.name_of(l.id)} wanted to use my internet for "
                               f"another device (shared direct only)")
                    raise ValueError(f"{self.name} shares its internet only directly: relaying is not allowed")
                if kind == "tcp":   # a stream of a device that runs whole over BYTE (docs/WHOLE-DEVICE.md)
                    head, content = self.streams.handle(a, l.id)
                    self.counters["exit_bytes"] += len(content)
                    res, text = {"head": head, "content": content}, None
                else:
                    cap = int(s.get("max_reply", 0) or 0)
                    # one fetcher for the whole request: its upstream budget follows what the asker pays for (E7, task 3812)
                    fetcher = internet_exit.Fetcher(budget=self.exit_upstream_budget(cap))
                    res = internet_exit.prepare(fetcher, a["url"], a["form"], asker)
                    if a["form"] == "full" and cap and len(res["content"]) + 4096 > cap:
                        # the full page with its pictures does not fit what the browser may receive: first the same page
                        # without pictures (layout and text intact), reader mode only if even that is too big (22.12.2026,
                        # task gp7-browse; before: reader mode at once, task f6a4: Wikipedia full 0.9 MB, app 0.4 MB)
                        res = internet_exit.prepare(fetcher, a["url"], "full_light", asker)
                        if len(res["content"]) + 4096 > cap:
                            res = internet_exit.prepare(fetcher, a["url"], "reader_mode", asker)
                        res["head"]["shrunk"] = True
                    upstream = fetcher.fetched   # what this request pulled from the internet: counted in the link's fair share
                    self.counters["exit_bytes"] += res["head"]["original_bytes"] if a["form"] != "size" else 0
                    if a["form"] != "size":   # the size probe is not a visit
                        self.popular.count(a["url"])
                    sent = res["head"].get("form", a["form"]) + (" without pictures" if res["head"].get("pictures") is False else "")
                    text = f"Internet exit for {self.name_of(l.id)}: {res['head']['url'][:80]} ({sent})"
            elif kind == "page":
                d = next((d for d in self.cfg.get("services", []) if d["name"] == a["service"]), None)
                if d is None:
                    raise ValueError("Unknown service")
                folder = d["folder"] if os.path.isabs(d["folder"]) else os.path.join(os.path.dirname(HERE), d["folder"])
                if a["form"] == "card":          # BYTE Search: a signed card of a few hundred bytes, no page
                    res = {"head": {"card": self.page_card(d, folder), "url": "card", "original_bytes": 0}, "content": b""}
                    text = None
                elif a["form"] == "raw":         # BYTE Search: the page as it is (its own parser reads it, nothing is rendered)
                    raw = internet_exit.Fetcher(folder).fetch("http://byte.internal/" + a.get("path", ""), internet_exit.PAGE_MAX)[0]
                    res = {"head": {"url": "http://byte.internal/" + a.get("path", ""), "original_bytes": len(raw)}, "content": gzip.compress(raw)}
                    text = None
                else:
                    res = internet_exit.prepare(internet_exit.Fetcher(folder), "http://byte.internal/" + a.get("path", ""), a["form"],
                                                 asker)
                    if a["form"] != "size":
                        self.counters["pages_served"] += 1
                    text = f"BYTE page «{d['title']}» delivered ({a['form']})"
            elif kind == "site":             # a file of a hosted site (crawler, browser): paid like every delivery
                head, raw = self.site_file(str(a.get("sid", "")), str(a.get("path", "")))
                res = {"head": dict(head, url="site:" + str(a.get("sid", ""))[:16] + "/" + head["path"], original_bytes=len(raw),
                                    **self.visitpay.ticket_for(str(a.get("sid", "")))),   # a visit ticket while visits earn (mesh/visitpay.py)
                       "content": gzip.compress(raw)}
                self.counters["pages_served"] += 1
                paidvisits.of(self).served(a.get("sid"), head["path"], z)   # paid delivery = a paid visit (mesh/paidvisits.py)
                text = f"Site page {head['path']} delivered ({len(raw)} B)"
            elif kind in livemod.KINDS:   # a live channel: samples newer than `since` + the newest frame (pull only, docs/LIVE.md)
                sender = s.get("sender")
                proven = bool(sender) and verify(sender, b"BYTE-direct|" + s["reply_key"].encode(), s.get("proof", ""))
                head, raw = self.live.serve(a, sender, proven)
                res, text = {"head": head, "content": raw}, None
            elif kind in pfieldsmod.KINDS:   # my profile fields: the list, or a paid field after its payment (mesh/profilefields.py)
                sender = s.get("sender")
                proven = bool(sender) and verify(sender, b"BYTE-direct|" + s["reply_key"].encode(), s.get("proof", ""))
                res, text = {"head": self.pfields.serve(a, sender, proven), "content": b""}, None
            elif kind == "search":           # a search request to the search this node runs (paid like a page)
                raw = self.search_service.answer(a)
                res = {"head": {"url": "search:" + self.search_service.handle(), "original_bytes": len(raw)},
                       "content": gzip.compress(raw)}
                text = f"{self.search_service.title()} answered a search ({len(raw)} B)"
            elif kind == "search_submit":    # a site submitted to my search: the fee in the request, the site is read now
                raw = json.dumps(self.search_service.take_submit(a)).encode("utf-8")
                res = {"head": {"url": "search:submit", "original_bytes": len(raw)}, "content": gzip.compress(raw)}
                text = None
            elif kind == "app":              # a request to a hosted program (forms, APIs, dynamic pages): paid like a site
                head, raw = self.programs.serve(a, s.get("sender") or l.id)
                res = {"head": dict(head, url="app:" + str(a.get("pid", ""))[:16] + head["path"], original_bytes=len(raw)),
                       "content": gzip.compress(raw)}
                self.counters["pages_served"] += 1
                text = f"Program {head['program']} answered {a.get('method', 'GET')} {head['path']} ({head['status']}, {len(raw)} B)"
            elif kind == "update":           # a piece of the signed release over relays (mesh/transfer.py, docs/TRANSFER.md)
                r = self.updates.read_part(a.get("s"), a.get("p"), a.get("o"), a.get("v"))
                if r is None:
                    raise ValueError("update file not held here")
                res, text = {"head": {"n": r[1], "h": hashlib.sha256(r[0]).hexdigest()}, "content": r[0]}, None
            elif kind in filegrantmod.KINDS:  # a file shared with one contact: card, revocation, or a piece (pull only)
                sender = s.get("sender")
                proven = bool(sender) and verify(sender, b"BYTE-direct|" + s["reply_key"].encode(), s.get("proof", ""))
                if kind == "file":
                    head, raw = self.files.serve(a, sender, proven)
                    res, text = {"head": head, "content": raw}, None
                else:
                    res = {"head": (self.files.take_card if kind == "file_card" else self.files.take_revoke)(a, sender, proven),
                           "content": b""}
                    text = None
            elif kind == "payment":
                q = a.get("receipt") if isinstance(a.get("receipt"), dict) else {}
                need = pricing.pay_units(q.get("amount"))   # price:fee (task 0d96): a payment counts as its amount in whole BYTE for every relay
                if int(b) < need:
                    # the sender announced fewer bytes than its amount asks: the relays on the way got less than their fee. Refused
                    # here, where the amount is readable (a relay sees only the onion), so the rule holds without trusting the sender
                    self.event("payment", f"Payment of {units.fmt(q.get('amount', 0))} refused: it announced {int(b)} B to the relays, "
                                          f"{need} B is its amount (price:fee)")
                    res = {"head": {"accepted": False, "reason": "fee", "text": PAY_UNDERPAID}, "content": b""}
                elif q.get("from") in self._blocked_accounts():
                    # BYTE from anyone who knows the @name (owner 1.1.2027 15:43, it lifts the rule of 14.12. 18:50 for
                    # payments; chat and calls stay between contacts). Only someone this device blocked is turned away.
                    self.event("contacts", f"Payment of {q.get('amount')} from a blocked device refused")
                    res = {"head": {"accepted": False, "reason": "blocked", "text": BLOCKED_PAYER}, "content": b""}
                else:
                    res = {"head": self._accept_payment(a, seen), "content": b""}
                text = None
            elif kind == visitpaymod.KIND:   # a visitor of an own site asks for its visit reward (mesh/visitpay.py)
                sender = s.get("sender")
                proven = bool(sender) and verify(sender, b"BYTE-direct|" + s["reply_key"].encode(), s.get("proof", ""))
                res, text = {"head": self.visitpay.serve(a, sender, proven), "content": b""}, None
            elif kind == offlinemod.KIND:    # a carrier hands over a BYTE file for me (mesh/offline.py, store and forward)
                res, text = {"head": self.offline.take_remote(a), "content": b""}, None
            elif kind == "pay_status":       # the payer asks whether its offline payment is secure here now
                res = {"head": self._pay_status(a), "content": b""}
                text = None
            elif kind == "contact":          # contact request/answer from a device that is not a direct neighbour (@name)
                res = {"head": self._contact_routed(a), "content": b""}
                text = None
            elif kind == "own_chat":   # chat copies from one of my own devices that is not a neighbour (mesh/idnode.py)
                sender = s.get("sender")
                if not (sender and sender == a.get("from")
                        and verify(sender, b"BYTE-direct|" + s["reply_key"].encode(), s.get("proof", ""))):
                    raise ValueError("Not a proven own device")
                if not self._own_chat_in(sender, a):
                    raise ValueError("Not one of my devices")
                res, text = {"head": {"delivered": True}, "content": b""}, None
            elif kind == "message":
                self._learn_proof(a.get("from"), a.get("own"))   # which devices are that person (one identity, 16.12.)
                if not self.may_talk(a.get("from")):   # chat only between contacts (docs/CONTACTS.md): not delivered
                    self.event("contacts", f"Message from {str(a.get('from_name') or 'unknown')[:40]} dropped: not a contact")
                    raise ValueError(NOT_A_CONTACT)
                mid = str(a.get("mid") or "")[:16] or random_bytes(4).hex()
                with self.lock:   # the same message twice (a retry after a lost reply, a copy kept on the way): once
                    dup = any(c.get("mid") == mid and c.get("peer_id") == a.get("from") and c["direction"] == "in"
                              for c in self.chat[-CHAT_KEEP:])
                    if not dup:
                        self.chat.append({"seq": random_bytes(4).hex(), "mid": mid, "time": now(), "direction": "in",
                                          "peer": a.get("from_name") or "unknown", "peer_id": a.get("from"),
                                          "text": str(a.get("text", ""))[:2000], "state": "received",
                                          "seen_from": {k: seen[k] for k in ("hop_name", "ip", "direct", "kind")}})
                if not dup:
                    self._save_chat()
                    self.shares.on_chat(str(a.get("text", ""))[:2000], a.get("from_name") or "unknown", a.get("from"))
                res = {"head": {"delivered": True}, "content": b""}
                text = f"Message from {a.get('from_name') or 'unknown'} received (end-to-end encrypted)"
            elif kind == "chat_read":     # the contact read my messages (ids): the ticks turn «read»
                if not self.may_talk(a.get("from")):
                    raise ValueError(NOT_A_CONTACT)
                mids = {str(x)[:16] for x in (a.get("mids") or [])[:200]}
                with self.lock:
                    for c in self.chat:
                        if c["direction"] == "out" and c.get("peer_id") == a.get("from") and c.get("mid") in mids:
                            c.update(state="delivered", read=True)
                            c.pop("note", None)
                self._save_chat()
                res, text = {"head": {"delivered": True}, "content": b""}, None
            elif isinstance(kind, str) and kind.startswith(appsmod.KIND_PREFIX):   # a message for an app on this device
                res, text = self._take_app_message(a, kind[len(appsmod.KIND_PREFIX):], seen), None
            else:
                raise ValueError("unknown request")
            reply = internet_exit.reply_bytes(dict(res["head"], ok=True, target_ms=round((time.time() - t0) * 1000)),
                                              res["content"])
            if text:
                self.event("target", text, bytes=len(reply))
        except Exception as e:   # noqa: BLE001
            reply = internet_exit.reply_bytes({"ok": False, "text": str(e)[:300]}, b"")
        max_r = int(s.get("max_reply", 0))
        if max_r and len(reply) > max_r:
            reply = internet_exit.reply_bytes({"ok": False, "text": f"Reply of {len(reply)} B is larger than allowed"}, b"")
        parts = [reply[i:i + PART] for i in range(0, len(reply), PART)] or [b""]
        with self.lock:
            self.receivable[l.id] = self.receivable.get(l.id, 0) + z * b
        served = z * b   # what this request earns as the exit / the host, told apart from relaying (task 909d)
        # pages / internet exit: same share per requesting link; the exit's upstream bytes count too (security audit
        # 6373, E7; task 3812): a link asking for picture-heavy pages uses this node's internet, not only its reply bytes
        self.fair.take(l.id, len(reply) + upstream)
        for i, t in enumerate(parts):
            c = sym_encrypt(key, i, t, b"BYTE-reply")
            with self.lock:
                self.receivable[l.id] = self.receivable.get(l.id, 0) + z * len(c)
            served += z * len(c)
            try:
                l.send({"type": "reply", "rid": header["rid"], "nr": i, "end": i == len(parts) - 1}, c)
            except OSError:
                # the link closed while the answer left (the PC node: «Exception in thread … OSError: link closed» as the
                # link to the laptop was lost, 22.12.2026; task 909d, N13): the reader said so, this thread ends quietly
                self.earn.serve(l.id, earnings.source_of(a), served)
                return
        self.earn.serve(l.id, earnings.source_of(a), served)
        try:
            if a.get("kind") not in livemod.KINDS or self.live.invoice_due(l.id, self.receivable.get(l.id, 0)):
                self._send_invoice(l)   # a live pull: one invoice per few seconds or per LIVE_INVOICE_MIN, not one per picture (docs/LIVE.md)
        except OSError:
            return

    def _for_member(self, a):
        """Request addressed to a web user hosted here (only the web gateway hosts any: mesh/webgate.py)."""
        raise ValueError("Unknown recipient")

    def _dest_want(self, a, kind) -> int:
        """My price per byte for this request as the destination: what an honest sender promises as `dest_price` (browse,
        livestream._pull_group, filegrant, _upd_fetch_relay compute it from my offer: routes_for). Exit price for the
        internet, the service price for a page, the host rate for a site / program / search, the channel rate for a live
        pull (the cheapest of the channels asked for: a group pull promises the first one's rate), 0 for everything else
        (payments, messages, update pieces, shared files)."""
        try:
            if a.get("to") and a["to"] != self.signing_key.id:
                return 0
            if kind in ("web", "tcp"):
                return int((self.cfg.get("exit") or {}).get("price", 0))
            if kind == "page":
                d = next((d for d in self.cfg.get("services", []) if d["name"] == a.get("service")), None)
                return int(d.get("price", 0)) if d else 0
            if kind in ("site", "app", "search"):
                return int(self.host_rate())
            if kind in livemod.KINDS:
                names_ = list(a["channels"]) if isinstance(a.get("channels"), dict) else [a.get("channel")]
                rates = [int(c.get("rate", 0)) for c in self.live.offer() if c.get("name") in names_]
                return min(rates) if rates else 0
        except (TypeError, ValueError, AttributeError, KeyError):
            return 0
        return 0

    def _unpaid(self, l) -> bool:
        """Whether this neighbour must pay before it is served again (INVOICE_WAIT_S, see the constants; task dc24). A relay
        that invoices nothing (free) never says so; a neighbour that pays its debt down is served at once. While refusing,
        the invoice goes again (REINVOICE_S) so a debtor that missed it can still pay. A neighbour that paid with money this
        node's view does not know («uncovered», task 604e) is not served while such a receipt waits (_uncovered_debt)."""
        if self._uncovered_debt(l):
            return True
        t = time.time()
        again = False
        with self.lock:
            since = self.unpaid_since.get(l.id)
            if since is None or t - since <= INVOICE_WAIT_S:
                return False
            if t - since > UNPAID_FORGET_S:   # written off for this decision; the books keep it (receivable, max_unpaid)
                self.unpaid_since.pop(l.id, None)
                self.debt_floor[l.id] = self.receivable.get(l.id, 0)
                return False
            if t - self._reinvoiced.get(l.id, 0) > REINVOICE_S:
                self._reinvoiced[l.id] = t
                again = True
        if again:
            try:
                self._send_invoice(l)
            except OSError:
                pass
        return True

    def _uncovered_debt(self, l) -> int:
        """How many relaying receipts of this neighbour still wait as «uncovered» (Ledger.waiting_state; no money rule, the
        relay's own credit policy, task 604e). Until 0.128 such a receipt answered the invoice like any offline payment, so
        a payer on a forked view relayed on credit for ever (Laptop for phone «Phone A», 22.12.2026: 50 receipts, about
        154 MB). One that becomes secure or covered pays as usual; one the ledger dropped goes back into the debt, which
        then follows the ordinary rule (INVOICE_WAIT_S, UNPAID_FORGET_S)."""
        with self.lock:
            held = dict(self.uncovered_in.get(l.id, {}))
        if not held:
            return 0
        state = {rid: self.ledger.waiting_state(rid) for rid in held}   # outside the node lock: the ledger has its own
        left = {rid: v for rid, v in held.items() if state[rid] == "uncovered"}
        lost = sum(v for rid, v in held.items() if state[rid] is None)
        with self.lock:
            if left:
                self.uncovered_in[l.id] = left
            else:
                self.uncovered_in.pop(l.id, None)
            if lost:
                self.receivable[l.id] = self.receivable.get(l.id, 0) + lost
                self.unpaid_since.setdefault(l.id, time.time())
            if not left:
                self._settled_mark(l.id)   # what became secure or covered pays down as usual; a lost rest keeps the note
            told = l.id in self._uncovered_told
            if left and not told:
                self._uncovered_told.add(l.id)
            elif not left:
                self._uncovered_told.discard(l.id)
        if left and not told:
            self.event("pending", f"Relaying for {self.name_of(l.id)} stopped: its payments are not covered in the network "
                                  f"({len(left)} held), it is served again once they are confirmed",
                       state=balance.OFFLINE, why="uncovered")
        return len(left)

    def _accept_payment(self, a, seen=None):
        q = a["receipt"]
        if not self.ledger:
            raise ValueError("no balance ledger")
        g = a.get("gift")
        cert = a.get("cert") if isinstance(a.get("cert"), dict) else None
        was_final = receipt_id(q) in getattr(self.ledger, "final_ids", ())   # delivered again (a retry after a lost reply)
        try:
            self.ledger.accept(q, self.online, a.get("context"), cert=cert)
        except Rejected as e:
            if e.reason in ("duplicate", "fraud"):
                self.save_ledger()
                self._spread_proofs()
            if e.reason == "offline":   # an OFFLINE PAYMENT: held, not available, shown as such (owner 14.12. 18:14)
                self.save_ledger()
                if not any(x.get("rid") == receipt_id(q) and x.get("state") == balance.OFFLINE for x in self.events[-200:]):
                    why = ("the confirmers' certificate is missing" if self.ledger.committee_active() else "no online check here")
                    note = explorermod.note_of(q.get("reference"))
                    self.event("pending", f"Offline payment received: {units.fmt(q['amount'])} from {self.account_name(q['from'])} "
                                          f"is not confirmed yet ({why}), it does not count as available balance"
                                          + (f" · «{note}»" if note else ""),
                               amount=q["amount"], state=balance.OFFLINE, rid=receipt_id(q), account=q["from"],
                               from_name=self.account_name(q["from"]), **({"note": note} if note else {}))
                if self.ledger.committee_active():   # ask the confirmers myself (TPM purses too since 0.98, task 5874)
                    threading.Thread(target=self._certify_waiting, args=(q,), daemon=True).start()
                return {"accepted": False, "reason": e.reason, "text": str(e), "state": balance.OFFLINE,
                        "fingerprint": fingerprint(q)}
            return {"accepted": False, "reason": e.reason, "text": str(e)}
        if cert is not None and receipt_id(q) in self.ledger.certs:
            self._spread_certs()
        self.save_ledger()
        self._seller_recheck()
        sale_req = self.sellers.note_paid(q)   # a payment on one of my requests (mesh/seller.py): the request shows «paid»
        sale = {"sale": sellermod.rid_of_reference(q.get("reference"))} if sellermod.rid_of_reference(q.get("reference")) else {}
        if sale_req:
            sale["item"] = sale_req["request"]["i"]
        tpm = isinstance(q.get("chip"), dict) and q["chip"].get("kind") == tpmchip.KIND
        info = self.ledger.cert_info(receipt_id(q))
        if was_final:   # the same receipt a second time: the money was counted and told when it first arrived (task dc24)
            return {"accepted": True, "text": "accepted", "fingerprint": fingerprint(q), "state": balance.SECURE,
                    **({"cert": info["votes"]} if info else {})}
        with self.lock:
            self.counters["gifted_in" if g else "payments_in"] += q["amount"]
        # honest about what this device saw (owner 12.12. 09:48): direct = the sender's own address, over a relay only
        # the relay's address; the paying account is in the receipt either way (it is public on the ledger)
        how = ("" if not seen else f", direct from {seen['hop_name']} (its address seen)" if seen.get("direct") else
               f", over relay {seen['hop_name']} (sender device hidden)")
        note = explorermod.note_of(q.get("reference"))   # what the payer wrote (POST /api/pay {note}): «Test payment by Helper»
        who = self.account_name(q["from"])
        self.event("gift_in" if g else "received",
                   f"{'Gift' if g else 'Payment'} received: {units.fmt(q['amount'])} from {who}{how}"
                   + (f", TPM chip proof checked{'' if self.online else ', accepted offline'}" if tpm else
                      f", secure (certificate of {info['votes']} confirmers, {round(100 * info['share'])} % of the stake)" if info else
                      ", secure (checked online)") + (f" · «{note}»" if note else "") + (f" · for «{sale['item']}»" if sale.get("item") else ""),
                   amount=q["amount"], state=balance.SECURE, rid=receipt_id(q), account=q["from"], from_name=who,
                   **({"chip": "tpm"} if tpm else {}), **({"cert": info["votes"]} if info else {}), **({"note": note} if note else {}), **sale)
        self._spread([q])
        if not tpm:
            self._ask_vouch()   # neighbours countersign «I hold this very version» (mesh/witness.py)
        return {"accepted": True, "text": "accepted", "fingerprint": fingerprint(q), "state": balance.SECURE,
                **({"cert": info["votes"]} if info else {})}

    def _certify_waiting(self, q):
        """Recipient side: collect the certificate for an offline payment myself, then take it out of the waiting slot."""
        try:
            if self.collect_cert(q) is not None:
                self._waiting_accepted(self.ledger.check_waiting(self.online))
        except Exception as e:   # noqa: BLE001
            self.event("error", f"certificate for a waiting payment: {e}")

    # ---------- Settlement: invoice and receipt ----------
    def _send_invoice(self, l):
        amount = pricing.invoice_units(self.receivable.get(l.id, 0))   # units; below 1.00 BYTE it waits for the next invoice
        if amount <= 0 or not self.ledger:
            return
        # reference = round of the fair network + fresh random part: the receipt becomes a lot of that round when the
        # relay was the drawn one (mesh/lottery.py); before the start (test networks) the round is -1 = never a lot
        ref = lottery.relay_reference(self.rounds.now() if self.rounds.on else -1,
                                      random_bytes(16).hex())
        with self.lock:
            t = time.time()
            for r in [r for r, v in self.open_invoices.items() if t - v["t"] > INVOICE_HOLD_S]:
                del self.open_invoices[r]
            mine = sorted((v["t"], r) for r, v in self.open_invoices.items() if v["debtor"] == l.id)
            for _, r in mine[:max(0, len(mine) - INVOICES_OPEN_MAX + 1)]:
                del self.open_invoices[r]           # only the newest few per neighbour stay payable
            self.open_invoices[ref] = {"debtor": l.id, "amount": amount, "t": t}
            if pricing.invoice_units(self.receivable.get(l.id, 0) - self.debt_floor.get(l.id, 0)) > 0:
                self.unpaid_since.setdefault(l.id, t)   # unpaid debt beyond the written-off rest: noted once (dc24)
        l.send({"type": "invoice", "ref": ref, "amount": amount, "account": self.account.id})
        # event texts in the byte form people read (units.fmt_amount, task 4c8f): «3.2 kB», never a raw «3203.72»
        self.event("invoice_out", f"Invoice to {self.name_of(l.id)}: {units.fmt_amount(amount)}", amount=amount)

    def _settled_mark(self, debtor):
        """Caller holds self.lock: a receipt answered one of the debtor's invoices. The debt is paid down when what is left,
        beyond the written-off rest (`debt_floor`), is below one invoice: the unpaid note goes (task dc24)."""
        rest = self.receivable.get(debtor, 0)
        floor = self.debt_floor.get(debtor, 0)
        if rest < floor:
            self.debt_floor[debtor] = floor = rest
        if pricing.invoice_units(rest - floor) <= 0:
            self.unpaid_since.pop(debtor, None)

    def _invoice(self, l, header):
        """Debtor: pays only what its own count covers, with an ordinary receipt (reference co-signed). It pays only to the
        creditor's own account (never the rule account: a round reward is derived, not sent) and only a relaying reference
        (`relay:<round>:<nonce>`, mesh/lottery.py): until 0.116 the debtor signed whatever account and reference the invoice
        dictated, a `note:` text or a `route:` reference included (task dc24)."""
        acc = header.get("account")
        if (not isinstance(acc, str) or acc == reward.RULE_ACCOUNT or lottery.parse_reference(header.get("ref")) is None
                or ((self.topo.get(l.id) or {}).get("account") not in (None, acc))):   # the neighbour's offer names another
            return self.event("error", f"Invoice from {l.peer['name']} not paid: not the creditor's own account or no relaying reference")
        if self.rounds.on and abs(lottery.parse_reference(header["ref"])[0] - self.rounds.now()) > INVOICE_ROUND_SLACK:
            # task 93e2: the creditor named the round of the receipt; a round far from now would let it put paid traffic
            # into a round where the relay pot goes to a single place (audit 93e2, §32b), and the debtor never signed that
            return self.event("error", f"Invoice from {l.peer['name']} not paid: its reference names a round far from now")
        amount = min(int(header["amount"]), pricing.invoice_units(self.payable.get(l.id, 0)))
        if amount < units.MIN_RECEIPT or not self.ledger:
            return
        t0 = time.perf_counter()
        try:
            q = self.ledger.pay(header["account"], amount, header["ref"])
        except Rejected as e:
            return self.event("error", f"Invoice from {l.peer['name']} not paid: {e}")
        ms_sig = (time.perf_counter() - t0) * 1000
        with self.lock:
            self.payable[l.id] -= amount          # count and amount share the unit (hundredths, 14.12.)
            self.counters["paid"] += amount
            fwd = min(amount, self.onward.get(l.id, 0))   # relayed money first: what of this is only passed on (task e4bf)
            if fwd:
                self.onward[l.id] -= fwd
                self.counters["forwarded"] += fwd   # today's relay income follows the net counter itself (earnings.note_net, task 4c8f)
        self.save_ledger()
        self._spread([q], except_id=l.id)

        def deliver():
            # with confirmers the debtor collects the certificate first (same rule as every payment: certified before
            # acceptance); without a certificate in time the creditor holds it as an offline payment and asks itself
            cert = self.collect_cert(q) if self.ledger.committee_active() else None
            try:
                l.send({"type": "payment", "receipt": q, "ref": header["ref"], "t": time.time(), "context": self.ledger.context(q),
                        **({"cert": cert} if cert else {})})
            except OSError:
                return
            self.event("paid", f"Invoice from {l.peer['name']} paid: {units.fmt_amount(amount)} (receipt {fingerprint(q)}"
                               + (f", certified by {len(cert['votes'])} confirmers)" if cert else ")"),
                       amount=amount, signature_ms=round(ms_sig, 2))
        if self.ledger.committee_active():
            threading.Thread(target=deliver, daemon=True).start()   # never block this link's reader while votes come in
        else:
            deliver()

    def _payment_received(self, l, header):
        """Creditor: a receipt settles relaying debt only if it carries the reference of one of MY open invoices (co-signed
        by the payer, fresh random per invoice) and only once. An old receipt the debtor shows again, or any other public
        receipt addressed to me, has no open reference and settles nothing (like the Rust core, invoice_paid)."""
        q = header.get("receipt")
        ref = q.get("reference") if isinstance(q, dict) else None
        with self.lock:
            inv = self.open_invoices.get(ref) if isinstance(ref, str) else None
        if inv is None:
            return self.event("error", f"Receipt from {l.peer['name']} not counted: no open invoice with this reference "
                                       "(old or foreign receipt)")
        t0 = time.perf_counter()
        cert = header.get("cert") if isinstance(header.get("cert"), dict) else None
        try:
            self.ledger.accept(q, self.online, header.get("context"), cert=cert)
        except Rejected as e:
            if e.reason != "offline":
                return self.event("error", f"Receipt from {l.peer['name']} not accepted: {e}")
            # held as an offline payment (the ledger keeps it waiting): the invoice is answered all the same. Kept open, it
            # stayed in the receivable and every later invoice billed it again, which the debtor never pays twice (it pays
            # only its own count), so the debt only grew (task 4de8: Laptop invoiced the Phone B 902.94 for 1.01)
            uncovered = self.ledger.waiting_state(receipt_id(q)) == "uncovered"
            with self.lock:
                if self.open_invoices.pop(ref, None) is None:
                    return                           # the same receipt raced in twice: counted once
                settled = min(q["amount"], inv["amount"])
                self.receivable[inv["debtor"]] = max(0, self.receivable.get(inv["debtor"], 0) - settled)
                if uncovered:   # money this view does not know: the invoice is answered, the debt not paid down (task 604e)
                    self.uncovered_in.setdefault(inv["debtor"], {})[receipt_id(q)] = settled
                else:
                    self._settled_mark(inv["debtor"])
            self.save_ledger()
            if self.ledger.committee_active() and q.get("from") not in self.ledger.bound:
                threading.Thread(target=self._certify_waiting, args=(q,), daemon=True).start()   # the certificate makes it secure
            return self.event("pending", f"Receipt from {l.peer['name']} for relaying held as an offline payment: {e}",
                              amount=q["amount"], state=balance.OFFLINE, rid=receipt_id(q), account=q["from"])
        if cert is not None:
            self._spread_certs()
        ms = (time.perf_counter() - t0) * 1000
        with self.lock:
            if self.open_invoices.pop(ref, None) is None:
                return                               # the same receipt raced in twice: counted once
            settled = min(q["amount"], inv["amount"])
            self.receivable[inv["debtor"]] = max(0, self.receivable.get(inv["debtor"], 0) - settled)
            self.counters["earned"] += q["amount"]
            self._settled_mark(inv["debtor"])
        # gateway / hosting first, the rest is relaying (task 909d): the event carries the parts for the app's History
        split = self.earn.settle(inv["debtor"], q["amount"], receipt_id(q))
        self.save_ledger()
        self._note_measurement({"time": now(), "payment_check_ms": round(ms, 2),
                                  "payment_in_transit_ms": round((time.time() - header.get("t", time.time())) * 1000, 1)})
        self.event("earned", f"Receipt from {l.peer['name']} accepted: +{units.fmt_amount(q['amount'])} for {earnings.words(split)}",
                   amount=q["amount"], check_ms=round(ms, 2), **{k: v for k, v in split.items() if k != "relay" and v})
        self._spread([q], except_id=l.id)
        if q.get("chip") is None:
            self._ask_vouch()

    # ---------- Own requests ----------
    def targets(self):
        """Selection lists for the app: internet exits, BYTE pages, recipients for payments."""
        exits, pages, recipients = [], [], []
        for kid, a in list(self.topo.items()):
            if kid == self.signing_key.id:
                continue
            if a.get("exit"):
                exits.append({"node": kid, "name": a["name"], "price": a["exit"]["price"]})
            for d in a.get("services", []):
                pages.append({"node": kid, "name": a["name"], "service": d["name"], "title": d["title"],
                              "price": d["price"]})
            if a.get("account"):
                recipients.append({"node": kid, "name": a["name"], "adr": address.text(address.derive(kid)),
                                   "check": address.check_chars(kid)})
            for m in a.get("members") or []:   # web users of a gateway (iPhone web app): reached through the gateway
                if isinstance(m, dict) and len(str(m.get("id", ""))) == 64 and m["id"] != self.account.id:
                    recipients.append({"node": m["id"], "name": str(m.get("name", ""))[:32] or "web", "web": True,
                                       "via": kid, "adr": address.text(address.derive(m["id"])),
                                       "check": address.check_chars(m["id"])})
        return {"exits": exits, "pages": pages, "recipients": recipients}

    def routes_for(self, area, target, bytes_estimate, relays=None):
        """target = {type: web|page|payment, node?, service?}. Candidates by profile + checkboxes of the area.
        `relays`: override of the Relays setting for THIS request only (owner 14.12. 18:19: «Continue with X» when fewer
        relays are reachable than set); None = the setting."""
        settings = self.cfg.setdefault("settings", {})
        profile = settings.get("profile", "cheapest")
        if target.get("type") == "payment":   # a payment counts as pricing.pay_units(amount) bytes per relay: PAY_UNITS (owner 12.12. 09:55),
            # under price:fee as many bytes as it moves whole BYTE, so each relay's fee is its percentage of the amount (task 0d96)
            bytes_estimate = pricing.pay_units(target.get("amount"))
            relays = self._pay_relays(target.get("node"), relays)   # an own device: direct and free unless the sender chose
        if area != "browse" and profile == "fast":
            profile = "cheapest"   # sending and chat are tiny: always the cheapest route in the background
        allowed = route_selection.allowed_kinds(profile, settings.get(area, {}).get("toggles"), self.internet_transport)
        topo = self._route_map()
        candidates = []
        if target["type"] == "web":   # never the own exit: the own internet is only shared, never used by its owner in BYTE
            t_bad = time.time() - EXIT_BAD_S
            dests = [(k, a["exit"]["price"]) for k, a in topo.items() if a.get("exit") and k != self.signing_key.id
                     and (not target.get("node") or k == target["node"])]   # `node`: the gateway the user picked in the app
            # Gateways whose own internet is down right now (`up` False in their offer: no TCP or no name lookup) or that
            # could not reach the internet for me just now (exit_bad) are left out, as long as another one remains; if every
            # gateway is in that state they all stay, and the page's error says what is wrong (task e4bf)
            good = [(k, p) for k, p in dests if topo[k]["exit"].get("up") is not False
                    and (self.exit_bad.get(k, 0) < t_bad or k == target.get("node"))]
            if good:
                dests = good
            # task 93e2 (decentralisation audit): an exit sees every URL it is asked for, and it needs neither a chip nor a pledge,
            # so a swarm of free keys (each cheaper than the honest exits) would be drawn for most requests. Exits that hold a chip
            # place are drawn first; keys without one only while no placed exit is reachable (a net of phones without chip stays
            # usable). No cap and no special account: the preference follows the proof that costs a real device.
            placed = [(k, p) for k, p in dests if self._exit_placed(k)]
            if placed and not target.get("node"):   # a gateway the user picked by hand stays
                dests = placed
        elif target["type"] == "page":
            a = topo.get(target["node"], {})
            d = next((d for d in a.get("services", []) if d["name"] == target["service"]), None)
            dests = [(target["node"], d["price"])] if d else []
        elif target["type"] == "live":   # a live channel: the owner earns its channel rate for the bytes it delivers (docs/LIVE.md)
            ch = next((c for c in (topo.get(target["node"], {}).get("live") or []) if isinstance(c, dict) and c.get("name") == target.get("channel")), None)
            dests = [(target["node"], int(ch.get("rate", 0)))] if ch else []
        elif target["type"] == "search":   # a search in the network: it earns its rate for the bytes of its answer
            sv = topo.get(target["node"], {}).get("search")
            dests = [(target["node"], int(sv.get("rate", 0)))] if isinstance(sv, dict) else []
        elif target["type"] in ("site", "app"):   # a hosted site or program: the host earns its host rate for the bytes it delivers
            h = topo.get(target["node"], {}).get("host")
            dests = [(target["node"], int(h.get("rate", 0)))] if isinstance(h, dict) else []
        else:
            dests = [(target["node"], 0)] if target.get("node") in topo else []
        for dk, dp in dests:
            direct = target["type"] == "web" and topo[dk]["exit"].get("direct_only")
            for w in route_selection.routes(topo, self.signing_key.id, dk, allowed):
                if direct and len(w) > 1:   # the sharer refuses relayed requests: offer only the direct route
                    continue
                candidates.append(route_selection.evaluate(topo, self.signing_key.id, w, dp, bytes_estimate))
        lot = None
        rl = self.cfg.get("route_lot")
        if rl is None:
            rl = self.rounds._pay_traffic()   # a «pay:traffic» network: the lot only picks the route, the pay follows the traffic (task 0df5)
        if rl and self.rounds.on:   # the lot decides who may forward (task b4d1, REWARD.md §32); on by default in a «pay:traffic» network
            lot = (self.rounds.seed(self.rounds.now()), random_bytes(8).hex(), str(self.cfg.get("route_class") or "text"))
        r = route_selection.choose(candidates, profile, self.usage, lot=lot)
        if not candidates and not any(l.open for l in list(self.links.values())):
            r["note"] = NO_LINK_NOTE   # nobody linked yet (the node just started): say so, the app tries again after the first link
        r.update(profile=profile, allowed=list(allowed))
        return self._apply_privacy(r, topo, dests, allowed, bytes_estimate, target, relays, area)

    def _exit_placed(self, account) -> bool:
        """Does this account hold a verified chip place (TPM or Android attestation)? Task 93e2: placed exits come first."""
        try:
            return bool(self.rounds.place_of(account))
        except Exception:   # noqa: BLE001 - no proof available is «not placed», never a failed route choice
            return False

    def _route_map(self):
        """The map for route choice: the topology plus my own offer. Nothing in it decides by owner any more (the owner
        22.12.2026: no owner information anywhere in the route choice; the former `_owners_checked` rewrote a stranger's
        claim to my owner for W10, which is gone)."""
        topo = dict(self.topo)
        for k in list(self.account_unproven):   # an account the offer only claims is no account here (task dc24)
            if k in topo and topo[k].get("account"):
                topo[k] = dict(topo[k], account=None)
        topo[self.signing_key.id] = self.offer()
        return topo

    def _relay_place_of(self):
        """privacy.candidates: the verified chip place of an account, exactly what the round reward uses (rounds.place_of
        after _wire_places: TPM binding, Android attestation, lab place of a lab node). None for every account while this
        node has no ledger yet: then nobody is drawn as a relay (owner 22.12.2026: one verified chip = one relay place)."""
        rounds = getattr(self, "rounds", None)
        if rounds is None or not self.ledger:
            return lambda account: None
        return rounds.place_of

    def _relay_can_pay(self, bytes_estimate):
        """privacy.candidates `can_pay`: may this device pay the next hop forward? A relay advances the next hop's price from
        its own balance, no credit (`_relay`): one with nothing in its purse answers «own balance does not cover the
        relaying» and the connection hangs there (1.1.2027: BYTE-FjordBC with 0 BYTE in a chain of three left a payment
        unconfirmed for minutes). Judged by this node's view of the ledger (every receipt spreads by gossip): the relay's
        balance must cover the bytes of this request at its own rate (the best guess of the next hop's price). A relay
        whose account is not proven is not drawn either. None (no filter) while this node has no ledger yet."""
        if not self.ledger:
            return None
        need_bytes = max(1, int(bytes_estimate or 0))
        ledger = self.ledger

        def ok(nid, a):
            acc = (a or {}).get("account")
            if not acc:
                return False
            need = int(a.get("price") or 0) * need_bytes
            if need <= 0:   # a free relay pays nothing forward
                return True
            try:
                return ledger.balance(acc) >= need
            except Exception:   # noqa: BLE001  (a ledger hiccup never breaks the route choice)
                return True
        return ok

    def _privacy_plan(self, topo, dest, cfg, allowed, area):
        """A relay chain per (area, destination) (owner 22.12.2026): drawn at random once, then kept for the connection
        while every relay is still there; a relay that fell away is replaced by a random draw for exactly its position
        (privacy.plan keep=...); dropped when the destination left the map or the number of relays changed."""
        chains = self.__dict__.setdefault("_privacy_chains", {})
        key = (area, dest)
        p = privacymod.plan(topo, self.signing_key.id, dest, cfg, allowed, place_of=self._relay_place_of(),
                            keep=chains.get(key))
        if p["hops"]:
            chains[key] = p.get("chain_ids") or p["hops"][:-1]   # the drawn relays only; carriers are found afresh each time
        else:
            chains.pop(key, None)
        return p

    def privacy_cfg(self):
        return privacymod.clean(self.cfg.get("privacy"))

    def _privacy_for(self, relays):
        """The Relays setting, or the one-time override `relays` (0..MAX) for a single request: the online minimum goes
        down with it (the user said «Continue with X» knowing the level), nothing else changes."""
        cfg = self.privacy_cfg()
        if relays is None:
            return cfg, None
        try:
            n = max(0, min(privacymod.MAX_RELAYS, int(relays)))
        except (TypeError, ValueError):
            return cfg, None
        return dict(cfg, relays=n, online_min=min(int(cfg.get("online_min", privacymod.ONLINE_MIN)), n)), n

    def _apply_privacy(self, r, topo, dests, allowed, bytes_estimate, target, relays=None, area=None):
        """Privacy slider (mesh/privacy.py): exactly the chosen number of relays, drawn at random among the devices with
        a verified chip (owner 22.12.2026), kept per (area, destination) while they are all there; 0 = direct, without
        a direct way the shortest route (shown yellow). Never breaks the rule silently: fewer relays reachable than set
        -> `privacy.fallback` "too_few" with `possible` (what IS reachable) for the app's «Continue with X» / «Wait»
        (owner 14.12. 18:19); `relays` = that one-time override. No special case for own devices: an own device is a
        destination or a gateway like any other (the former level `own` and «own gateway direct» are gone, 22.12.)."""
        cfg, override = self._privacy_for(relays)
        me = self.signing_key.id
        chains = self.__dict__.setdefault("_privacy_chains", {})   # kept chains per (area, destination), _privacy_plan
        for key in [key for key in chains if key[1] not in topo]:   # the destination left the map: its chain goes too
            del chains[key]
        info = {"relays": cfg["relays"], "set": self.privacy_cfg()["relays"], "default": privacymod.DEFAULT_RELAYS}
        if override is not None:
            info["override"] = override
        web, c0 = target.get("type") == "web", r["chosen"]
        dest0 = c0["hops"][-1] if c0 else (dests[0][0] if len(dests) == 1 else None)
        need = 0 if web else self._online_need(topo, cfg, dest0, bool(c0 and self._route_online(c0, target)))
        if cfg["relays"] == 0 and not need:
            c = r["chosen"]
            if c and len(c["hops"]) > 1:
                direct = next((x for x in r["list"] if x["hops"] == c["hops"][-1:]), None)
                if direct:   # 0 relays: the direct route to the same destination, even if a relayed one were cheaper
                    r["chosen"] = c = direct
            if c:
                relayed = len(c["hops"]) > 1
                info.update(used=len(c["hops"]) - 1, level=privacymod.level(len(c["hops"]) - 1),
                            fallback="no_direct" if relayed else None,
                            note=(("A cheaper gateway is reached over a relay." if c["hops"][-1] in self.links else
                                   "No direct connection possible here (NAT or out of range): the connection runs "
                                   "over a relay.") if relayed else None))
            r["privacy"] = info
            return r
        last = best = None
        rank = lambda p: (((p.get("possible") or {}).get("relays", -1)) if p.get("possible") else -1, p.get("eligible") or 0)   # noqa: E731
        for dk, dp in sorted(dests, key=lambda x: x[1]):
            if target.get("type") == "web" and topo[dk]["exit"].get("direct_only"):
                last = {"note": f"{topo[dk].get('name', 'This gateway')} shares its internet only directly: "
                                f"set the privacy slider to 0 relays or pick another gateway.", "eligible": 0}
                continue
            n = (0 if web else self._online_need(topo, cfg, dk, bool(c0 and self._route_online(c0, target)))) or cfg["relays"]
            p = self._privacy_plan(topo, dk, dict(cfg, relays=n, can_pay=self._relay_can_pay(bytes_estimate),
                                                  min_kbit=privacymod.need_kbit(bytes_estimate)), allowed, area)
            if n > cfg["relays"] and not p["hops"]:
                p["note"] = f"Over the internet at least {n} relays (your slider: {cfg['relays']}). " + (p.get("note") or "")
            last = p
            if best is None or rank(p) > rank(best):   # what IS possible: the best over every gateway, not the last one
                best = p                               # tried (the phone offered «1 relay» although another gateway had 2)
            if p["hops"]:
                c = route_selection.evaluate(topo, me, p["hops"], dp, bytes_estimate)
                if n > cfg["relays"]:
                    info["online_min"] = n
                info.update(used=n, level=p["level"], chain=p.get("chain"), kept=p.get("kept"),
                            eligible=p["eligible"], note=p.get("note"), fit=p.get("fit", True))
                r.update(chosen=c, list=[c] + [x for x in r["list"] if x["hops"] != c["hops"]], fair=False,
                         note=None, privacy=info)
                return r
        last = best or last or {}
        if not last.get("note") and not any(l.open for l in list(self.links.values())):
            # the node just started (the phone killed it in the background) and nobody is linked yet: say so instead of
            # «No destination» (phone E 24.12.2026 21:42, task 4616); the app repeats the search once a link is there
            last = dict(last, note=NO_LINK_NOTE)
        info.update(used=None, level=None, note=last.get("note") or "No destination for this request.",
                    eligible=last.get("eligible"), fallback=last.get("fallback"), possible=last.get("possible"),
                    options=last.get("options"), short=last.get("short"), why=last.get("why"))
        r.update(chosen=None, note=info["note"], privacy=info)
        return r

    def _route_online(self, c, target=None):
        """Would the destination see this device over the internet? A direct route (no relay) over an internet link: the
        other side learns the own public address. Over a relay it sees only the relay (onion), so no minimum is needed."""
        hops = c.get("hops") or []
        if len(hops) != 1 or ((target or {}).get("node") and target["node"] != hops[0]):
            return False   # over a relay, or the destination sits behind the hop (a web user of a gateway)
        l = self.links.get(hops[0])
        return bool(l is not None and l.open and self._over_internet(l.kind, l.sock))

    def _online_need(self, topo, cfg, dest, online):
        """Relays the connection needs at least (owner 12.12. 07:21/07:22, payments, files and messages): online at least
        privacy ONLINE_MIN (2), offline the slider as it is. Web pages through a gateway keep the slider as it is (the
        gateway hides the address from the site). 0 = no minimum. (Until 22.12.2026 own devices of one owner were exempt;
        The owner: no special case for own devices anywhere.)"""
        lo = int(cfg.get("online_min", privacymod.ONLINE_MIN))
        if not online or not dest or cfg["relays"] >= lo or dest not in topo:
            return 0   # offline, enough relays already, or a web user without a node of its own (mesh/webgate.py)
        return lo

    def privacy_path(self, to, allowed, relays=None):
        """Plan for a call with the privacy slider: None = the normal way (0 relays). `relays`: one-time override
        («Continue with X», owner 14.12. 18:19). Raises privacy.TooFew (with what is possible) when no chain of the wanted
        length exists. Relays drawn at random among the devices with a verified chip, a call to an own device like any
        other (owner 22.12.2026)."""
        cfg, override = self._privacy_for(relays)
        topo = self._route_map()
        me = self.signing_key.id
        if cfg["relays"] == 0:
            return None
        p = privacymod.plan(topo, me, to, dict(cfg, can_pay=self._relay_can_pay(pricing.PAY_UNITS)), allowed,
                            place_of=self._relay_place_of())
        if not p["hops"]:
            raise privacymod.TooFew(dict(p, set=self.privacy_cfg()["relays"], override=override))
        for h in p["hops"][:-1]:
            self.usage[h] = self.usage.get(h, 0) + 1
        return p

    def privacy_state(self):
        topo = self._route_map()
        cfg = self.privacy_cfg()
        with self.lock:
            measured = {k: list(v) for k, v in self.privacy_ms.items()}
            seen = list(self.seen_log[-20:])
        return {"settings": cfg, "preview": privacymod.preview(topo, self.signing_key.id, dict(cfg, can_pay=self._relay_can_pay(pricing.PAY_UNITS)), measured,
                                                                place_of=self._relay_place_of()),
                "level": privacymod.level(cfg["relays"]), "seen": seen, "measured": measured,
                "default": privacymod.DEFAULT_RELAYS, "max": privacymod.MAX_RELAYS, "online_min": privacymod.ONLINE_MIN}

    class NotFlat(ValueError):
        """A payment asked for the flat price only (`flat_only`) but its onion is too big for it: nothing was sent."""

    def request(self, hops, dest_price, request, max_reply, time_limit=120, store=False, chat_seq=None, hide_sender=False,
                flat=False, flat_only=False, probe=False, flat_units=None):
        """Builds the onion, sends it, waits for the reply over the return path. Returns (header, content, statistics).
        `hide_sender`: the destination layer carries no device id and no proof (payments over relays, owner 12.12. 09:48
        option A: the receipt names the account anyway, the device stays behind the relays).
        `flat`: a payment: if the onion is small enough (pricing.flat_ok) it counts as pricing.PAY_UNITS bytes for every relay,
        reply included (owner 12.12. 09:55); otherwise it pays by size like everything else.
        `flat_only`: with `flat`, raise NotFlat instead of sending at the price by size (nothing booked, nothing sent).
        `probe`: only answer whether the onion would travel at the flat price; nothing is booked or sent.
        `flat_units`: what the flat packet counts as in bytes (pricing.pay_units: under price:fee a payment counts as as many
        bytes as it moves whole BYTE, so every relay's fee is its percentage of the amount, task 0d96); None = PAY_UNITS.
        A payment too big for the flat price counts at least that many bytes too (the receiver checks it)."""
        topo = {**self.known_offers, **self.topo}
        n = len(hops)
        z = [0] * n
        z[-1] = dest_price
        rr = route_selection.relay_rates(topo, self.signing_key.id, hops)   # each relay by the way it is entered over
        for i in range(n - 2, -1, -1):
            z[i] = rr[i] + z[i + 1]
        rids = [random_bytes(8).hex() for _ in range(n)]
        key = random_bytes(32)

        def build(b):
            inner = seal(topo[hops[-1]]["x"], pack(
                {"type": "dest", "promised": z[-1], "bytes": b, "reply_key": key.hex(), "request": request,
                 "max_reply": max_reply, **({} if hide_sender else {"sender": self.signing_key.id,
                 "proof": self.signing_key.sign(b"BYTE-direct|" + key.hex().encode())})}), b"BYTE-onion")
            for i in range(n - 2, -1, -1):
                inner = seal(topo[hops[i]]["x"], pack(
                    {"type": "relay", "to": hops[i + 1], "rid": rids[i + 1], "promised": z[i],
                     "relay_price": z[i + 1], "bytes": b, "max_reply": max_reply, "store": store},
                    inner), b"BYTE-onion")
            return inner
        # the announced size is the real size of the onion: every layer says `bytes`, so the length depends on its own
        # digits; two rounds settle it (before 12.12.: +64 bytes of slack that every relay charged for, Task 0c2c)
        b = len(build(0))
        for _ in range(3):
            onion = build(b)
            if len(onion) == b:
                break
            b = len(onion)
        else:
            b = len(build(b)) + 64
            onion = build(b)
        size = len(onion)
        fits = bool(flat and pricing.flat_ok(size, max_reply, self.pay_max))
        if probe:
            return fits
        if flat and flat_only and not fits:
            raise Node.NotFlat(f"{size} B is too big for the flat payment price ({self.pay_max} B)")
        flat = fits
        fu = max(pricing.PAY_UNITS, int(flat_units or 0))
        if flat:   # every layer and the header say `fu` (PAY_UNITS, or the amount in whole BYTE): what each relay counts, the reply included
            b = fu
            onion = build(b)
            size = len(onion)
        elif flat_units and b < fu:   # priced by size, but never below what its amount asks (price:fee, the receiver checks)
            b = fu
            for _ in range(3):
                onion = build(b)
                if len(onion) <= b:
                    break
                b = len(onion)
            size = len(onion)
        promised_reply = 0 if flat else max_reply
        first = self.links.get(hops[0])
        if first is None:
            raise ValueError("first hop not connected")
        if z[0] and (not self.ledger or self.ledger.available() < self._payable_total() + z[0] * (b + promised_reply)):
            have = self.ledger.available() if self.ledger else 0   # units (secure only); the promise covers the largest allowed reply
            need = self._payable_total() + z[0] * (b + promised_reply)   # units: counts and amounts share the unit (14.12.)
            raise ValueError(f"Balance is not enough for this request (no credit): up to {units.fmt(need)} BYTE promised for "
                             f"{b + promised_reply} B over {n} hop{'s' if n != 1 else ''}, {units.fmt(have)} BYTE here")
        w = {"parts": [], "bytes": 0, "done": threading.Event(), "error": None, "z1": z[0], "stored": None, "flat": flat,
             "cap": reply_cap(pricing.PAY_REPLY_MAX if flat else max_reply), "key": key}
        self.pending[(hops[0], rids[0])] = w
        with self.lock:
            self.payable[hops[0]] = self.payable.get(hops[0], 0) + z[0] * b
            self.counters["sent_bytes"] += size
            for h in hops[:-1]:
                self.usage[h] = self.usage.get(h, 0) + 1
        t0 = time.time()
        first.send({"type": "data", "rid": rids[0], "promised": z[0], "bytes": b, **({"flat": True} if flat else {})}, onion)
        ok = w["done"].wait(time_limit)
        self.pending.pop((hops[0], rids[0]), None)
        duration = (time.time() - t0) * 1000
        if w["error"]:
            raise ValueError(w["error"])
        if w["stored"] and not w["parts"]:
            self.late[(hops[0], rids[0])] = {"parts": [], "chat_seq": chat_seq, "to": self.name_of(hops[-1])}
            return {"stored": w["stored"]}, b"", {
                "duration_ms": round(duration), "route": [self.name] + [self.name_of(h) for h in hops], "bytes": size,
                "request_bytes": size, "reply_bytes": 0, "cost": pricing.to_byte(z[0] * b), "flat": flat, "charged_bytes": b,
                "price_per_byte": pricing.per_byte(z[0]), "rate": z[0]}
        if not ok:
            raise TimeoutError("no reply")
        data = b"".join(c for nr, c in sorted(w["parts"]))   # the parts were unsealed as they arrived (_reply_part)
        header, content = internet_exit.read_reply(data)
        self.last_routes[hops[-1]] = list(hops)
        with self.lock:
            m = self.privacy_ms.setdefault(n - 1, [])
            m.append(round(duration))
            del m[:-20]
        charged = b if flat else b + w["bytes"]   # what every hop counts: a flat payment PAY_UNITS, else request + reply
        stat = {"request_bytes": size, "reply_bytes": w["bytes"], "bytes": size + w["bytes"], "charged_bytes": charged,
                "flat": flat, "cost": pricing.to_byte(z[0] * charged), "price_per_byte": pricing.per_byte(z[0]), "rate": z[0],
                "duration_ms": round(duration), "route": [self.name] + [self.name_of(h) for h in hops],
                "shares": {self.name_of(hops[i]): pricing.to_byte((z[i] - z[i + 1] if i < n - 1 else z[i]) * charged)
                            for i in range(n)}}
        return header, content, stat

    def _pay_relays(self, to_node, relays):
        """The number of relays of a payment when the sender chose none: an own device is paid directly (0 relays, free;
        owner 1.1.2027 18:37, replaces «own devices pay over relays too» of 22.12.: paired devices know each other anyway,
        so the direct way tells nobody anything new), everyone else gets the Relays setting (None = the setting)."""
        if relays is not None:
            return relays
        try:
            return 0 if to_node in self.own.members() else None
        except Exception:   # noqa: BLE001  (no pairing state is «not an own device»)
            return None

    def pay_quote(self, to_node, relays=None, amount=None):
        """What a payment to `to_node` costs AT MOST, for every number of relays the sender may pick (the Send sheet,
        owner 1.1.2027 18:37): 0 = direct and free (when a direct link exists), n = a chain of n relays drawn at random
        among the eligible devices; its guaranteed highest fee is the sum of the n highest prices among them
        (privacy.fee_cap) or the price of the chain planned right now, whichever is more. The draw stays blind to the price;
        `pay(max_fee=...)` refuses before anything is booked when the drawn chain would cost more. `default` = what this
        sender pays with when it picks nothing (an own device 0, else the Relays setting). `amount` (units): under price:fee
        the fee is a percentage of the amount (pricing.pay_units, task 0d96), so the quote needs it; None = the smallest."""
        per = pricing.pay_units(amount)
        a = self.topo.get(to_node)
        via, m = (None, None) if a else self.member_host(to_node)
        if not a and not m:
            raise ValueError("Unknown recipient")
        dest = via or to_node
        own = bool(self._pay_relays(to_node, None) == 0)
        cfg = self.privacy_cfg()
        settings = self.cfg.setdefault("settings", {})
        allowed = route_selection.allowed_kinds(settings.get("profile", "cheapest"), settings.get("send", {}).get("toggles"),
                                                self.internet_transport)
        topo, me = self._route_map(), self.signing_key.id
        k = {e: x for e, x in route_selection.edges(topo).items() if x["kind"] in allowed}
        place_of, can_pay = self._relay_place_of(), self._relay_can_pay(per)
        cand = privacymod.candidates(topo, me, dest, dict(cfg, can_pay=can_pay), k, place_of)
        direct = (me, dest) in k
        l = self.links.get(dest)
        over_net = bool(direct and l is not None and l.open and self._over_internet(l.kind, l.sock))
        out = []
        for n in range(0, privacymod.MAX_RELAYS + 1):
            if n == 0:
                o = {"relays": 0, "possible": direct, "max_fee": 0, "level": privacymod.level(0), "internet": over_net}
                if not direct:
                    o["note"] = "No direct connection to this device right now"
            else:
                p = privacymod.plan(topo, me, dest, dict(cfg, relays=n, can_pay=can_pay, online_min=0), allowed,
                                    _fallback=False, place_of=place_of, edges=k)
                cap = privacymod.fee_cap(cand, n, per)
                if p["hops"]:
                    cap = max(cap, sum(route_selection.relay_rates(topo, me, p["hops"])) * per)
                o = {"relays": n, "possible": bool(p["hops"]), "max_fee": cap, "level": p.get("level") or privacymod.level(n),
                     "eligible": p.get("eligible", 0)}
                if not p["hops"]:
                    o["note"] = p.get("note") or f"No chain of {n} relays right now"
            o["max_fee_byte"] = pricing.to_byte(o["max_fee"])
            out.append(o)
        name = (a or {}).get("name") or (m or {}).get("name") or self.name_of(to_node)
        return {"to": to_node, "name": name, "own": own, "default": 0 if own else int(cfg["relays"]), "set": int(cfg["relays"]),
                "eligible": len(cand), "options": out, "internet_transport": self.internet_transport,
                "unit": per, "rule": pricing.rule_name(), **({"amount": int(amount)} if isinstance(amount, int) else {})}

    def pay(self, to_node, amount, gift=False, hops=None, relays=None, note=None, ref=None, request=None, max_fee=None):
        """Payment or gift as a receipt in an onion over the route of the "send" area. `relays`: one-time override of the
        Relays setting («Continue with X», owner 14.12. 18:19); None = an own device direct, everyone else the setting
        (_pay_relays). `max_fee` (units): the highest fee the sender saw (pay_quote); a drawn chain that would cost more is
        refused BEFORE anything is booked, and the history packets of a first payment stay under it too (owner 1.1.2027). `note`: a few words of the payer, signed into the receipt
        (reference «note:<text>», up to 80 characters): both sides' History and the Explorer show them, so a test payment
        of an agent reads «Test payment by Helper» and not like money from nowhere (owner 23.12.2026, task 5f05).
        `ref`: a reference the app made up (letters, digits, - _ : . up to 64): asked again with the same `ref`, the
        payment made before comes back (`stat.repeat`) instead of a second one; while it is still on its way the second
        ask is refused (wallet audit 22.12.2026, task eedf: the app retried after a lost answer and booked a payment
        twice). Merged in task 909d: both travel side by side.
        `request`: a seller's signed payment request (the text of its QR code / link, mesh/seller.py, task 6d91): checked
        here (signature, the recipient's wallet made it, the amount it asks for); the receipt then carries «sale:<id>»
        instead of a note, so payer, seller, amount and item are bound together in the ledger, and a rating later names
        exactly this receipt."""
        ref = "".join(ch for ch in str(ref or "") if ch.isalnum() or ch in "-_:.")[:64] or None
        if ref:
            with self._pay_lock:
                old = next((dict(p, rid=rid) for rid, p in self.pay_out.items() if p.get("ref") == ref), None)
                if old is None:
                    if ref in self._pay_inflight:
                        raise ValueError("This payment is already on its way")
                    self._pay_inflight.add(ref)
            if old is not None:
                return {"head": {"repeat": True, "accepted": old["state"] == balance.SECURE, "text": old.get("text", "")},
                        "stat": {"repeat": True, "state": old["state"], "rid": old["rid"], "amount": old["amount"],
                                 "to": old["to"], "cost": old.get("cost", 0), "route": [], "duration_ms": 0}}
        try:
            return self._pay_do(to_node, amount, gift, hops, relays, note, ref, request, max_fee)
        finally:
            if ref:
                with self._pay_lock:
                    self._pay_inflight.discard(ref)

    def _pay_do(self, to_node, amount, gift, hops, relays, note, ref, request=None, max_fee=None):
        if not self.ledger:
            raise ValueError("no balance ledger")
        relays = self._pay_relays(to_node, relays)
        note = re.sub(r"\s+", " ", str(note or "")).strip()[:80]
        if note and (":" in note[:5] or note.startswith(("relay", "reward", "name", "renew"))):
            raise ValueError("The note must not look like a system reference")
        a = self.topo.get(to_node)
        via, m = (None, None) if a else self.member_host(to_node)
        if m:   # web user: the receipt goes to its browser key, the onion to its gateway
            a = {"name": m.get("name") or "web", "account": to_node}
        if not a or not a.get("account"):
            raise ValueError("Unknown recipient")
        # BYTE go to anyone whose @name or device this node knows, contact or not (owner 1.1.2027 15:43; until then
        # «BYTE only to contacts», 14.12. 18:50). Chat and calls keep the contact gate (may_talk). Only a device this
        # owner blocked is no recipient: blocking means «nothing to or from this person».
        if not m and self.contact_book.is_blocked(to_node):
            raise ValueError("You blocked this person: unblock them under Contacts to send BYTE")
        r = self.routes_for("send", {"type": "payment", "node": via or to_node, "amount": amount}, 3000, relays)
        if not r["chosen"] and not hops:   # with the Relays setting not to be had: the app offers a route of the list (hops)
            raise ValueError(((r.get("privacy") or {}).get("short") or r["note"]))
        w = r["chosen"]
        if hops:   # chosen by the sender from the displayed list; must be an allowed route
            w = next((c for c in r["list"] if c["hops"] == list(hops)), None)
            if w is None:
                raise ValueError("The chosen route is not possible with the allowed transports")
            r = dict(r, gewaehlt=w, fair=False)
        # the fee of this chain against the cap the sender saw (pay_quote): refused here, nothing signed, nothing booked.
        # The cap is a ceiling with a stop, never a filter: the chain is never redrawn for its price (owner 1.1.2027 18:40)
        fee = sum(route_selection.relay_rates({**self.known_offers, **self.topo}, self.signing_key.id, w["hops"])) * pricing.pay_units(amount)
        if max_fee is not None:
            try:
                cap = int(max_fee)
            except (TypeError, ValueError):
                raise ValueError("max_fee must be a whole number of units") from None
            if fee > cap:
                raise ValueError(f"The fee would be {units.fmt(fee)} BYTE, above the {units.fmt(cap)} BYTE shown: check the price again")
        if type(amount) is not int or amount < units.MIN_RECEIPT:
            raise ValueError(f"The smallest amount is {units.fmt(units.MIN_RECEIPT)} BYTE (amounts are whole units of "
                             f"{units.fmt(1)} BYTE)")
        t0 = time.perf_counter()
        sale = None
        if request:   # a seller's payment request (QR code / link, mesh/seller.py): the receipt carries «sale:<id>»
            p = sellermod.parse_link(request) if isinstance(request, str) else {"request": request}
            req = (p or {}).get("request")
            why = sellermod.request_check(req) if req is not None else "Not a BYTE payment request"
            if why:
                raise ValueError(why)
            if req["s"] != a["account"]:
                raise ValueError("This payment request was not made by the recipient's wallet")
            if req["a"] and int(amount) != req["a"]:
                raise ValueError(f"The request asks for exactly {units.fmt(req['a'])} BYTE")
            sale = {"sale": req["r"], "item": req["i"], "to_account": a["account"]}
            if req.get("n"):   # History names the seller by its @name, not by the anonymous device name
                a = dict(a, name=req["n"])
        q = self.ledger.pay(a["account"], int(amount), sellermod.reference(req) if sale else (f"note:{note}" if note else ""))
        ms_sig = (time.perf_counter() - t0) * 1000
        self.save_ledger()
        try:
            return self._pay_send(to_node, amount, gift, note, ref, a, w, r, q, ms_sig, via, sale, max_fee)
        except Exception as e:   # noqa: BLE001
            # The money IS debited: the receipt is signed and the counter moved on. Until 0.116 the exception (timeout, link
            # closed, no route) reached /api/pay as `error` and the app said «nothing was booked», with no `sent` event, no
            # entry in payments_out and no `ref` (a second tap paid twice). Now it is an unconfirmed payment on its way by
            # gossip (the receipt spreads like every other); the answer has no `error` (task dc24).
            rid, text = receipt_id(q), f"not delivered: {str(e)[:200]}"
            with self.lock:
                self.counters["gifted_out" if gift else "payments_out"] += int(amount)
            self.pay_out[rid] = {"to": a["name"], "to_node": to_node, "amount": int(amount), "t": time.time(),
                                 "state": balance.OFFLINE, "gift": bool(gift), "text": text, "cost": 0, "unsent": True,
                                 **({"ref": ref} if ref else {}), **({"note": note} if note else {}), **(sale or {})}
            self.save_payments()
            route = [self.name] + [self.name_of(h) for h in w["hops"]]
            self.event("gift_out" if gift else "sent",
                       f"{'Gift' if gift else 'Payment'} {units.fmt(amount)} to {a['name']} via {ARROW.join(route)}: "
                       f"offline payment, not confirmed yet ({text})" + (f" · «{note}»" if note else "")
                       + (f" · for «{sale['item']}»" if sale else ""),
                       amount=int(amount), state=balance.OFFLINE, rid=rid, **({"note": note} if note else {}), **(sale or {}))
            self._spread([q])
            return {"head": {"accepted": False, "reason": "unsent", "text": text},
                    "stat": {"state": balance.OFFLINE, "rid": rid, "cost": 0, "amount": int(amount), "to": a["name"],
                             "route": route, "duration_ms": 0, "signature_ms": round(ms_sig, 2), "unsent": True}}

    def _pay_send(self, to_node, amount, gift, note, ref, a, w, r, q, ms_sig, via, sale=None, max_fee=None):
        """The signed receipt `q` to the recipient over the route `w`, the answer of `pay`. Raises when it cannot be
        delivered; _pay_do then books it as an undelivered (offline) payment. `max_fee` (units): the whole payment, history
        packets included, stays under it; history that does not fit the budget spreads by free gossip instead."""
        # confirmers (owner 14.12. 20:34): the payer collects the certificate (> 2/3 of the stake) and sends it with the
        # receipt, so the recipient can call the payment secure at once; without one in time it goes as an offline payment
        t1 = time.perf_counter()
        cert = self.collect_cert(q) if self.ledger.committee_active() else None
        ms_cert = (time.perf_counter() - t1) * 1000
        def send(context, with_cert=True, flat_only=None, probe=False):
            return self.request(w["hops"], 0, dict({"kind": "payment", "receipt": q, "gift": gift,
                                                    **({"context": context} if context else {}),
                                                    **({"cert": cert} if cert and with_cert else {})},
                                                   **({"to": to_node} if via else {})), pricing.PAY_REPLY_MAX,
                                hide_sender=len(w["hops"]) > 1,   # behind relays the device id stays at home
                                flat=True,                        # a small packet: PAY_UNITS per relay (09:55), or under price:fee
                                flat_units=pricing.pay_units(amount),   # the amount in whole BYTE: each relay's fee = its % of it (0d96)
                                flat_only=bool(cert and with_cert and not context) if flat_only is None else flat_only,
                                probe=probe)
        # The certificate grows with the committee (about 420 B per vote plus the receipt again): from about six votes the
        # onion no longer fits the flat price and the payment was priced by size, thousands of BYTE over three relays while
        # the Send sheet named 3.03 (task 1fe5). It travels with the receipt only while the payment stays flat; otherwise
        # the payment goes without it: the certificate already spreads by free gossip (_cert_arrived -> _spread_certs) and
        # the recipient calls the payment secure when it arrives.
        def send_first(context):
            try:
                return send(context)
            except Node.NotFlat:
                return send(context, with_cert=False)
        # First without the purse history (owner 14.12. 10:43 «not enough balance»): a TPM purse carried every own receipt
        # since its binding on every payment (28 kB on the PC after a few days), so the payment no longer fit the flat price
        # and was priced per byte (10 BYTE sent cost 28385 BYTE over one relay; a smaller balance said «not enough»).
        # The recipient usually knows the history already (receipts spread by gossip); only when it says a part is missing
        # (`offline` / `coverage`) the same receipt goes again with the history.
        # The history itself never makes the payment priced by size either (task 6246, real devices 19.12.: 1 BYTE PC -> Phone B
        # over one relay carried 18 receipts, 14.8 kB, and cost 14,992 BYTE; the relay got 14,991). It goes in as few
        # packets as needed, each small enough for the flat payment price (`flat_only`): one flat fee per packet, older
        # receipts first so the recipient can count each part (balance._absorb keeps only what it can cover). A single
        # receipt too big for any packet spreads by free gossip.
        def send_history(ctx, spent=0.0):
            mine = [x for x in ctx if isinstance(x, dict) and x.get("from") == q["from"]]
            rest = [x for x in ctx if not isinstance(x, dict) or x.get("from") != q["from"]][::-1] + mine   # money in first
            out, cost, packets, too_big = None, 0.0, 0, []
            budget = None if max_fee is None else pricing.to_byte(int(max_fee))   # BYTE, like `cost`
            per = spent   # one more flat packet costs what the first one did (same chain, same flat price)
            while rest:
                # over the cap the sender saw, the rest of the history goes by free gossip instead (1.1.2027)
                if budget is not None and spent + cost + per > budget + 1e-9:
                    self._spread([x for x in rest if isinstance(x, dict)])
                    rest = []
                    break
                lo, hi, n = 1, len(rest), 0   # the longest head of `rest` that still travels at the flat price
                while lo <= hi:
                    mid = (lo + hi) // 2
                    if send(rest[:mid], with_cert=False, probe=True):
                        n, lo = mid, mid + 1
                    else:
                        hi = mid - 1
                if not n:
                    too_big.append(rest.pop(0))
                    continue
                out = send(rest[:n], with_cert=False, flat_only=True)
                del rest[:n]
                cost += out[2]["cost"]
                packets += 1
                if out[0].get("accepted") or out[0].get("reason") not in ("offline", "coverage"):
                    break
            if too_big:
                self._spread([x for x in too_big if isinstance(x, dict)])
            return out, cost, packets
        header, _, stat = send_first(None)
        ctx = self.ledger.context(q) if header.get("accepted") is False and header.get("reason") in ("offline", "coverage") else None
        if ctx:
            first = stat["cost"]
            out, cost, packets = send_history(ctx, first)
            if out is not None:
                header, _, stat = out
            stat["cost"] = round(first + cost, 2)
            stat["with_history"] = len(ctx)
            stat["history_packets"] = packets
        with self.lock:
            self.counters["gifted_out" if gift else "payments_out"] += int(amount)
        # the class of this payment (owner 14.12. 18:14): secure when the recipient accepted it online or with a chip,
        # an offline payment (unconfirmed) when the recipient holds it until its own online check
        state = balance.SECURE if header.get("accepted") else balance.OFFLINE if header.get("reason") == "offline" else "failed"
        rid = receipt_id(q)
        self.pay_out[rid] = {"to": a["name"], "to_node": to_node, "amount": int(amount), "t": time.time(), "state": state,
                             "gift": bool(gift), "text": header.get("text", ""), "cost": stat.get("cost", 0),
                             **({"ref": ref} if ref else {}), **({"cert": len(cert["votes"])} if cert else {}),
                             **({"note": note} if note else {}), **(sale or {})}
        self.save_payments()
        stat.update(signature_ms=round(ms_sig, 2), choice=r, state=state, rid=rid, cert_ms=round(ms_cert),
                    cert=len(cert["votes"]) if cert else 0)
        self.event("gift_out" if gift else "sent",
                   f"{'Gift' if gift else 'Payment'} {units.fmt(amount)} to {a['name']} via "
                   f"{ARROW.join(stat['route'])}: "
                   + ("secure (accepted online)" if state == balance.SECURE else
                      f"offline payment, not confirmed yet ({header.get('text')})" if state == balance.OFFLINE else
                      str(header.get("text")))
                   + f" ({stat['duration_ms']} ms)" + (f" · «{note}»" if note else "") + (f" · for «{sale['item']}»" if sale else ""),
                   amount=int(amount), state=state, rid=rid, **({"note": note} if note else {}), **(sale or {}))
        self._note_measurement({"time": now(), "payment": "gift" if gift else "payment",
                                  "signature_ms": round(ms_sig, 2), "total_ms": stat["duration_ms"],
                                  "route": stat["route"]})
        self._spread([q])
        return {"head": header, "stat": stat}

    # ---------- SMS way (docs/SMS.md): the Android app only moves frames, sealing and limits stay here ----------
    def sms_state(self):
        b = self.sms.book.d
        return {"on": "sms" in self.nearby.allowed, "confirmed": b["confirmed"], "per_day": self.sms.guard.per_day,
                "home": self.sms.book.home,
                "used_today": b["log"].get(time.strftime("%Y-%m-%d"), 0), "numbers": len(b["numbers"]), "waiting": len(self.sms_out)}

    def sms_send(self, to_pub, text):
        """Text to a neighbour over SMS: sealed, split, queued for the app. Only when the way is on, a number is known and the cost accepted."""
        if "sms" not in self.nearby.allowed:
            return {"state": "off", "note": "The SMS way is switched off (Ways to connect)."}
        with self.lock:
            out = self.sms.outbox(to_pub, text.encode("utf-8")[:1000])
            if out is None:
                return {"state": "refused", "note": "No number saved, cost not confirmed or daily limit reached."}
            self.sms_out.extend((n, base64.b64encode(f).decode()) for n, f in out)
        self.event("sms", f"SMS message queued ({len(out)} segments)")
        return {"state": "queued", "segments": len(out)}

    def sms_take(self, n=10):
        with self.lock:
            out, self.sms_out = self.sms_out[:n], self.sms_out[n:]
        return [{"number": a, "frame": f} for a, f in out]

    def sms_receive(self, frame_b64):
        r = self.sms.inbox(frame_b64) if "sms" in self.nearby.allowed else None
        if r:
            sender, body = r
            text = body.decode("utf-8", "replace")[:2000]
            with self.lock:
                self.chat.append({"seq": random_bytes(4).hex(), "time": now(), "direction": "in", "peer": "SMS",
                                  "peer_id": sender, "text": text, "state": "received via SMS"})
            self.event("sms", "Message received over SMS (end-to-end encrypted)")
        return {"complete": bool(r), "forward": len(self.sms.relay)}

    # ---- core API v1 for foreign apps (mesh/apps.py, docs/CORE-API.md) ----
    def events_since(self, since=0, wait=0.0, limit=200) -> dict:
        """Events with seq > since (oldest first); `wait` seconds for a new one when there is none (long poll, at most
        25 s). The node keeps the last 200 events only: an app that polls less often may miss some and sees that from a gap."""
        since = max(0, int(since or 0))
        wait = max(0.0, min(25.0, float(wait or 0)))
        deadline = time.time() + wait

        def pick():
            with self.lock:
                return [e for e in self.events if e.get("seq", 0) > since][:limit]
        out = pick()
        while not out and wait > 0:
            left = deadline - time.time()
            if left <= 0:
                break
            with self._event_cond:
                self._event_cond.wait(min(left, 5.0))
            out = pick()
        with self.lock:
            oldest = self.events[0]["seq"] if self.events else 0
        return {"events": out, "seq": self._event_seq, "oldest": oldest, "gap": bool(out) and since and oldest > since + 1}

    def receipts_since(self, since=0.0, limit=200) -> dict:
        """The own receipts raw (ledger rows of /api/explorer that touch this account), newest first, with the time the
        node first heard them (`t`); `since` leaves out the older ones. For the books of a foreign app."""
        if not self.ledger:
            return {"receipts": [], "ledger": False}
        limit = max(1, min(int(limit or 200), 200))
        rows = self.explorer.view({"limit": limit})["tx_mine"]
        since = float(since or 0)
        if since:
            rows = [r for r in rows if (r.get("t") or 0) > since]
        return {"receipts": rows, "ledger": True, "account": self.account.id}

    def send_app_message(self, to_node, kind, body, relays=None, app=None) -> dict:
        """An onion message of an own `kind` to another device's app (core API `POST /api/send`): paid like a chat
        message by the one price rule (the way's relays and the destination), delivered only when an app there takes
        this kind. No store-and-forward: the device has to be in reach. Returns {state, stat?, note?, reply?}."""
        kind = appsmod.check_kind(kind)
        body = appsmod.check_body(body)
        reach = self.identity_reach(to_node)
        r = self.routes_for("send", {"type": "payment", "node": reach}, 2500, relays)
        if not r["chosen"]:
            pv = r.get("privacy") or {}
            return {"state": "failed", "note": pv.get("short") or r["note"] or "Not in reach right now", "privacy": pv or None}
        est = 0
        if app is not None:   # a foreign app pays within its daily limit; the cost is known only after the way (stat)
            est = int(float(r["chosen"].get("cost") or 0) * pricing.RATE_BASE + 0.999)   # route cost in BYTE -> units
            ok, why = self.apps.reserve(app, est)   # checked and booked in ONE step, like /api/pay: two sends asked at the
            if not ok:                              # same time both passed the daily check before (API audit, task dc24)
                return {"state": "refused", "note": why}
        try:
            header, _, stat = self.request(r["chosen"]["hops"], 0, {"kind": appsmod.KIND_PREFIX + kind, "body": body,
                                                                     "from": self.signing_key.id, "from_name": self.name},
                                           4096, time_limit=45)
        except Exception as ex:   # noqa: BLE001
            if app is not None:
                self.apps.release(app, est)   # nothing went out: the estimate goes back to the budget
            return {"state": "failed", "note": str(ex)[:300]}
        if app is not None:   # the real cost replaces the estimate (BYTE -> units)
            self.apps.spend(app, int(float(stat.get("cost") or 0) * pricing.RATE_BASE + 0.999) - est)
        if header.get("ok") is False:
            return {"state": "failed", "note": header.get("text") or "The device did not take the message", "stat": stat}
        self.event("app_sent", f"Message «{kind}» to {self.name_of(to_node) or to_node[:10]} via {ARROW.join(stat['route'])} "
                   f"({stat['duration_ms']} ms, cost {stat['cost']})", cost=stat["cost"], kind=kind)
        return {"state": "delivered", "stat": stat, "takers": header.get("takers")}

    def _take_app_message(self, a, kind, seen):
        """Destination side of an app message: handed to every app that takes this kind as an event `app_message`
        (the app reads /api/events); nobody takes it = an error to the sender (its payment for the way stays)."""
        takers = self.apps.takers(kind)
        if not takers:
            raise ValueError(f"no app here takes messages of kind «{kind}»")
        body = a.get("body")
        appsmod.check_body(body)
        for app in takers:
            self.event("app_message", f"Message «{kind}» for {self.apps.get(app)['name']} from "
                       f"{str(a.get('from_name') or 'unknown')[:40]}", app=app, kind=kind, body=body,
                       sender=a.get("from"), sender_name=str(a.get("from_name") or "")[:40], direct=bool(seen.get("direct")))
        return {"head": {"delivered": True, "takers": len(takers)}, "content": b""}

    def send_chat(self, to_node, text, mid=None, relays=None):
        """Chat message as an onion (end to end), route as for "send"; stored on the way if needed. Without a route it
        waits in the outbox (also for an own device or contact that is off right now) and goes out as soon as there is one.
        `mid`: the message id the app gave it (the same id comes back in the chat list and in the «read» note)."""
        a = self.topo.get(to_node) or self.known_offers.get(to_node)
        if not self.may_talk(to_node) and (a or self.contact_book.state(to_node)):
            raise ValueError("Chat only with contacts: send a contact request first")
        via, m = (None, None) if a else self.member_host(to_node)
        mid = "".join(ch for ch in str(mid or "") if ch.isalnum())[:16] or random_bytes(6).hex()
        with self.lock:
            old = next((c for c in self.chat if c["direction"] == "out" and c.get("mid") == mid and c.get("peer_id") == to_node), None)
        if old:   # the app asked again for the same message: no second copy, its state as it is
            return {"state": old["state"], "mid": mid, "note": old.get("note")}
        name = ((a or {}).get("name") or ((m.get("name") or "web") if m else None)
                or (self.contact_book.items.get(to_node) or {}).get("name")
                or (self.own.members().get(to_node) or {}).get("name") or "?")
        entry = {"seq": random_bytes(4).hex(), "mid": mid, "time": now(), "direction": "out", "peer": name,
                 "peer_id": to_node, "text": text[:2000], "state": "sending"}
        if relays is not None:   # «Continue with X relays» for this message only (owner 14.12. 18:19)
            entry["relays"] = max(0, min(privacymod.MAX_RELAYS, int(relays)))
        if via:
            entry["via"] = via   # web user: delivered to its gateway, which keeps it for the browser
        with self.lock:
            self.chat.append(entry)
        self._save_chat()
        return self._send_chat(entry)

    def _send_chat(self, e):
        e["sending"] = True
        before = (e.get("state"), e.get("note"))
        try:
            r = self._send_chat_once(e)
        finally:
            e.pop("sending", None)
        if (e.get("state"), e.get("note")) != before or e.get("state") != "outbox":
            self._save_chat()   # a try that changed nothing («still no route») is not written to disk again
        return dict(r, mid=e.get("mid"))

    def _send_chat_once(self, e):
        reach = self.identity_reach(e["peer_id"])   # the person: whichever of its devices is in reach (one identity, 16.12.)
        if not e.get("via") and reach not in self.topo:
            e["via"] = self.member_host(e["peer_id"])[0]
        dest = e.get("via") or reach
        r = self.routes_for("send", {"type": "payment", "node": dest}, 2500, e.get("relays"))
        prev = self.last_routes.get(dest)
        if (not r["chosen"] and prev and prev[0] in self.links and len(prev) > 1
                and (r.get("privacy") or {}).get("fallback") != "too_few"):
            # Recipient just gone: over the last route, the relay before it keeps the message. Never when the Relays
            # setting is not to be had right now (too_few): that is said and the user decides (owner 14.12. 18:19).
            r = {"chosen": {"hops": prev}, "note": None}
        if not r["chosen"]:
            pv = r.get("privacy") or {}
            return self._chat_wait(e, pv.get("short") or r["note"] or "Not in reach right now: goes out as soon as the device is in reach", pv)
        w = r["chosen"]
        own = self._proof_for(dest)   # my own-devices certificates, once per peer: it learns which devices are me
        try:
            header, _, stat = self.request(w["hops"], 0, dict({"kind": "message", "text": e["text"], "mid": e.get("mid"),
                                                               "from": self.signing_key.id, "from_name": self.name},
                                                              **({"to": e["peer_id"]} if e.get("via") else {}),
                                                              **({"own": own} if own else {})),
                                           2000, store=True, chat_seq=e["seq"], time_limit=45)
            if header.get("ok") is False:   # the destination answered with an error: that is not «delivered» (before 14.12. it was)
                raise ValueError(header.get("text") or "The recipient did not take the message")
        except Exception as ex:   # noqa: BLE001
            if own:
                self._proof_sent.pop(dest, None)   # not there yet: with the next message again
            if NOT_A_CONTACT in str(ex):   # the other side does not take it: no use trying again
                e.update(state="failed", note="Not delivered: you are not a contact of this device (any more)")
                if e in self.outbox:
                    self.outbox.remove(e)
                self.event("chat", f"Message to {e['peer']} not delivered: not a contact there")
                return {"state": e["state"], "note": e["note"]}
            return self._chat_wait(e, str(ex))
        e["state"] = (f"stored at {header['stored']}" if header.get("stored")
                        else "delivered")
        e.pop("note", None)
        e["route"] = stat["route"]
        if e in self.outbox:
            self.outbox.remove(e)
        self.event("chat", f"Message to {e['peer']} via {ARROW.join(stat['route'])}: {e['state']} "
                   f"({stat['duration_ms']} ms, cost {stat['cost']})", cost=stat["cost"])
        self._note_measurement({"time": now(), "chat_ms": stat["duration_ms"], "route": stat["route"], "state": e["state"]})
        return {"state": e["state"], "stat": stat}

    def _chat_wait(self, e, note, privacy=None):
        """No route or no reply: the message waits in the outbox (tried again every 5 s); after CHAT_GIVE_UP it says so.
        `privacy`: the route's privacy info (fallback too_few, possible) so the app can offer «Continue with X» / «Wait»."""
        e.setdefault("t0", time.time())
        e["state"] = "outbox"
        e["note"] = str(note)[:200]
        e["_tries"] = int(e.get("_tries", 0)) + 1
        e["_next"] = time.time() + min(300, 5 * 2 ** min(e["_tries"], 6))   # 10, 20, 40 ... 300 s; the peer's return ends the pause
        extra = {"privacy": {k: privacy.get(k) for k in ("fallback", "possible", "options", "short", "why", "relays", "set")}} if privacy else {}
        if time.time() - e["t0"] > CHAT_GIVE_UP:
            e.update(state="failed", note=f"Not delivered within {CHAT_GIVE_UP // 86400} days: {e['note']}")
            if e in self.outbox:
                self.outbox.remove(e)
            return dict({"state": e["state"], "note": e["note"]}, **extra)
        if e not in self.outbox:
            self.outbox.append(e)
        return dict({"state": e["state"], "note": e["note"]}, **extra)

    def chat_list(self, peer=None):
        """`person`: the contact that stands for the message's device (one chat per person, whichever of its devices)."""
        with self.lock:
            out = [{k: v for k, v in c.items() if k not in ("sending", "seen_from", "t0") and not k.startswith("_")}
                   for c in self.chat[-CHAT_KEEP:] if not peer or c.get("peer_id") == peer]
        who = {}
        for c in out:
            d = c.get("peer_id")
            if d not in who:
                who[d] = self.identity_contact(d) or d
            c["person"] = who[d]
        return {"chat": out}

    def chat_continue(self, mid, relays=None):
        """«Continue with X relays» for a message that waits because fewer relays are reachable than set (owner 14.12.
        18:19): the waiting message gets the one-time override and goes out now; the Relays setting itself stays."""
        with self.lock:
            e = next((c for c in self.outbox if c.get("mid") == mid), None)
        if e is None:
            raise ValueError("This message is not waiting")
        if relays is not None:
            e["relays"] = max(0, min(privacymod.MAX_RELAYS, int(relays)))
        return dict(self._send_chat(e), mid=mid)

    def chat_read(self, peer):
        """The owner opened the chat with `peer`: its messages count as read, and the sender gets a small «read» note."""
        with self.lock:
            mids = [c["mid"] for c in self.chat if c["direction"] == "in" and c.get("peer_id") == peer
                    and c.get("mid") and not c.get("read")]
            for c in self.chat:
                if c["direction"] == "in" and c.get("peer_id") == peer:
                    c["read"] = True
            if mids:
                self.read_out[peer] = (self.read_out.get(peer, []) + mids)[-200:]
        if mids:
            self._save_chat()
            threading.Thread(target=self._send_read, args=(peer,), daemon=True).start()
        return {"read": len(mids)}

    def _send_read(self, peer):
        with self.lock:
            mids = list(self.read_out.get(peer) or [])
            if not mids or self.read_out.get("_busy_" + peer):
                return
            self.read_out["_busy_" + peer] = True
        try:
            r = self.routes_for("send", {"type": "payment", "node": peer}, 600) if peer in self.topo else {"chosen": None}
            if not r["chosen"]:
                return
            header, _, _ = self.request(r["chosen"]["hops"], 0, {"kind": "chat_read", "mids": mids, "from": self.signing_key.id},
                                        600, time_limit=30)
            if header.get("ok") is not False:
                with self.lock:
                    left = [x for x in self.read_out.get(peer, []) if x not in mids]
                    if left:
                        self.read_out[peer] = left
                    else:
                        self.read_out.pop(peer, None)
                self._save_chat()
        except Exception:   # noqa: BLE001   # tried again in 5 s
            pass
        finally:
            with self.lock:
                self.read_out.pop("_busy_" + peer, None)

    def _load_chat(self):
        try:
            with open(os.path.join(self.data_dir, "chat.json"), encoding="utf-8") as f:
                d = json.load(f)
            self.chat = [c for c in d.get("chat", []) if isinstance(c, dict) and c.get("direction") in ("in", "out")][-CHAT_KEEP:]
            self.read_out = {k: v for k, v in (d.get("read_out") or {}).items() if not k.startswith("_busy_")}
        except (OSError, ValueError, AttributeError):
            self.chat = []
        for c in self.chat:   # what was on its way when the device stopped goes on now
            c.pop("sending", None)
            if c["direction"] == "out" and c.get("state") in ("sending", "in_transit", "outbox"):
                c["state"] = "outbox"
                self.outbox.append(c)

    def _save_chat(self):
        """Writes chat.json. The node lock is held only for the snapshot: the JSON dump and the disk write run outside
        it (16.12.2026, task b17c: on the PC twelve outbox messages each wrote the 200-kB file under the lock every 5 s
        and /api/status waited 15-27 s for it). One writer at a time (`_chat_save_lock`), the newest snapshot wins."""
        p = os.path.join(self.data_dir, "chat.json")
        with self.lock:
            d = {"chat": [{k: v for k, v in c.items() if k != "sending" and not k.startswith("_")} for c in self.chat[-CHAT_KEEP:]],
                 "read_out": {k: v for k, v in self.read_out.items() if not k.startswith("_busy_")}}
        with self._chat_save_lock:
            try:
                with open(p + ".tmp", "w", encoding="utf-8") as f:
                    json.dump(d, f)
                os.replace(p + ".tmp", p)
            except OSError:
                pass
        if hasattr(self, "_own_fp"):
            self._own_changed()   # my other devices get what changed (mesh/idnode.py)

    def browse(self, target, url_or_path, form, hops=None, relays=None, req=None, _retry=False):
        """form = size | reader_mode | full | auto | app. Picks the route by the "browse" area. `req`: a ready request
        (type app: a program request with method, path, body; the answer comes back as `raw` bytes).
        `_retry`: the second try over another gateway after one could not reach the internet (exit_bad)."""
        req0 = req
        if target["type"] == "web" and not self.whole.pref()["use"]:
            raise ValueError("Getting internet over BYTE is switched off on this device (Settings > Connection > Internet over BYTE)")
        req = req or ({"kind": "web", "url": url_or_path} if target["type"] == "web"
                      else {"kind": "site", "sid": target["sid"], "path": url_or_path} if target["type"] == "site"
                      else {"kind": "page", "service": target["service"], "path": url_or_path})
        estimate = int(target.get("bytes", 3000))
        r = self.routes_for("browse", target, estimate, relays)
        if not r["chosen"]:
            pv = r.get("privacy") or {}
            # the app gets the privacy info with the error (too_few, possible): it asks «Use N relays now» instead of
            # showing a dead error page when the map changed between its route check and the page (0.111, task 803e)
            raise NoRoute(" ".join(x for x in (pv.get("short") or r["note"], pv.get("why")) if x), pv)
        w = r["chosen"]
        if hops:
            w = next((c for c in r["list"] if c["hops"] == list(hops)), None)
            if w is None:
                raise ValueError("The chosen route is not possible with the allowed transports")
            r = dict(r, gewaehlt=w, fair=False)
        if form == "auto":
            form = "reader_mode" if w["bottleneck_kbit"] < 3000 else "full"
        dest_price = w["rate"] - sum(route_selection.relay_rates({**self.known_offers, **self.topo}, self.signing_key.id, w["hops"]))
        if form != "app":
            req["form"] = form
        max_r = 64 * 1024 if form in ("size", "card") else int(target.get("max_response", 8 * 1024 * 1024))
        # security audit 6373 (26.12.2026): behind relays the destination layer carried the device id and its proof (only
        # payments hid it), so a gateway chosen for anonymity still read the surfer's node id with every address; now a
        # page over one or more relays travels like a payment: the device stays at home (the page cache of the gateway is
        # per proven asker, so relayed pages are simply not cached there)
        hide = len(w["hops"]) > 1
        try:
            header, content, stat = self.request(w["hops"], dest_price, req, max_r, hide_sender=hide)
        except ValueError as e:
            # the promise covers the largest allowed reply: a small balance that cannot cover a 1 MB page may still cover
            # a smaller one; the gateway then shrinks the page to that limit (full without pictures, reader mode) instead
            # of «Balance is not enough» for every page (22.12.2026, task gp7-browse)
            # the same for a relay on the way whose own balance cannot front the full promise (0.134, task 383a): the smaller
            # limit may fit; if not, the error names the relay and says that the asker's balance is not the issue
            relay_short = "does not cover the relaying" in str(e)
            if not ("Balance is not enough" in str(e) or relay_short) or max_r <= BROWSE_SMALL:
                if relay_short:
                    raise ValueError(self._relay_short_text(str(e))) from e
                raise
            max_r = BROWSE_SMALL
            try:
                header, content, stat = self.request(w["hops"], dest_price, req, max_r, hide_sender=hide)
            except ValueError as e2:
                if "does not cover the relaying" in str(e2):
                    raise ValueError(self._relay_short_text(str(e2))) from e2
                raise
        stat.update(choice={k: r[k] for k in ("chosen", "list", "fair", "profile", "allowed")}, form=header.get("form") or form,
                    shrunk=bool(header.get("shrunk")), pictures=header.get("pictures", True) is not False,
                    max_response=max_r)   # a full page too big for max_response comes without pictures, then as reader mode
        if not header.get("ok"):
            text = header.get("text", "Destination reports an error")
            if target["type"] == "web" and internet_exit.unreachable(text):
                # this gateway cannot reach the internet right now (no DNS, no uplink): remember it, and if the user did
                # not pick it by hand, fetch the page over the next gateway at once instead of «Try again» on the same one
                gw = w["hops"][-1]
                self.exit_bad[gw] = time.time()
                self.event("gateway", f"{self.name_of(gw)} could not reach the internet ({text[:80]}): left out for "
                           f"{EXIT_BAD_S // 60} min")
                if not target.get("node") and not hops and not _retry:
                    return self.browse(target, url_or_path, form, None, relays, req0, _retry=True)
            raise ValueError(text)
        what = ("Search" if str(header.get("url", "")).startswith("search:") else   # a search at a search service (0.55)
                "Web search" if form in ("source", "hits") else   # a web search engine read through a gateway (b17c, f6a4)
                "Size checked" if form in ("size", "card") else "Page loaded")
        self.event("browser", f"{what}: {header.get('url', '')[:60]} via {ARROW.join(stat['route'])}, {stat['bytes']} B, "
                   f"cost {stat['cost']}", bytes=stat["bytes"], cost=stat["cost"])
        if form not in ("size", "card", "raw", "source", "hits", "bytes"):
            self._note_measurement({"time": now(), "page": header.get("url"), "form": form, "bytes": stat["bytes"],
                                      "duration_ms": stat["duration_ms"], "route": stat["route"]})
        if form in ("app", "bytes"):   # a program's answer, or a file of a site (site_fetch): bytes as they are (HTML, JSON, a picture)
            return {"head": header, "raw": gzip.decompress(content) if content else b"", "stat": stat}
        return {"head": header, "html": gzip.decompress(content).decode("utf-8", "replace") if content else "",
                "stat": stat}

    @staticmethod
    def _relay_short_text(err):
        """«<relay>: own balance does not cover the relaying (...)» -> a sentence for the person surfing: it is the relay's
        money that is short (a relay pays the next hop forward from its own balance, no credit), not the surfer's (task 383a)."""
        relay = err.split(":", 1)[0].strip() if ":" in err else "a relay"
        detail = err[err.find("(") + 1:err.rfind(")")] if "(" in err and ")" in err else ""
        return (f"Relay {relay} cannot pay this page forward from its own balance"
                + (f" ({detail.split(';')[0].strip()})" if detail else "")
                + ": your balance is not the issue. Try another way or a smaller page.")

    # ---------- BYTE Search: page cards, reading the network ----------
    def page_card(self, d, folder):
        """The signed site card of one of my services (served to BYTE Search; a few hundred bytes plus an optional icon)."""
        raw, _, _, cs = internet_exit.Fetcher(folder).fetch("http://byte.internal/", internet_exit.PAGE_MAX)
        pg = searchmod.parse_page(raw.decode(cs or "utf-8", "replace"))
        base = f"https://{d['name']}.{self.signing_key.id[:12]}.byte/"
        words = searchmod.Counter(searchmod.tokens(pg["text"])).most_common(5)
        icon = None
        ip = os.path.join(folder, "icon.png")
        if os.path.isfile(ip):
            with open(ip, "rb") as f:
                icon = f.read(searchselect.ICON_MAX + 1)
            icon = icon if searchselect.icon_ok(icon) else None
        ix = os.path.join(folder, "index.html")
        return searchselect.make_card(self.signing_key, base, pg["title"] or d["title"], pg["text"][:200], pg["text"],
                                      [searchmod.urllib.parse.urljoin(base, l) for l in pg["links"]],
                                      topics=[w for w, _ in words], icon=icon,
                                      modified=int(os.path.getmtime(ix) if os.path.isfile(ix) else time.time()))

    def search_network(self, d):
        """BYTE Search reads the BYTE network: per page service first only the card (tiny), then the selection rules decide
        whether the full read is worth it (same hash = nothing is downloaded again); follows links inside the service
        (at most `per_service` pages, polite: own host only)."""
        fd = self.finder
        st = {"services": 0, "cards": 0, "full_reads": 0, "indexed": 0, "skipped": {}, "bytes_card": 0, "bytes_full": 0, "pages_read": 0}
        fr = fd.frontier
        per_service = max(1, min(int(d.get("per_service", 10)), 50))

        def skip(why):
            st["skipped"][why] = st["skipped"].get(why, 0) + 1
        for z in self.targets()["pages"][:min(int(d.get("pages", 20)), 100)]:
            st["services"] += 1
            tg = {"type": "page", "node": z["node"], "service": z["service"]}
            try:
                r = self.browse(tg, "", "card")
            except Exception:   # noqa: BLE001
                skip("unreachable")
                continue
            st["cards"] += 1
            st["bytes_card"] += r["stat"]["bytes"]
            card = r["head"].get("card")
            if not card or card.get("host") != z["node"]:       # the card must be signed by the node that serves it
                skip("bad_card")
                continue
            why = fr.consider_card(card)
            if why != "read":
                skip(why)
                continue
            try:
                r = self.browse(tg, "", "raw")
            except Exception:   # noqa: BLE001
                skip("unreachable")
                continue
            st["full_reads"] += 1
            st["pages_read"] += 1
            st["bytes_full"] += r["stat"]["bytes"]
            pg = searchmod.parse_page(r["html"])
            links = [searchmod.urllib.parse.urljoin(card["url"], l) for l in pg["links"]]
            if pg["noindex"] or not fr.after_read(card, pg["text"], links):
                skip("noindex_or_mismatch")
                continue
            if fr.record(card["url"], pg["text"], links):
                res = searchselect.index_page(fd.search, card, pg["text"], links)
                if res in ("added", "updated"):
                    st["indexed"] += 1
                else:
                    skip(res)
            host = searchmod.domain_of(card["url"])
            seen, queue, n = {card["url"]}, list(links), 1
            while queue and n < per_service:
                u = searchmod.clean_url(queue.pop(0))
                if not u or u in seen or searchmod.domain_of(u) != host:
                    continue
                seen.add(u)
                try:
                    r2 = self.browse(tg, searchmod.urllib.parse.urlparse(u).path.lstrip("/"), "raw")
                except Exception:   # noqa: BLE001
                    skip("page_unreachable")
                    continue
                n += 1
                st["pages_read"] += 1
                st["bytes_full"] += r2["stat"]["bytes"]
                p2 = searchmod.parse_page(r2["html"])
                l2 = [searchmod.urllib.parse.urljoin(u, l) for l in p2["links"]]
                if p2["noindex"]:
                    skip("noindex")
                elif not fr.record(u, p2["text"], l2):
                    skip("unchanged_page")
                    queue.extend(l2)
                else:
                    res = fd.search.index.add(u, p2["title"], p2["text"], l2)
                    if res in ("added", "updated"):
                        st["indexed"] += 1
                        queue.extend(l2)
                    else:
                        skip(res)
        fd.search.index.save()
        return dict(st, index=len(fd.search.index), domains=len(fd.search.directory()))

    # ---------- Status for the app ----------
    def set_power(self, d):
        """The app's battery saver (task 5194, owner 24.12.2026 «my battery is always empty»): saver on = the node looks
        around less often (nearby beacons x3, scans x2, no sound search), nothing is switched off and nothing is removed.
        The app decides when (its switch, Android's own battery saver, or below 20 % off the charger)."""
        d = d if isinstance(d, dict) else {}
        saver = bool(d.get("saver"))
        self.power = {"saver": saver,
                      "charging": bool(d["charging"]) if isinstance(d.get("charging"), bool) else None,
                      "level": max(0, min(100, int(d["level"]))) if isinstance(d.get("level"), (int, float)) else None}
        nb = getattr(self, "nearby", None)
        if nb is not None and hasattr(nb, "set_saver"):
            nb.set_saver(saver)
        return {"power": self.power, "nearby": nb.state() if nb is not None else None}

    def thread_dump(self):
        """Every thread with the top of its stack (newest frame first, 6 frames). Diagnosis only (owner API)."""
        names = {t.ident: t.name for t in threading.enumerate()}
        out = []
        for ident, frame in sys._current_frames().items():
            frames = []
            f = frame
            while f is not None and len(frames) < 6:
                frames.append(f"{os.path.basename(f.f_code.co_filename)}:{f.f_lineno} {f.f_code.co_name}")
                f = f.f_back
            out.append({"name": names.get(ident, "?"), "ident": ident, "stack": frames})
        return {"threads": sorted(out, key=lambda x: x["name"]), "count": len(out)}

    def status(self):
        # Only the snapshot of the links runs under the node lock. The rest (ledger, own-device certificates, addresses,
        # routes) took 3 s on the PC and 30 s on the Phone B; the app asks every few seconds, so the lock was held almost all
        # the time and every new link waited in _new_link without a word: the neighbour closed it after FIRST_SIGN_S and
        # the device counter went 1, 2, 1, 2 (owner 15.12.2026 18:10, task cab7).
        with self.lock:
            t = time.time()
            open_links = [l for l in self.links.values() if l.open]
            # neighbours whose link closed (way off, out of range): "last seen X ago" instead of "connected"
            for k in [k for k, v in self.last_seen.items() if t - v["t"] > LAST_SEEN_KEEP]:
                del self.last_seen[k]
            gone = [{"name": v["name"], "to": k[:16], "kind": v["kind"], "ago": int(t - v["t"])}
                    for k, v in sorted(self.last_seen.items(), key=lambda x: -x[1]["t"]) if k not in self.links]
            events, chat = self.events[-60:], self.chat[-50:]
        links = [{"name": l.peer["name"], "to": l.id[:16], "kind": l.kind, "way": self.link_way(l), "kbit": l.kbit, "rtt_ms": l.rtt_ms,
                  "bytes": l.bytes_out + l.bytes_in, "bytes_out": l.bytes_out, "bytes_in": l.bytes_in,
                  "traffic": l.traffic(), "since": int(t - l.since), "heard_s": round(t - l.last_rx, 1),
                  "hb_rtt_ms": round(l.srtt * 1000) if getattr(l, "srtt", None) is not None else None,
                  "silence_limit_s": round(self.silence_limit(l), 1)}
                 for l in open_links]
        return {"name": self.name, "id": self.signing_key.id[:12], "account": self.account.id[:12],
                "chip": TPM_CHIP if self.ledger and self.ledger.chip_kind() else NO_CHIP,
                "purse_chip": ({"kind": "TPM 2.0", "one_shot": True, "attested": True}
                               if self.ledger and self.ledger.chip_kind() else None),
                "online": self.online, "network_id": self.ledger.network if self.ledger else None,
                "network": {"kind": "main" if netmod.is_main(self.genesis) else ("dev" if self.genesis else None),
                            "label": netmod.label(self.genesis), "name": (self.genesis or {}).get("name"),
                            "start": (self.genesis or {}).get("start")},
                "rounds": self.rounds.status() if getattr(self, "rounds", None) else None,
                "witnesses": self.witnesses.state(), "internet_up": self.internet_up,
                "restore_sync": bool(self.ledger and self.ledger.sync_gate),   # a restore waits for its first sync (run 26)
                "clock": self.clock_state(),   # this clock against the neighbours' (drift_s, n, warn): a display, no rule (task 909d)
                "fraud": self.ledger.fraud_state() if self.ledger else None,
                "stake": self.confirmers_state() if self.ledger else None,   # confirmers with a stake (mesh/notary.py); since 0.159 with not_counted_by / neighbours (task a256: the app reads /api/status, not /api/stake)
                "place": self._cached("place", 5, self.place_state),   # one place per device in the round reward
                "keys": {"at_rest": getattr(self, "keys_at_rest", None)},
                # balance = SECURE money only; offline payments (unconfirmed) are listed apart and never count
                "unit": units.info(),   # the unit of this network: per_byte, decimals, smallest receipt, rule tags (task 9914, 44bc)
                "balance": self.ledger.available() if self.ledger else None,
                "balance_text": units.fmt(self.ledger.available()) if self.ledger else None,   # exact above 2^53
                "balance_list": self.ledger.balance() if self.ledger else None,
                "pending_in": {"total": self.ledger.pending_total(), "items": self._pending_named(self.ledger.pending_in()[-50:])} if self.ledger
                else {"total": 0, "items": []},
                "payments_out": self.payments_out(100),
                "total_supply": self.ledger.total_supply() if self.ledger else None,
                "total_supply_text": units.fmt(self.ledger.total_supply()) if self.ledger else None,
                "max_supply": self.ledger.max_supply() if self.ledger else None,
                "max_supply_text": units.fmt(self.ledger.max_supply()) if self.ledger and self.ledger.max_supply() is not None else None,
                "receipts": len(self.ledger.redeemed) if self.ledger else 0,
                "waiting": len(self.ledger.waiting) if self.ledger else 0,
                "price": self.cfg.get("price", 0), "wage": self.cfg.get("wage", pricing.DEFAULT_WAGE),
                "wage_bp": pricing.wage_bp_of(self.cfg),   # basis points (0.182): 10005 = 100.05 %; `wage` stays the rounded percent
                "price_rule": pricing.rule_name(),   # «fee» (price:fee: receiver 100 %, relays their fee only, task 0d96) or «wage» (before 0.197)
                "relay_free": bool(self.cfg.get("relay_free")), "exit": self.exit_state(),
                "internet_transport": self.internet_transport, "internet": self.own_internet(),
                "p2p": self.p2p.state(), "crawler": self.crawler.state(),
                "tor": self.tor.state(), "start_peers": [dict(v, dial=self.dial_state.get(f"{v['host']}:{v['port']}")) for v in self.start_peers()],
                "search": {"engine": self.engines.selected().get("name"), "service": self.search_service.on},
                "host": dict(pricing.clean_host(self.cfg.get("host")), rate=self.host_rate(), sites=len(self.hosted_sites())),   # 0.182: wage_bp / wage / free = what visitors pay
                "gateway": self.gateway_state(),
                "live": {"mine": sum(1 for c in list(self.live.out.values()) if c["on"]), "watching": sum(1 for x in list(self.live.inc.values()) if x["on"])},
                "services": self.cfg.get("services", []),
                "settings": self.cfg.get("settings", {}),
                "links": links, "gone": gone, "counters": dict(self.counters),
                "receivables": {self.name_of(k): pricing.to_byte(v) for k, v in list(self.receivable.items()) if v},
                "payables": {self.name_of(k): pricing.to_byte(v) for k, v in list(self.payable.items()) if v},
                "events": events, "targets": self.targets(),
                "kinds": route_selection.KIND_TITLES, "profiles": route_selection.PROFILES,
                "mesh": sorted(a["name"] for a in list(self.topo.values())), "free_on": bool(self.cfg.get("free")),
                "net": self._net_counts(),   # devices, relays, exits the node knows: the Home «Devices» sheet (app 0.106)
                "command": self.ui_command, "update": dict(self._cached("update", 4, self.updates.state), blocked=self.update_blocked),
                "build": buildinfo.current(), "relay": self.relay_state(),
                "earn": self.earn_state(),   # where the earnings come from: relay / reward / gateway / stake (task 909d)
                "phone_way": self.phone_way(), "chat": chat, "shares": {"mine": sum(1 for v in list(self.shares.store.items.values()) if v["state"] == "own"),
                                                   "saved": sum(1 for v in list(self.shares.store.items.values()) if v["state"] == "saved")},
                "held": sum(len(v) for v in list(self.held.values())),
                "popular": self._cached("popular", 10, self.popular_list)}

    def _net_counts(self):
        """Counts of the known network (offers in `topo`, this device included): devices, relays that pass data on, exits
        to the internet. The Home «Devices» sheet shows them (app 0.106, task f4c1); same arithmetic as the explorer
        (mesh/explorer.py `net`). No names: who is around stays nameless (owner 15.12.2026 01:26)."""
        topo = list(self.topo.values())
        return {"nodes": len({a.get("id") for a in topo} | {self.signing_key.id}),
                "relays": sum(1 for a in topo if not a.get("relay_paused") and a.get("links")),
                "exits": sum(1 for a in topo if a.get("exit"))}

    def _cached(self, key, ttl, fn):
        """A slow, rarely changing part of /api/status, computed at most every `ttl` seconds (the app asks for the status
        every few seconds from several pages; task b17c)."""
        c = self._status_cache.get(key)
        t = time.time()
        if c and t - c[0] < ttl:
            return c[1]
        v = fn()
        self._status_cache[key] = (t, v)
        return v

    def exit_on(self):
        """Does this device share its internet right now? `exit.active` (the choice, on from the factory since 21.12.2026,
        pricing.GATEWAY_DEFAULT_ON) AND relaying on (`pause_relay` off): a gateway is always a relay too, so the Relay switch
        off means no exit in the offer, no web request served, no system internet over the BYTE hotspot (hotspot.leaks_internet)."""
        return bool((self.cfg.get("exit") or {}).get("active")) and not self.cfg.get("pause_relay")

    def exit_state(self):
        """The own internet exit ("Share my internet"): cfg exit plus `active` (the choice), `on` (works right now: choice
        and the Relay switch on, exit_on) and `price` always present."""
        ex = dict(self.cfg.get("exit") or {})
        ex["active"] = bool(ex.get("active"))
        ex["on"] = self.exit_on()
        ex["price"] = max(0, int(ex.get("price", 0) or 0))
        return ex

    def set_exit(self, on, price=None, markup=None, free=None, markup_bp=None):
        """POST /api/exit: the one switch "Share my internet" (owner 11.12. 21:26), the gateway: 1:1 + markup, default 1 %
        on top, not free (owner 23:17, mesh/pricing.py); an old `price` counts as the markup. The own internet is only passed on to others:
        routes_for never picks the own exit for the owner's own requests."""
        ex = self.cfg.get("exit")
        if not isinstance(ex, dict):
            ex = self.cfg["exit"] = pricing.gateway_default()
        ex["active"] = bool(on)
        if price is not None and markup is None and markup_bp is None and free is None:
            markup, free = pricing.clean_markup(price), False
        elif (markup is not None or markup_bp is not None) and free is None:
            free = False   # a markup given here means: share at 1:1 + markup
        if markup_bp is not None:   # 0.182: basis points win over the whole percent an older app sends next to them
            ex["markup_bp"] = pricing.clean_markup_bp(markup_bp)
            ex["markup"] = pricing.bp_to_percent(ex["markup_bp"])
        elif markup is not None:
            ex["markup"] = pricing.clean_markup(markup)
            ex["markup_bp"] = ex["markup"] * pricing.BP_PER_PERCENT
        if free is not None:
            ex["free"] = bool(free)
        pricing.migrate(self.cfg)
        self._save_cfg()
        closed = 0 if on else self.streams.close_all()   # off: open streams of other devices end now, not after IDLE_S
        self._send_offer()
        self.event("settings", f"Sharing my internet {'on' if on else 'off'}, "
                               f"{'free' if ex.get('free') else '1:1 + ' + pricing.markup_text(ex.get('markup_bp', 0))}"
                               + (f", {closed} open stream{'s' if closed != 1 else ''} of other devices closed" if closed else ""))
        return self.status()

    def save_cfg(self):
        self._save_cfg()

    def _save_cfg(self):
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f, ensure_ascii=False, indent=1)

    def own_internet(self):
        """Display only: is this device's normal internet up (internet_up, the 1.1.1.1 check every 20 s) and over what."""
        if not self.internet_up:
            return {"up": False, "via": None}
        return {"up": True, "via": nearby.uplink_way()}

    def gateway_state(self):
        """Is a foreign internet exit reachable over BYTE ways (allowed kinds; internet only while it is a transport)?
        {reachable, name, via}: via = the way of the first hop (wifi, cable, bluetooth, ...)."""
        try:
            r = self.routes_for("browse", {"type": "web"}, 3000)
        except Exception:   # noqa: BLE001
            r = {"list": []}
        best = (r.get("list") or [None])[0]
        if not best:
            return {"reachable": False, "name": None, "via": None, "usable": False, "note": None}
        via = best["kinds"][0]
        l = self.links.get(best["hops"][0])
        if via == "wifi" and l is not None and nearby.way_of_sock(l.sock) == "lan":
            via = "cable"
        # usable = a route the privacy slider allows right now (12.12. 13:40: a gateway was "in reach" while every page
        # failed with «Only 1 relay matches your filter, 3 needed»); note = the node's reason when it is not
        usable = bool(r.get("chosen"))
        return {"reachable": True, "name": best["names"][-1], "via": via, "usable": usable,
                "note": None if usable else (r.get("note") or None)}

    def _link_ways(self, l):
        h = self.hotspot
        return relayways.link_ways(l, hotspot_on=hotspot.is_byte(h.conn) and not h.is_hosting)

    def relay_live(self):
        """What the relay passes on: in total (bytes, requests; kept over restarts with the counters) and right now
        (bytes per second over the last RELAY_FLOW_S seconds, circuits still open), task 451b."""
        now = time.time()
        with self.lock:
            self.relay_flow = [x for x in self.relay_flow if now - x[0] <= RELAY_FLOW_S]
            recent = sum(n for _, n in self.relay_flow)
            open_n = sum(1 for k in self.circuits.values() if now - k.get("t", 0) <= RELAY_FLOW_S * 6)
        c = self.counters
        return {"bytes": int(c.get("relayed_bytes", 0)), "requests": int(c.get("relayed_requests", 0)),
                "rate": int(recent / RELAY_FLOW_S), "open": open_n, "window": RELAY_FLOW_S}

    def earn_state(self):
        """`earn` in /api/status (task 909d): the four sources of the earnings, each {total, today, week} as digit strings
        (units): relay = the net relay income (relay.income.net, task e4bf) minus the gateway's and the host's part,
        gateway = the exit to the internet, hosting = own pages / sites / programs / search / live (shown only when not 0),
        reward = the round reward of the chip place (roles relay, route, start), stake = the stakers' share (role confirm);
        `total` = all five. mesh/earnings.py, mesh/rounds.py paid_periods, docs/PRICING.md «Where the earnings come from»."""
        c = self.counters
        net = max(0, int(c.get("earned", 0)) - int(c.get("forwarded", 0)))
        r = getattr(self, "rounds", None)
        return self.earn.state(net, r.paid_periods() if r is not None and r.on else None)

    def relay_state(self):
        """Relay part of the Connect page: on/off, the chosen relay ways (None = all), price, for whom it relays, earned."""
        open_ids = {l.id for l in list(self.links.values()) if l.open}
        st = self.relay_book.state(open_ids)   # earned counts hundredths of a BYTE: shown in BYTE
        st["earned"] = pricing.to_byte(st["earned"])
        for e in st["for"]:
            e["earned"] = pricing.to_byte(e["earned"])
            e["name"] = self.name_of(e["id"]) if e.get("id") else e.get("name")   # the @name, not BYTE-<word><2 hex> (1.1.2027 21:18)
        c = self.counters   # what relaying really brought in, net of the money passed on to the next hops (units)
        st["income"] = {"earned": int(c.get("earned", 0)), "forwarded": int(c.get("forwarded", 0)),
                        "net": max(0, int(c.get("earned", 0)) - int(c.get("forwarded", 0)))}
        st["live"] = self.relay_live()
        return dict(st, on=not self.cfg.get("pause_relay"), ways=self.cfg.get("relay_ways"),
                    price=int(self.cfg.get("price", 0)), wage=int(self.cfg.get("wage", pricing.DEFAULT_WAGE)),
                    wage_bp=pricing.wage_bp_of(self.cfg), way_wage_bp=pricing.way_wage_bp_of(self.cfg),   # 0.182: basis points
                    way_wage=dict(self.cfg.get("relay_way_wage") or {}), way_prices=dict(self.cfg.get("way_prices") or {}),
                    free=bool(self.cfg.get("relay_free")), choices=list(relayways.WAYS), hub=self.hub.state(),
                    rule=pricing.rule_name())   # «fee» or «wage» (task 0d96)

    def popular_list(self):
        """Popular domains across the mesh: own exit plus the last offers of all known exits (also departed ones)."""
        with self.lock:
            lists = [a.get("popular") for a in self.known_offers.values()]
        return popular.merge([self.popular.published()] + lists)

    def save_config(self):
        # the config holds the app token and the join key: only the owner may read it (0600 on Linux/VPS, task dc24)
        keystore.write_private(self.config_path, json.dumps(self.cfg, ensure_ascii=False, indent=1))

    def settings(self, d):
        c = self.cfg
        # Relay wage (mesh/pricing.py, owner 12.12. 10:57): the app sends the wage in percent (0-1100, 100 = 1:1) and the
        # free switch; an older app sends `markup` (1:1 + m %) or percent in `price`, the same price as wage 100 + m.
        # The rate in the offer follows (pricing.sync).
        if "wage_bp" in d:   # 0.182: basis points (10005 = 100.05 %); the app sends the rounded `wage` next to it for older nodes
            c["wage_bp"] = pricing.clean_wage_bp(d["wage_bp"], pricing.wage_bp_of(c))
            c["wage"] = pricing.bp_to_percent(c["wage_bp"])
        elif "wage" in d:
            c["wage"] = pricing.clean_wage(d["wage"], c.get("wage", pricing.DEFAULT_WAGE))
            c["wage_bp"] = c["wage"] * pricing.BP_PER_PERCENT
        elif "markup" in d or "price" in d:
            c["wage"] = pricing.wage_from_markup(d.get("markup", d.get("price")))
            c["wage_bp"] = c["wage"] * pricing.BP_PER_PERCENT
        if "relay_free" in d:
            c["relay_free"] = bool(d["relay_free"])
        if "pause_relay" in d:
            c["pause_relay"] = bool(d["pause_relay"])
        if "phone_home" in d:   # the home country of the phone ways, picked by the user (mesh/numberplan.py), no factory one
            self.sms.book.set_home(d["phone_home"])
        if "relay_ways" in d:   # None = every way, [] = none (docs/RELAY-WAYS.md)
            c["relay_ways"] = relayways.clean(d["relay_ways"])
        if "relay_way_wage_bp" in d or "relay_way_wage" in d or "relay_way_markup" in d:   # wage per way; None = the general wage again
            cur = pricing.way_wage_bp_of(c)   # {way: basis points} (0.182); `relay_way_wage` in whole percent follows (pricing.sync)
            if "relay_way_wage_bp" in d:
                new = d["relay_way_wage_bp"] if isinstance(d["relay_way_wage_bp"], dict) else {}
            elif "relay_way_wage" in d:   # an app before 0.182: {way: percent}
                old = d["relay_way_wage"] if isinstance(d["relay_way_wage"], dict) else {}
                new = {w: (None if m is None else pricing.clean_wage(m) * pricing.BP_PER_PERCENT) for w, m in old.items()}
            else:   # an older app: {way: markup on top of 1:1}
                old = d["relay_way_markup"] if isinstance(d["relay_way_markup"], dict) else {}
                new = {w: (None if m is None else pricing.wage_from_markup(m) * pricing.BP_PER_PERCENT) for w, m in old.items()}
            for w in [w for w in new if new[w] is None]:
                cur.pop(w, None)
            cur.update(pricing.clean_way_wage_bp(new, relayways.WAYS))
            if cur:
                c["relay_way_wage_bp"] = cur
            else:
                c.pop("relay_way_wage_bp", None)
                c.pop("relay_way_wage", None)
        if "exit" in d and isinstance(d["exit"], dict):
            if not isinstance(c.get("exit"), dict):
                c["exit"] = pricing.gateway_default()
            e = d["exit"]
            c["exit"].update({k: v for k, v in e.items() if k in ("active", "direct_only")})
            if "markup_bp" in e:   # 0.182: basis points win over the rounded `markup` the app sends next to them
                c["exit"]["markup_bp"] = pricing.clean_markup_bp(e["markup_bp"])
                c["exit"]["markup"] = pricing.bp_to_percent(c["exit"]["markup_bp"])
            elif "markup" in e or "price" in e:
                c["exit"]["markup"] = pricing.clean_markup(e.get("markup", e.get("price")))
                c["exit"]["markup_bp"] = c["exit"]["markup"] * pricing.BP_PER_PERCENT
            if "free" in e:
                c["exit"]["free"] = bool(e["free"])
        if isinstance(d.get("host"), dict):   # 0.182 (owner 1.1.2027 00:42): what visitors pay per byte of the own sites, like the wage: wage_bp (10000 = 1:1), 0 = free
            h, e = pricing.clean_host(c.get("host")), d["host"]
            if "wage_bp" in e:
                h["wage_bp"] = pricing.clean_wage_bp(e["wage_bp"], h["wage_bp"])
            elif "wage" in e:
                h["wage_bp"] = pricing.clean_wage(e["wage"], h["wage"]) * pricing.BP_PER_PERCENT
            elif "markup" in e:
                h["wage_bp"] = pricing.BP + pricing.clean_markup(e["markup"]) * pricing.BP_PER_PERCENT
            if "free" in e:
                h["free"] = bool(e["free"])
            c["host"] = h
        if "free" in d:   # one switch: relay and share the internet completely free (below 1:1)
            if d["free"]:
                c.setdefault("free_before", {"relay": bool(c.get("relay_free")), "exit": bool((c.get("exit") or {}).get("free"))})
                c["relay_free"] = True
                if c.get("exit"):
                    c["exit"]["free"] = True
            elif c.get("free_before"):
                c["relay_free"] = c["free_before"]["relay"]
                if c.get("exit"):
                    c["exit"]["free"] = c["free_before"]["exit"]
                c.pop("free_before")
            c.pop("price_before", None)
            c["free"] = bool(d["free"])
        if "internet_transport" in d:
            self.set_internet_transport(bool(d["internet_transport"]))
        if isinstance(d.get("privacy"), dict):   # privacy slider (mesh/privacy.py)
            c["privacy"] = privacymod.clean(d["privacy"], c.get("privacy"))
        pricing.sync(c)
        if d.get("profile") in route_selection.PROFILES:
            c.setdefault("settings", {})["profile"] = d["profile"]
        for area in ("send", "browse"):
            if area in d:
                e = c.setdefault("settings", {}).setdefault(area, {})
                if "toggles" in d[area]:
                    e["toggles"] = {a: bool(v) for a, v in d[area]["toggles"].items() if a in route_selection.KINDS}
        self.save_config()
        self._send_offer()
        ex = c.get("exit") or {}
        self.event("settings", f"Settings changed: relay wage {pricing.wage_text(c.get('wage', pricing.DEFAULT_WAGE), c.get('relay_free'), pricing.wage_bp_of(c))}, "
                   f"exit {('free' if ex.get('free') else '1:1 + ' + pricing.markup_text(ex.get('markup_bp', 0))) if c.get('exit') else '-'}"
                   f"{', visitors pay ' + pricing.bp_text(pricing.host_bp_of(c.get('host')), pricing.host_free(c.get('host'))) if isinstance(c.get('host'), dict) else ''}"
                   f"{', shared for free' if c.get('free') else ''}")
        return self.status()

    # ---------- Network map (privacy: only rough cells, only from nodes that chose to share, no addresses) ----------
    MAP_GRID, MAP_K_MIN = 2, 3

    @staticmethod
    def _valid_cell(c):
        return (isinstance(c, list) and len(c) == 2 and all(isinstance(v, int) for v in c)
                and -90 <= c[0] <= 88 and -180 <= c[1] <= 178 and c[0] % 2 == 0 and c[1] % 2 == 0)

    def map_share(self, cell):
        """Opt in with a rough region [lat0, lon0] (south-west corner, multiples of 2), or opt out with None."""
        if cell is not None and not self._valid_cell(cell):
            raise ValueError("region must be a 2-degree cell")
        if cell is None:
            self.cfg.pop("map_cell", None)
        else:
            self.cfg["map_cell"] = cell
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f, ensure_ascii=False, indent=1)
        self._send_offer()
        return {"ok": True, "cell": cell}

    def map_data(self):
        """Totals for everybody; cells (with at least MAP_K_MIN nodes) only while this node shares its own region."""
        with self.lock:
            offers = list(self.topo.values())
        cells = {}
        for a in offers:
            c = a.get("cell")
            if self._valid_cell(c):
                cells[tuple(c)] = cells.get(tuple(c), 0) + 1
        out = {"node": len(offers), "devices": len(offers), "regions": len(cells), "cells": []}
        mine = self.cfg.get("map_cell")
        if self._valid_cell(mine):
            out["cells"] = [[c[0], c[1], n] for c, n in cells.items() if n >= self.MAP_K_MIN or list(c) == mine]
        return out

    # ---------- Wallets of the app: balance and receipts signed by the app's own key ----------
    def wallet_info(self, address):
        """Balance and next free number of an account (public data of the list)."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        a = str(address or "")
        if len(a) != 64 or any(c not in "0123456789abcdef" for c in a):
            raise ValueError("not an address")
        with self.ledger.lock:
            nums = [q["counter"] for q in self.ledger.redeemed.values() if q["from"] == a]
            nxt = int((self.ledger.base.get(a) or [0, 0, 0])[2])   # a checkpoint settled numbers below this (audit 6373)
            return {"address": a, "balance": self.ledger.balance(a), "counter": max(max(nums) + 1 if nums else 0, nxt)}

    def wallet_submit(self, q):
        """A receipt that the app signed with a wallet key (the key stays in the app). Checked like every receipt of the
        list (signature, network, coverage by the balance, same number only once), then kept and passed on."""
        if not self.ledger:
            raise ValueError("no balance ledger")
        try:
            self.ledger._check_format(q)
            if not isinstance(q.get("counter"), int) or q["counter"] < 0 or len(str(q.get("to", ""))) != 64:
                raise Rejected("format", "Invalid receipt")
        except (Rejected, KeyError, TypeError) as e:
            return {"accepted": False, "text": str(e)}
        r = self.ledger.absorb_list([q])
        if r.get("new") != 1:
            return {"accepted": False, "text": "Duplicate number or balance too low"}
        self.save_ledger()
        self.event("sent", f"Wallet payment: {units.fmt(q['amount'])} (receipt {fingerprint(q)})", amount=q["amount"])
        self._spread([q])
        return {"accepted": True, "fingerprint": fingerprint(q), "balance": self.ledger.balance(q["from"])}

    def set_genesis(self, g):
        p = os.path.join(self.data_dir, "genesis.json")
        netmod.separate(self.data_dir, g, explicit_genesis=True, move=False)   # marker only: the ledger goes to *.old below
        with open(p, "w") as f:
            json.dump(g, f)
        with self._save_lock:
            if self._journal_f is not None:
                self._journal_f.close()   # Windows: an open file cannot be renamed
                self._journal_f = None
        for old in ["ledger.json"] + [f for f in os.listdir(self.data_dir) if f.startswith("ledger-") and f.endswith(".journal")]:
            if os.path.exists(os.path.join(self.data_dir, old)):
                os.replace(os.path.join(self.data_dir, old), os.path.join(self.data_dir, old + ".old"))
        self.ledger = Ledger(g, self.account)
        pricing.adopt(self.cfg)   # the price rule of the new network (price:fee, task 0d96) and the rates in its unit
        pricing.sync(self.cfg)
        self._restore_gate_apply()   # a restore still waiting for its first sync waits in the new network too
        self._rules_on = {}   # rules switched on are rules of one network: the new one starts on its own rules
        try:
            os.remove(self._rules_path())
        except OSError:
            pass
        self._journal["gen"] = None   # the next save writes a snapshot of the new ledger
        self.witnesses = witness.Witnesses(self.ledger.network, self.cfg.get("witnesses"))
        self.explorer.watch()
        self.save_ledger()
        self._send_offer()
        self.genesis, self.genesis_explicit = g, True
        self.join_key = netmod.link_key(bytes.fromhex(self.cfg.get("join_key") or netmod.PUBLIC_JOIN_KEY), g["network"])   # links of the new network only
        if getattr(self, "nearby", None) is not None:
            self.nearby.tag = nearby.net_tag(self.join_key)
        self.rounds = roundsmod.Rounds(self)
        self._attests = None
        self._wire_places()
        self.event("genesis", f"{netmod.label(g) or 'Network'}: balance {units.fmt(self.ledger.balance())} (genesis {g['network'][:10]})")


def api_error_text(e):
    """The text an app shows for a failed request: plain words, never a Python internal (release run 18, task b5c1).

    Measured on the owner's PC with 0.159: POST /api/own/accept {} answered «'id'», /api/pay {"amount": "abc"} answered
    «invalid literal for int() with base 10: 'abc'», /api/genesis {} answered «'network'»; the app put each of them into a
    toast. A KeyError names the missing field, a number that is not one says so, and any other exception (a TypeError, an
    AttributeError: a fault of the node, not of the request) becomes one sentence that points to the node log; the module's
    own ValueError texts («Unknown recipient», «The code has 8 characters») pass through unchanged.
    """
    if isinstance(e, KeyError):
        return "missing field " + str(e)              # str(KeyError('to')) == "'to'"
    s = str(e).strip()
    if isinstance(e, ValueError):
        m = re.fullmatch(r"invalid literal for int\(\) with base \d+: '(.*?)'?", s, re.S)   # Python cuts a long literal without the closing quote
        if m:
            return "a whole number is needed, not «%s»" % m.group(1)[:40]
        m = re.fullmatch(r"could not convert string to float: '(.*?)'?", s, re.S)
        if m:
            return "a number is needed, not «%s»" % m.group(1)[:40]
        if s.startswith(("int() argument must be", "float() argument must be")):
            return "a number is needed"
        return s or "The request was not understood"
    if isinstance(e, (TypeError, AttributeError, IndexError, AssertionError, ZeroDivisionError, RecursionError)) or not s:
        return "The node could not do that (%s); the node log has the details" % type(e).__name__
    return s


class AppServer(ThreadingHTTPServer):
    """The node's app server on 127.0.0.1:8480. A page that closes its request before the answer is written (the app
    navigates on, a tool's timeout) is no error of the node: socketserver printed a 15-line traceback for every such
    request (the PC log of 31.12.2026 held dozens of «ConnectionAbortedError [WinError 10053]», task b5a3). Anything
    else is printed as before."""
    allow_reuse_address = os.name != "nt"   # Windows: otherwise two nodes could take the same port
    QUIET = (ConnectionAbortedError, ConnectionResetError, BrokenPipeError)

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], self.QUIET):
            return
        super().handle_error(request, client_address)


def app_server(k: Node):
    chk = appauth.Checker(k.cfg["token"])   # token header (own page) or signed request + signed reply (apps), mesh/appauth.py

    class H(BaseHTTPRequestHandler):
        _nonce = None
        timeout = 30          # seconds a connection may stay silent while its request is read (a local program that opens
                              # the port and never finishes a request held a thread for ever; the long poll of
                              # /api/events waits at most 25 s inside the handler and is not affected; task dc24)
        BODY_MAX = 64 * 1024 * 1024
        BODY_MAX_UNAUTH = 1024 * 1024   # before the token is checked (pairing, a request without any token): 1 MiB
        # Origins a browser page may send to the one token-less call: the node's own page (loopback) and the shells'
        # own origin (Android WebView serves the UI as https://app.byte.invalid, byte-app MainActivity). Any other page
        # on the same machine could otherwise fill the 8 pairing slots with a cross-origin POST (task dc24). Only the
        # node's OWN port on loopback since 0.130 (security audit 6373, F8; task 3812): until 0.129 any local web app on
        # localhost:<any port> passed as «the own page».
        OWN_ORIGINS = ("https://app.byte.invalid", "http://app.byte.invalid")
        OWN_PORT = int(k.cfg.get("app_port", 8480))

        @staticmethod
        def origin_ok(origin, own_port=None):
            if origin is None:
                return True   # no browser, or a same-origin request: programs on the device never send one
            o = str(origin).strip().lower()
            if o in H.OWN_ORIGINS:
                return True
            m = re.fullmatch(r"(https?)://(127\.0\.0\.1|localhost|\[::1\])(?::(\d+))?", o)
            if m is None:
                return False
            port = int(m.group(3)) if m.group(3) else (443 if m.group(1) == "https" else 80)
            return port == (H.OWN_PORT if own_port is None else int(own_port))

        def log_message(self, *a):
            pass

        def _proof(self, code, b):
            if self._nonce:                                  # the app checks this: an impostor on the port cannot sign
                self.send_header("X-Byte-Proof", self._proof_for().proof(self._nonce, code, b))

        def _json(self, obj, code=200):
            b = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(b)))
            self.send_header("Cache-Control", "no-store")
            self._proof(code, b)
            self.end_headers()
            self.wfile.write(b)

        _app = None      # id of the foreign app that signed this request (header X-Byte-App), None = the owner's token

        def _ok(self, body=b""):
            """Token header (constant time) or a signed request; afterwards replies carry the proof for its nonce.
            A foreign app (core API, mesh/apps.py) names itself with X-Byte-App and signs with its own token."""
            nonce = self.headers.get("X-Byte-Nonce")
            self._app = None
            c = chk
            app_id = self.headers.get("X-Byte-App")
            if app_id is not None:
                c = k.apps.checker(app_id)
                if c is None or self.headers.get("X-Byte-Auth") is None:   # unknown or revoked app, or token in clear
                    self._nonce = None
                    return False
                self._app = app_id
            if self.headers.get("X-Byte-Auth") is not None:
                ok = c.signed_ok(self.command, self.path, nonce, self.headers.get("X-Byte-Auth"), body)
            else:
                ok = c.token_ok(self.headers.get("X-Byte-Token"))
            self._nonce = nonce if ok and isinstance(nonce, str) and appauth._NONCE.fullmatch(nonce) else None
            if ok and self._app:
                k.apps.touch(self._app)
            return ok

        def _proof_for(self):
            return k.apps.checker(self._app) if self._app else chk

        def _denied(self, path):
            """A foreign app may only call what its rights allow (apps.allowed); the owner's token may call everything,
            except the service API on a node that runs as byte-core only (config core_only)."""
            if k.core_only and (appsmod.group_of(path) in ("service", "paid") or path in appsmod.OWNER_SERVICE):
                self._json({"error": "service API off: this node runs as byte-core only (config core_only); an app on top brings the services"}, 404)
                return True
            if not self._app:
                return False
            ok, why = appsmod.allowed(k.apps.get(self._app)["rights"], self.command, path)
            if not ok:
                self._json({"error": why, "app": self._app}, 403)
                return True
            return False

        def do_GET(self):
            self._nonce = None
            path = self.path.split("?")[0]
            if path in ("/", "/index.html"):
                b = open(os.path.join(UI, "app.html"), "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
                return
            sm = re.fullmatch(r"/api/shares/([0-9a-f]{64})/file/(\d+)", path)
            if sm:                                           # streaming for players: Range, token also as ?token= (an <audio> tag has no header)
                if not self._ok() and not chk.query_token_ok(self.path.split("?", 1)[1] if "?" in self.path else ""):
                    return self._json({"error": "Token missing"}, 403)
                try:
                    code, hd, data = k.shares.stream(sm.group(1), int(sm.group(2)), self.headers.get("Range"))
                except (sharesmod.ShareError, IndexError) as e:
                    return self._json({"error": api_error_text(e)}, 404)
                self.send_response(code)
                for a, b in hd.items():
                    self.send_header(a, b)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)
                return
            if not self._ok():
                return self._json({"error": "Token missing"}, 403)
            if self._denied(path):
                return
            qs = dict(urllib.parse.parse_qsl(self.path.split("?", 1)[1])) if "?" in self.path else {}
            if path == "/api/events":   # core API: the event stream, long poll (docs/CORE-API.md)
                try:
                    out = k.events_since(qs.get("since", 0), qs.get("wait", 0), int(qs.get("limit", 200) or 200))
                    if self._app:   # an app reads the messages meant for it, not those of the other apps on this device
                        out["events"] = [e for e in out["events"] if e.get("type") != "app_message" or e.get("app") == self._app]
                    return self._json(out)
                except ValueError:
                    return self._json({"error": "since, wait, limit: numbers"}, 400)
            if path == "/api/receipts":   # core API: the own receipts raw, for the books of a foreign app
                try:
                    return self._json(k.receipts_since(qs.get("since", 0), qs.get("limit", 200)))
                except ValueError:
                    return self._json({"error": "since, limit: numbers"}, 400)
            if path == "/api/kinds":      # core API: the message kinds apps on this device take
                return self._json({"kinds": k.apps.kinds(), "prefix": appsmod.KIND_PREFIX, "body_max": appsmod.BODY_MAX})
            if path == "/api/apps/me":    # core API: what this app is and may
                return self._json(k.apps.me(self._app))
            if path == "/api/apps":       # owner: apps and open pairing requests
                return self._json(k.apps.view())
            if path.startswith("/api/files"):
                return self._json(k.files.view())
            if path == "/api/live":
                return self._json(k.live.view())
            if path == "/api/profile_fields":
                return self._json(k.pfields.view())
            if path == "/api/visitpay":
                return self._json(k.visitpay.view())
            if path == "/api/mysites":   # the owner's Visits and Earned per hosted site (mesh/paidvisits.py mine)
                return self._json(paidvisits.mine(k))
            if path == "/api/browse/home":   # Browse start: «Popular in BYTE» by paid visits, «New in BYTE» (mesh/paidvisits.py)
                return self._json(paidvisits.home(k))
            if path.startswith("/api/shares"):
                try:
                    return self._json(k.shares.api("GET", path, {}))
                except sharesmod.ShareError as e:
                    return self._json({"error": api_error_text(e)}, 400)
            if path.startswith("/api/programs"):            # hosted programs (docs/PROGRAMS.md)
                try:
                    qs = dict(urllib.parse.parse_qsl(self.path.split("?", 1)[1])) if "?" in self.path else {}
                    return self._json(k.programs.api("GET", path, qs))
                except (programsmod.ProgramError, programsmod.sandbox.SandboxError) as e:
                    return self._json({"error": api_error_text(e)}, 400)
            if path == "/api/search":                      # empty query: the start list
                return self._json(k.finder.find("", "all", 20))
            if path == "/api/search/engines":              # the searches of this browser (ByteSearch first) + what can be added
                return self._json(k.engines.state())
            if path == "/api/search/service":              # this node as a search (off unless switched on)
                return self._json(k.search_service.state())
            if path.startswith("/api/call"):
                return self._json(k.calls.api("GET", path, {}))
            if path == "/api/phone":
                return self._json(k.phone.api("GET", path, {}))
            if path == "/api/stake":   # my stake, the committee of this epoch, the checkpoint (mesh/notary.py)
                return self._json(k.confirmers_state())
            if path == "/api/resync":   # island healing (task 4357): the last resync, and whether my view is the minority now
                return self._json(k.resync_state())
            if path == "/api/status":
                return self._json(dict(k.status(), power=k.power, stall=k.stall.state(), behind=k.behind_neighbours()))
            if path == "/api/debug/stall":   # owner only: the stall watch and the last thread dump (mesh/stall.py, task 7f64)
                return self._json(k.stall.report())
            if path == "/api/debug/threads":   # owner only: every thread of this node with its top frames (a spinning thread is found in
                return self._json(k.thread_dump())   # a minute instead of 13 hours; the Phone C's welcome server, task 5194)
            if path == "/api/privacy":
                return self._json(k.privacy_state())
            if path == "/api/info":
                return self._json({"id": k.signing_key.id, "account": k.account.id, "name": k.name,
                                   "genesis": bool(k.ledger)})
            if path == "/api/account/words":   # owner only (apps.OWNER_ONLY): the 24 words of this account, never logged
                return self._json(wordsmod.account_words(k))
            if path == "/api/map":
                return self._json(k.map_data())
            if path == "/api/update":
                return self._json(dict(k.updates.state(), blocked=k.update_blocked, manifest=k.updates.manifest,
                                       build=buildinfo.current(), rules={"carries": list(versions.KNOWN_RULES),
                                                                         "active": k.rules_active()}))
            if path == "/api/update/apk":
                p = k.updates.apk_path
                if not p or not os.path.exists(p):
                    return self._json({"error": "no verified update downloaded"}, 404)
                b = open(p, "rb").read()
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.android.package-archive")
                self.send_header("Content-Length", str(len(b)))
                self._proof(200, b)
                self.end_headers()
                self.wfile.write(b)
                return
            if path == "/api/address":
                return self._json(k.my_code())
            if path == "/api/address_book":
                return self._json(k.address_book())
            if path == "/api/names/aliases":
                return self._json(k.names.aliases())
            if path == "/api/names/fees":
                return self._json(k.names.fee_log())
            if path == "/api/names":
                return self._json(k.names_info())
            if path == "/api/identity":   # my short address three-words.id.byte and what it shows (docs/IDENTITY.md)
                return self._json(k.identity_status())
            if path == "/api/place":   # my place in the round reward + the challenge for the phone's keystore (mesh/attest.py)
                return self._json(k.place_state())
            if path == "/api/place/sign":   # the beacon texts the phone's chip key signs this round (mesh/rounds.py, audit K3)
                return self._json(k.place_sign_texts())
            if path == "/api/own":
                return self._json(k.own_status())
            if path == "/api/contacts":
                return self._json(k.contacts_status())
            if path == "/api/chat":
                return self._json(k.chat_list())
            if path == "/api/profile":
                return self._json(k.contact_book.my_profile())
            if path == "/api/seller":   # seller mode: my switch, my rating, my payment requests (mesh/seller.py, docs/SELLER.md)
                return self._json(k.seller_state())
            if path == "/api/wifi/scan":
                return self._json(k.hotspot.wifi_scan())
            if path == "/api/hotspot":
                return self._json(k.hotspot.state())
            if path == "/api/whole_device":
                return self._json(k.whole.state())
            if path == "/api/nearby":
                return self._json(k.nearby.state())
            if path == "/api/bluetooth":   # classic Bluetooth way: own address, known devices, one line for the app
                rf = getattr(k.nearby, "rfcomm", None)
                return self._json(rf.state() if rf else {"running": False, "line": "not started", "line_state": "off"})
            if path == "/api/sms":
                return self._json(k.sms_state())
            if path == "/api/sms/out":
                return self._json({"frames": k.sms_take()})
            if path == "/api/stick":
                return self._json(k.stick.state())
            if path == "/api/measurements":
                return self._json(k.measurements)
            if path == "/api/explorer":
                return self._json(k.explorer.view())
            self._json({"error": "unknown"}, 404)

        def do_POST(self):
            self._nonce = None
            try:
                n = int(self.headers.get("Content-Length", 0))
            except ValueError:
                n = -1
            path = self.path.split("?")[0]
            unauth = path == "/api/apps/pair" or (self.headers.get("X-Byte-Auth") is None and self.headers.get("X-Byte-Token") is None)
            if not unauth and self.headers.get("X-Byte-Auth") is None and not chk.token_ok(self.headers.get("X-Byte-Token")):
                unauth = True   # a token header that is wrong (security audit 6373: any value opened the 64 MiB body before the check)
            if n < 0 or n > (self.BODY_MAX_UNAUTH if unauth else self.BODY_MAX):
                self.close_connection = True   # the rest of the body is not read
                return self._json({"error": "body too large"}, 413)
            raw = self.rfile.read(n) if n else b""
            if path == "/api/apps/pair":   # core API, the one call without a token: an app asks to be paired, or
                if not self.origin_ok(self.headers.get("Origin")):
                    return self._json({"error": "pairing is asked by a program on this device, not by a web page"}, 403)
                try:                       # collects its token with the secret of its request (mesh/apps.py)
                    d = json.loads(raw or b"{}")
                    if not isinstance(d, dict):
                        return self._json({"error": "body: a JSON object"}, 400)
                    if d.get("id"):
                        return self._json(k.apps.collect(str(d["id"]), d.get("secret")))
                    r = k.apps.pair_request(d.get("name"), d.get("rights"), d.get("secret"))
                    k.event("apps", f"App «{r['name']}» asks to be paired: approve or decline it under Apps")
                    return self._json(r)
                except ValueError as e:
                    return self._json({"error": api_error_text(e)}, 400)
            if not self._ok(raw):
                return self._json({"error": "Token missing"}, 403)
            if self._denied(path):
                return
            try:
                d = json.loads(raw or b"{}")
                if not isinstance(d, dict):
                    raise ValueError("a JSON object")
            except ValueError as e:   # not JSON, or a list/number: 400 instead of a traceback (task dc24)
                return self._json({"error": "body: " + str(e)}, 400)
            try:
                if path.startswith("/api/apps/"):   # owner: approve / decline / revoke / rights of a paired app
                    try:
                        if path == "/api/apps/approve":
                            return self._json(k.apps.approve(str(d.get("id")), d.get("rights")))
                        if path == "/api/apps/decline":
                            return self._json(k.apps.decline(str(d.get("id"))))
                        if path == "/api/apps/revoke":
                            return self._json(k.apps.revoke(str(d.get("id"))))
                        if path == "/api/apps/rights":
                            return self._json(k.apps.set_rights(str(d.get("id")), d.get("rights")))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/send":   # core API: a message of an own kind to another device's app
                    try:
                        return self._json(k.send_app_message(str(d["to"]), d.get("kind"), d.get("body"), d.get("relays"), self._app))
                    except (ValueError, KeyError) as e:
                        return self._json({"error": api_error_text(e)}, 400)
                reserved = False
                if path == "/api/pay" and self._app:   # a foreign app pays only within its granted limits
                    ref = str(d.get("ref") or "")[:64]
                    with k._pay_lock:   # a repeat of a payment made before moves no money: no budget for it
                        repeat = bool(ref) and any(x.get("ref") == ref for x in k.pay_out.values())
                    if not repeat:
                        ok, why = k.apps.reserve(self._app, int(d.get("amount", 0)))   # check and book in one step
                        if not ok:
                            return self._json({"error": why, "app": self._app}, 403)
                        reserved = True
                if path.startswith("/api/live"):
                    try:
                        return self._json(k.live.api("POST", path, d))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path.startswith("/api/profile_fields"):
                    try:
                        return self._json(k.pfields.api("POST", path, d))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path.startswith("/api/visitpay"):
                    try:
                        return self._json(k.visitpay.api("POST", path, d))
                    except (ValueError, KeyError, TypeError) as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path.startswith("/api/files"):
                    try:
                        return self._json(k.files.api("POST", path, d))
                    except (ValueError, KeyError) as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path.startswith("/api/programs"):
                    try:
                        return self._json(k.programs.api("POST", path, d))
                    except (programsmod.ProgramError, programsmod.sandbox.SandboxError) as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path.startswith("/api/shares"):
                    try:
                        return self._json(k.shares.api("POST", path, d))
                    except (sharesmod.ShareError, KeyError) as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path in ("/api/search", "/api/find"):
                    return self._json(k.finder.find(str(d.get("q", "")), str(d.get("kind", "all")), min(int(d.get("n", 20)), 50),
                                                    max(0, int(d.get("offset", 0))), float(d.get("wait", 1.0))))
                if path == "/api/account/restore":   # {words, confirm?}: preview, or replace the account key and restart (mesh/words.py)
                    return self._json(wordsmod.restore(k, d))
                if path == "/api/explorer":                # POST, the desktop shell passes no query string
                    return self._json(k.explorer.view(d))
                if path == "/api/hotspot":
                    try:
                        if "captive_foreign" in d:   # the portal on the owner's own hotspot, e.g. the Windows Mobile Hotspot (docs/WELCOME.md)
                            s = k.hotspot.set_captive_foreign(bool(d["captive_foreign"]))
                            if not any(x in d for x in ("ssid", "share", "enabled")):
                                return self._json(s)
                        if "pw_form" in d and not any(x in d for x in ("ssid", "share", "enabled")):   # an app up to 0.190: the name forms are gone (0.191, docs/HOTSPOT.md)
                            return self._json({"error": "The hotspot name has one form now: BYTE, the device's @name and the password 12345678."}, 400)
                        if d.get("ssid"):   # the owner's name for the own hotspot, always "BYTE-..." (reopens a running one)
                            s = k.hotspot.set_name(d["ssid"])
                            if "share" not in d:
                                return self._json(s)
                        if "share" in d:   # the own hotspot switch (open it now / keep it closed / null = automatic)
                            return self._json(k.hotspot.set_share(d["share"]))
                        return self._json(k.hotspot.set_enabled(bool(d.get("enabled"))))
                    except hotspot.Locked as e:   # locked by the owner (hotspot.json "lock"): the state + the reason
                        return self._json(dict(k.hotspot.state(), error=str(e)), 409)
                    except ValueError as e:       # a name or name form no BYTE device would read
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/whole_device":   # {"use"}, {"mode": app|whole|auto}, {"confirm"}, {"helper"} (docs/WHOLE-DEVICE.md)
                    try:
                        if d.get("confirm"):
                            return self._json(k.whole.confirm())
                        if isinstance(d.get("helper"), dict) and hasattr(k.whole.helper, "report"):   # Android app
                            k.whole.helper.report(d["helper"])
                            return self._json(k.whole.state())
                        if "use" in d or "mode" in d:
                            return self._json(k.whole.set_pref(d.get("use"), d.get("mode")))
                        return self._json(k.whole.set(bool(d.get("on"))))
                    except whole_device.StreamError as e:
                        return self._json(dict(k.whole.state(), error=str(e)), 409)
                if path == "/api/hotspot/search":
                    return self._json(k.hotspot.search())
                if path == "/api/hotspot/offer":   # an offer to join, or (own) the app's own hotspot on this device (docs/HOTSPOT.md)
                    return self._json(k.hotspot.offer(d.get("ssid"), d.get("passphrase"), d.get("from"), own=bool(d.get("own")),
                                                      addr=d.get("addr"), open_=bool(d.get("open")), captive=bool(d.get("captive")),
                                                      closed=bool(d.get("closed"))))
                if path == "/api/suggest":
                    return self._json({"suggestions": k.finder.suggest(str(d.get("q", "")))})
                if path == "/api/search/query":   # a search at the selected search, over BYTE and paid (owner 15.12. 16:56)
                    try:
                        return self._json(k.engines.find(str(d.get("q", "")), str(d.get("kind", "all")), min(int(d.get("n", 20)), 50),
                                                         max(0, int(d.get("offset", 0))), d.get("engine"), d.get("relays")))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/search/engines":   # {add} | {remove} | {select} | {reset}: choose, never type
                    try:
                        return self._json(k.engines.change(d))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/search/submit":   # {site, engine?, quote?}: pay 1 BYTE per byte of the site, it is read now
                    try:
                        if d.get("quote"):
                            return self._json(k.engines.quote(d.get("site"), d.get("engine")))
                        return self._json(k.engines.submit(d.get("site"), d.get("engine")))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/search/service":   # {on, title?}: run a search on this device (its own account pays nothing extra)
                    sv = dict(k.cfg.get("search_service") or {})
                    if "on" in d:
                        sv["on"] = bool(d["on"])
                    if d.get("title"):
                        sv["title"] = str(d["title"])[:40]
                    k.cfg["search_service"] = sv
                    k.save_cfg()
                    if sv.get("on"):
                        k.crawler.wake()
                    return self._json(k.search_service.state())
                if path == "/api/search/network":
                    return self._json(k.search_network(d))
                if path == "/api/search/crawl":   # BYTE Search crawler: read every known site now (mesh/crawler.py)
                    return self._json(k.crawler.run_once())
                if path == "/api/search/domains":
                    return self._json({"domains": k.finder.search.directory(min(int(d.get("n", 200)), 1000)), "indexed": len(k.finder.search.index)})
                if path == "/api/search/ranks":
                    return self._json({"ok": k.finder.search.add_ranks(d)})
                if path == "/api/privacy":
                    k.settings({"privacy": d})
                    return self._json(k.privacy_state())
                if path == "/api/routes":
                    return self._json(k.routes_for(d["area"], d["target"], int(d.get("bytes", 3000)), d.get("relays")))
                if path == "/api/site/quote":   # {"id"}: what a visit of this site costs before it is loaded (the app's question; task 37d2)
                    return self._json(k.site_quote(d["id"], d.get("relays")))
                if path == "/api/site/file":    # {"id", "path", "node"?}: one file of another device's site over the paid way
                    try:
                        return self._json(k.site_fetch(d["id"], d.get("path", ""), d.get("node"), d.get("relays")))
                    except NoRoute as e:
                        return self._json({"error": api_error_text(e), "privacy": e.privacy}, 400)
                if path == "/api/browser":
                    try:
                        return self._json(k.browse(d["target"], d.get("address", ""), d.get("form", "auto"), d.get("hops"), d.get("relays")))
                    except NoRoute as e:   # with the privacy info: the app asks «Use N relays now» (0.111)
                        return self._json({"error": api_error_text(e), "privacy": e.privacy}, 400)
                if path == "/api/pay_check":   # is my offline payment secure at the recipient now? (owner 14.12. 18:14)
                    return self._json(k.pay_check(d.get("id")))
                if path == "/api/place":   # {"chain": [base64 DER, leaf first]} from the phone's keystore (mesh/attest.py)
                    try:
                        return self._json(k.place_set(d.get("chain"), d.get("kind"), d.get("chip_sig")))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/place/sign":   # {"sigs": [{"id", "sig"}]}: the chip's signatures over the beacon texts
                    return self._json(k.place_signed(d.get("sigs")))
                if path == "/api/stake":   # {"amount": units} locks one more lot, {"unlock": true, "lot": id} starts its 21-day
                    # unlock (without `lot`: every active lot), {"collect": true} drops the free lots (mesh/notary.py, task b17c)
                    if d.get("collect"):
                        return self._json(k.stake_collect())
                    return self._json(k.stake_unlock(d.get("lot")) if d.get("unlock") else k.stake_set(int(d["amount"])))
                if path == "/api/pay/quote":   # {"to"[, "relays"]}: the highest fee per number of relays before the send (1.1.2027)
                    to = k.nick_device(d["to"]) if str(d["to"]).startswith(names.NICK) else d["to"]
                    amt = d.get("amount")
                    try:
                        amt = int(amt) if amt is not None else None
                    except (TypeError, ValueError):
                        amt = None
                    return self._json(k.pay_quote(to, d.get("relays"), amt))
                if path == "/api/pay":   # "to": a device id, or «@hanspeter» (the online device behind the handle)
                    try:
                        to = k.nick_device(d["to"]) if str(d["to"]).startswith(names.NICK) else d["to"]
                        out = k.pay(to, int(d["amount"]), bool(d.get("gift")), d.get("hops"), d.get("relays"),
                                    d.get("note"), d.get("ref"), d.get("request"), d.get("max_fee"))
                    except Exception:
                        if reserved:   # nothing went out: the app's budget gets the amount back
                            k.apps.release(self._app, int(d.get("amount", 0)))
                        raise
                    st = out.get("stat") or {}
                    if reserved and (st.get("repeat") or st.get("state") == "failed"):   # no money moved this time
                        k.apps.release(self._app, int(d.get("amount", 0)))
                    return self._json(out)
                if path == "/api/resolve":
                    return self._json(k.resolve(d.get("text", "")))
                if path == "/api/suggestions":
                    return self._json(address.suggestions(d.get("text", "")))
                if path == "/api/contact":
                    return self._json(k.save_contact(d))
                if path == "/api/contact_delete":
                    k.contacts.delete(d["id"])
                    return self._json(k.address_book())
                if path == "/api/demo":
                    k.ui_command = dict(d, seq=time.time())
                    return self._json({"ok": True})
                if path == "/api/stick":
                    return self._json(k.stick.set_on(bool(d.get("on"))))
                if path in ("/api/offline/pack", "/api/offline/unpack"):   # BYTE files (mesh/offline.py), owner only
                    try:
                        if path == "/api/offline/pack":
                            return self._json(k.offline.pack(d.get("kind"), d.get("to"), d.get("text"), d.get("amount"), d.get("note"),
                                                                    bool(d.get("gift"))))
                        return self._json(k.offline.unpack(d.get("data")))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/stick/sync":
                    return self._json(k.stick.sync())
                if path == "/api/stick/send":
                    try:
                        return self._json(k.stick.send(d["to"], str(d["text"])))
                    except ValueError as e:
                        return self._json({"state": "refused", "note": str(e)}, 400)
                if path == "/api/chat":
                    try:
                        return self._json(k.send_chat(d["to"], str(d["text"]), d.get("mid"), d.get("relays")))
                    except ValueError as e:
                        return self._json({"state": "failed", "note": str(e)}, 400)
                if path == "/api/chat/read":
                    return self._json(k.chat_read(str(d["peer"])))
                if path == "/api/chat/continue":   # «Continue with X relays» for a waiting message (owner 14.12. 18:19)
                    try:
                        return self._json(k.chat_continue(str(d["mid"]), d.get("relays")))
                    except ValueError as e:
                        return self._json({"state": "failed", "note": str(e)}, 400)
                if path.startswith("/api/call"):
                    return self._json(k.calls.api("POST", path, d))
                if path.startswith("/api/phone"):
                    try:
                        return self._json(k.phone.api("POST", path, d))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/map/share":
                    return self._json(k.map_share(d.get("cell")))
                if path == "/api/update/check":
                    return self._json(dict(k.update_check(), blocked=k.update_blocked))
                if path in ("/api/update/follow", "/api/update/nobody", "/api/update/keep", "/api/update/choose",
                            "/api/update/install", "/api/update/skip", "/api/update/auto", "/api/update/gift", "/api/update/rebuild",
                            "/api/update/github", "/api/update/beta"):   # 0.172: both were missing here since 0.168 (the app's switch got 404)
                    try:
                        return self._json(dict(k.update_api(path, d), blocked=k.update_blocked))
                    except ValueError as e:
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/sms/in":
                    return self._json(k.sms_receive(str(d["frame"])))
                if path == "/api/sms/send":
                    return self._json(k.sms_send(str(d["to"]), str(d["text"])))
                if path == "/api/sms/number":
                    k.sms.book.set_number(str(d["to"]), str(d["number"]))
                    return self._json(k.sms_state())
                if path == "/api/sms/confirm":
                    k.sms.book.confirm_cost()
                    return self._json(k.sms_state())
                if path == "/api/settings":
                    try:
                        return self._json(k.settings(d))
                    except ValueError as e:   # e.g. an unknown phone_home
                        return self._json({"error": api_error_text(e)}, 400)
                if path == "/api/exit":   # "Share my internet": {"on": bool, "markup"/"free" optional (old: "price")}
                    return self._json(k.set_exit(bool(d.get("on")), d.get("price"), d.get("markup"), d.get("free"), d.get("markup_bp")))
                if path == "/api/wifi/join":   # only on the user's tap: {"ssid", "passphrase"?} -> {"ok", "error"?}
                    return self._json(k.hotspot.wifi_join(d.get("ssid"), d.get("passphrase")))
                if path == "/api/names/check":
                    return self._json(k.names_check(d.get("name", ""), int(d.get("years", 1))))
                if path == "/api/names/resolve":
                    return self._json(k.names_resolve(d.get("text", "")))
                if path == "/api/names/claim":
                    return self._json(k.names_claim(d["name"], d.get("years", 1), d.get("entries")))
                if path == "/api/names/renew":
                    return self._json(k.names_renew(d["name"], d.get("years", 1)))
                if path == "/api/names/set":
                    return self._json(k.names_set(d["name"], d["entries"]))
                if path == "/api/names/main":   # {"name": "@word"}: contacts and my profile show this one
                    return self._json(k.names_main(d["name"]))
                if path == "/api/names/site":   # {"name": "word" | "@word", "value": publish id | null, "kind"?}: site at word.byte
                    return self._json(k.names_site(d["name"], d.get("kind", "content"), d.get("value")))
                if path == "/api/names/transfer":
                    return self._json(k.names_transfer(d["name"], d["to"]))
                if path == "/api/names/mount":   # {"name", "key": "<folder>" | "app/<prog>" | "live/<channel>", "kind", "value" | null}
                    return self._json(k.names_mount(d["name"], d.get("key", ""), d.get("kind", "content"), d.get("value")))
                if path == "/api/identity/mount":   # the same under my short address (no bought name needed)
                    return self._json(k.identity_mount(d.get("key", ""), d.get("kind", "content"), d.get("value")))
                if path == "/api/names/search":   # people by handle: {"text": "Hans-Peter"} -> hits with devices and contact state
                    return self._json(k.nick_search(d.get("text", "")))
                if path == "/api/nearby/on":
                    return self._json(k.nearby.set_on(bool(d.get("on"))))
                if path == "/api/nearby/scan":
                    k.nearby.wake.set()
                    return self._json(k.nearby.state())
                if path == "/api/nearby/ways":
                    return self._json(k.nearby.set_allowed(d.get("allowed", []), d.get("limit_mb")))
                if path == "/api/nearby/background":
                    return self._json(k.nearby.set_background(d.get("on")))
                if path == "/api/power":   # the app's battery saver (task 5194): {"saver": bool, "charging": bool?, "level": 0-100?}
                    return self._json(k.set_power(d))
                if path == "/api/nearby/link":
                    return self._json(k.nearby.link(d["key"], bool(d.get("on"))))
                if path == "/api/bluetooth/peer":   # add a BYTE device by its Bluetooth address (first meeting without any other way)
                    rf = getattr(k.nearby, "rfcomm", None)
                    if rf is None or not rf.learn(d.get("address"), "", d.get("name", ""), "owner"):
                        return self._json({"error": "not a Bluetooth address"}, 400)
                    return self._json(rf.state())
                if path == "/api/nearby/report":
                    return self._json(k.nearby.report(d["way"], d.get("present", True), d.get("state"), d.get("found")))
                if path == "/api/contacts/request":
                    return self._json(k.contacts_request(d.get("text"), d.get("id"), d.get("pay")))
                if path == "/api/contacts/retry":     # «Try again» / «Send with X relays» on my waiting request
                    return self._json(k.contacts_retry(d["id"], d.get("relays")))
                if path == "/api/contacts/price":
                    return self._json(k.contacts_price(d.get("text"), d.get("id")))
                if path == "/api/contacts/visible":
                    return self._json(k.set_visible(d.get("minutes", 0)))
                if path == "/api/contacts/invite":
                    return self._json(k.contacts_invite(bool(d.get("qr", True)), link=bool(d.get("link"))))
                if path in ("/api/contacts/accept", "/api/contacts/decline", "/api/contacts/block", "/api/contacts/unblock",
                            "/api/contacts/remove"):
                    return self._json(k.contacts_action(path.rsplit("/", 1)[1], d["id"]))
                if path == "/api/profile":
                    return self._json(k.set_profile(d))
                if path == "/api/seller":   # {"on": bool}: the seller switch (My profile)
                    return self._json(k.seller_set(bool(d.get("on"))))
                if path == "/api/seller/request":   # {"amount": units digits | "", "item"}: a signed payment request + its QR text
                    return self._json(k.seller_request(d.get("amount"), d.get("item")))
                if path == "/api/seller/preview":   # {"text": QR text / link / @name}: what the buyer is about to pay, nothing paid
                    return self._json(k.seller_preview(str(d.get("text", "")), float(d.get("wait", 2.0))))
                if path == "/api/seller/lookup":    # {"account"} | {"name"}: a seller's rating for a profile
                    return self._json(k.seller_lookup(d.get("account"), d.get("name")))
                if path == "/api/seller/rate":      # {"rid", "stars", "text"}: rate the seller of one of my payments
                    return self._json(k.seller_rate(d.get("rid"), d.get("stars"), d.get("text", "")))
                if path == "/api/own/ask":
                    return self._json(k.own_ask(d["to"]))
                if path == "/api/own/invite":
                    return self._json(k.own_invite(bool(d.get("qr", True))))
                if path == "/api/own/preview":   # who gets this device, without joining (audit 6373 D5, task 3812)
                    return self._json(k.own_preview(d.get("text", "")))
                if path == "/api/own/join":
                    return self._json(k.own_join(d.get("text", "")))
                if path == "/api/own/accept":
                    return self._json(k.own_accept(d["id"]))
                if path == "/api/own/decline":
                    k.own.decline(d["id"])
                    return self._json(k.own_status())
                if path == "/api/own/remove":
                    return self._json(k.own_remove(d["id"]))
                if path == "/api/own/leave":
                    return self._json(k.own_leave())
                if path == "/api/wallet/balance":
                    return self._json(k.wallet_info(d.get("address")))
                if path == "/api/wallet/submit":
                    return self._json(k.wallet_submit(d.get("receipt")))
                if path == "/api/genesis":
                    k.set_genesis(d)
                    return self._json({"ok": True, "balance": k.ledger.balance()})
                if path == "/api/resync":   # the owner starts the ledger over from the network's certificates (task 4357)
                    return self._json(dict(k.resync("the owner asked for it"), state=k.resync_state()))
            except Exception as e:   # noqa: BLE001
                if not isinstance(e, (KeyError, ValueError)):   # a fault of the node, not of the request: the log keeps it
                    k.event("error", f"api {path}: {type(e).__name__}: {e}")
                    traceback.print_exc()
                return self._json({"error": api_error_text(e)}, 400)
            self._json({"error": "unknown"}, 404)

    s = AppServer(("127.0.0.1", int(k.cfg.get("app_port", 8480))), H)
    s.daemon_threads = True
    return s


DEFAULT_LISTEN = {"host": "0.0.0.0", "port": 8481, "kind": "wifi"}   # the neighbour listener every real node has


def ensure_listen(cfg: dict) -> bool:
    """A real node process whose config has NO `listen` key gets the neighbour listener (DEFAULT_LISTEN). True when it was
    added. An explicit list (also `[]`) is the owner's choice and stays. Found 25.12.2026 (task 2e51): the desktop shell
    never wrote `listen` (node_run.rs new_config), so the PC node neither accepted neighbours on 8481 nor sent a nearby
    beacon (nearby._beacon needs the port) for weeks; the laptop on the PC's own hotspot reached it only over the p2p
    internet path, which dropped every few minutes («no sign of life») and took up to 14 min to come back after a restart.
    Tests build their Node(cfg) directly and are not touched: only main() calls this."""
    if "listen" in cfg:
        return False
    cfg["listen"] = [dict(DEFAULT_LISTEN)]
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--core-only", action="store_true", help="answer the core API only (byte-core without the service API), same as config core_only")
    a = ap.parse_args()
    try:   # one process per data directory (task a316: a hung node plus a watchdog gave 45 nodes with one identity)
        with open(a.config, encoding="utf-8") as f:
            ddir = json.load(f).get("data_dir")
    except (OSError, ValueError, AttributeError):
        ddir = None
    held = single.hold(ddir) if isinstance(ddir, str) and ddir else None
    if isinstance(ddir, str) and ddir and held is None:
        print(f"BYTE node: {ddir} is already used by another node process (PID {single.holder(ddir) or '?'}), not starting a second one",
              file=sys.stderr)
        sys.exit(3)
    k = Node(a.config)
    k._single = held   # the lock lives as long as the process
    if a.core_only:
        k.core_only = True
    if ensure_listen(k.cfg):   # a desktop config without `listen`: the node listens for neighbours like every phone (task 2e51)
        k.save_config()
        k.event("listen", f"no neighbour listener in the config: {DEFAULT_LISTEN['host']}:{DEFAULT_LISTEN['port']} added")
    k.start()
    k.offline.start()   # carried BYTE files go on when their device is in reach
    k.stick.start_watch()   # a plugged-in USB stick is synced once (real node process only, like the hotspot)
    k.hotspot.start()   # only in a real node process: tests that start nodes never touch the Wi-Fi
    s = app_server(k)
    k.event("start", f"Node {k.name} is running, app on 127.0.0.1:{s.server_address[1]}")
    try:
        s.serve_forever()
    except KeyboardInterrupt:
        pass
    k.save_ledger()
    k.updates.flush()   # a coalesced update.json write (task 3812) is not lost on a clean stop
    sys.exit(0)


if __name__ == "__main__":
    main()
