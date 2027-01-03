"""Fuzzing of every parser that takes bytes from the network (release checklist R10).

Each test drives one parser with a seeded generator (tests/fuzz/gen.py): random blobs, mutations of a valid message and
structure-aware mutations of valid JSON. The contract per parser is a small set of allowed exceptions (what the calling
code catches) or «never raises»; anything else, a hang (a case over TIME_MAX seconds) or a memory peak over MEM_MAX is a
failure and prints the seed and the case number for replay. Covered: wire frames (mesh/link.py pack/unpack, Link.receive
with a fake socket, the handshake as responder and as initiator against a stranger), the compact codebook of slow ways,
gossip (receipts, certificates, stake statements, checkpoints into a Ledger), release manifests, name forms, SMS frames
and seals, stick messages, audio-call frames, TPM structures, meeting-point datagrams and attestation chains.

    python -I -X utf8 -m unittest discover -s tests -t . -p test_fuzz_parsers.py
    BYTE_FUZZ_ITER=2000 BYTE_FUZZ_SEED=7 python -I -X utf8 -m unittest discover -s tests -t . -p test_fuzz_parsers.py
    python -I -X utf8 tests/test_fuzz_parsers.py --iter 500 --seed 3      # the same, as a command
"""
import json
import os
import struct
import sys
import threading
import time
import tracemalloc
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import attest, codebook, link, meet, names, notary, reward, sms, sneakernet, tpmproof, update  # noqa: E402
from mesh.balance import Ledger, Rejected, sign_receipt  # noqa: E402
from mesh.crypto import CryptoError, Sealer, SigningKey, canonical, sym_encrypt  # noqa: E402
from mesh.phone import frames  # noqa: E402
from tests.fuzz.gen import Fuzzer  # noqa: E402
from tests.test_notary import certify, setup  # noqa: E402
from tests.test_tpm_purse import FakeTpm  # noqa: E402

ITER = int(os.environ.get("BYTE_FUZZ_ITER", "300"))
SEED = int(os.environ.get("BYTE_FUZZ_SEED", "20261229"))
TIME_MAX = 3.0                 # seconds one case may take (a parser that loops or inflates without a bound)
MEM_MAX = 64 * 1024 * 1024     # bytes a case may allocate at its peak (tracemalloc)

# X25519 points of small order: a shared secret of all zeros, which the library refuses with ValueError
SMALL_ORDER = [bytes(32), b"\x01" + bytes(31),
               bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
               bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
               b"\xff" * 32, bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]


class Fake:
    """A plain object with attributes (the `me` of a handshake, a peer profile)."""

    def __init__(self, **kw):
        self.__dict__.update(kw)


class FakeSock:
    """A socket that hands out a fixed byte string and swallows what is sent; at its end it closes the connection."""

    def __init__(self, data: bytes):
        self.data, self.i, self.sent = data, 0, []

    def recv(self, n):
        if self.i >= len(self.data):
            return b""
        b = self.data[self.i:self.i + n]
        self.i += len(b)
        return b

    def sendall(self, b):
        self.sent.append(bytes(b))

    def settimeout(self, t):
        pass

    def setsockopt(self, *a):
        pass

    def shutdown(self, how=None):
        pass

    def close(self):
        pass


def me_node(name="fuzz"):
    k, s = SigningKey(), Sealer()
    sb = {"id": k.id, "x": s.pub, "name": name}
    sb["sig"] = k.sign(b"BYTE-profile|" + canonical({x: sb[x] for x in ("id", "x", "name")}))
    return Fake(signing_key=k, sealer=s, public_name=name, profile=lambda: sb,
                profile_valid=lambda p: link.verify(p["id"], b"BYTE-profile|" + canonical({x: p[x] for x in ("id", "x", "name")}), p["sig"]))


class FuzzCase(unittest.TestCase):
    """The driver: `drive` runs ITER cases of `make` through `call`, checks the exception contract, time and memory."""

    def drive(self, name, make, call, allowed=(), check=None):
        f = Fuzzer(SEED ^ zlib.crc32(name.encode()))
        tracemalloc.start()
        try:
            for i in range(ITER):
                x = make(f, i)
                tracemalloc.reset_peak()
                t0 = time.perf_counter()
                try:
                    out = call(x)
                except allowed:
                    out = None
                except Exception as e:   # noqa: BLE001
                    self.fail(f"{name}: case {i} (seed {SEED}) raised {type(e).__name__}: {str(e)[:120]} on {self.show(x)}")
                dt = time.perf_counter() - t0
                _, peak = tracemalloc.get_traced_memory()
                self.assertLess(dt, TIME_MAX, f"{name}: case {i} (seed {SEED}) took {dt:.1f} s on {self.show(x)}")
                self.assertLess(peak, MEM_MAX, f"{name}: case {i} (seed {SEED}) allocated {peak >> 20} MiB on {self.show(x)}")
                if check is not None and out is not None:
                    check(x, out, i)
        finally:
            tracemalloc.stop()

    @staticmethod
    def show(x):
        if isinstance(x, (bytes, bytearray)):
            return f"{len(x)} bytes {bytes(x[:48]).hex()}{'…' if len(x) > 48 else ''}"
        try:
            s = repr(x)
        except RecursionError:
            return f"<deeply nested {type(x).__name__}>"
        return s[:160] + ("…" if len(s) > 160 else "")


# ---------- wire frames (mesh/link.py) ----------
class WireFrames(FuzzCase):
    HEADERS = [{"type": "ping", "t": 1.5, "nr": "hb"}, {"type": "offer", "offer": {"id": "a" * 64, "name": "x", "ways": []}},
               {"type": "list", "entries": [], "head": "0" * 64}, {"type": "page", "id": "f" * 64, "raw": True}]

    def test_unpack_raises_value_error_only_and_returns_a_dict(self):
        def make(f, i):
            seed = link.pack(f.r.choice(self.HEADERS), f.blob(f.r.choice([0, 1, 100])))
            return f.blob() if i % 3 == 0 else f.mutate_bytes(seed)

        def check(x, out, i):
            self.assertIsInstance(out, tuple)
            self.assertIsInstance(out[0], dict, f"unpack returned a header that is no dict: {type(out[0])}")
            self.assertIsInstance(out[1], bytes)
        self.drive("link.unpack", make, link.unpack, (ValueError,), check)

    def test_pack_unpack_round_trip(self):
        f = Fuzzer(SEED)
        for _ in range(ITER):
            h = {"type": f.text(5), "v": f.value()}
            try:
                json.dumps(h)
            except (ValueError, RecursionError):
                continue   # NaN or a structure too deep cannot leave the sender either
            raw = f.blob(f.r.choice([0, 1, 1000]))
            h2, raw2 = link.unpack(link.pack(h, raw))
            self.assertEqual(json.loads(json.dumps(h)), h2)
            self.assertEqual(raw, raw2)

    def test_receive_from_a_neighbour_raises_crypto_or_connection_error_only(self):
        k_in, k_out = os.urandom(32), os.urandom(32)
        peer = {"id": "b" * 64, "name": "peer"}

        def frame(n, clear):
            body = n.to_bytes(8, "big") + sym_encrypt(k_in, n, clear, b"BYTE-link")
            return struct.pack(">I", len(body)) + body

        def make(f, i):
            kind = i % 5
            if kind == 0:
                return ("wifi", f.blob())                                           # a stranger's bytes on the wire
            if kind == 1:
                return ("wifi", f.mutate_bytes(frame(1, link.pack(f.r.choice(WireFrames.HEADERS)))))   # a damaged frame
            if kind == 2:                                                            # a neighbour sends malformed clear text
                return ("wifi", frame(1, f.mutate_bytes(link.pack(f.r.choice(WireFrames.HEADERS)))))
            if kind == 3:                                                            # the same on a slow way (codebook)
                return ("call", frame(1, f.mutate_bytes(codebook.pack(f.r.choice(WireFrames.HEADERS)))))
            return ("wifi", frame(0, link.pack({"type": "ping"})))                   # replay: counter not above the last

        def call(x):
            kind, data = x
            l = link.Link(FakeSock(data), kind, peer, k_out, k_in, "fuzz")
            l.receive()
            return l

        self.drive("Link.receive", make, call, (CryptoError, ConnectionError))

    def test_receive_valid_frames_in_both_encodings(self):
        k = os.urandom(32)
        for kind, packer in (("wifi", link.pack), ("call", codebook.pack)):
            data = b""
            for n, h in enumerate(self.HEADERS, 1):
                body = n.to_bytes(8, "big") + sym_encrypt(k, n, packer(h, b"raw"), b"BYTE-link")
                data += struct.pack(">I", len(body)) + body
            l = link.Link(FakeSock(data), kind, {"id": "b" * 64, "name": "p"}, k, k, "ok")
            for h in self.HEADERS:
                got, raw = l.receive()
                self.assertEqual(got, json.loads(json.dumps(h)))
                self.assertEqual(raw, b"raw")


# ---------- the handshake against a stranger ----------
class Handshake(FuzzCase):
    def test_responder_against_a_stranger(self):
        me = me_node()
        join = os.urandom(32)

        def make(f, i):
            kind = i % 4
            if kind == 0:
                return f.blob()
            good = struct.pack(">I", 37) + b"BYTE1" + os.urandom(32)
            if kind == 1:
                return f.mutate_bytes(good)
            if kind == 2:   # a correct first frame, then junk as the encrypted hello
                junk = f.blob(f.r.choice([0, 4, 16, 64, 300]))
                return good + struct.pack(">I", len(junk)) + junk
            return struct.pack(">I", 37) + b"BYTE1" + f.r.choice(SMALL_ORDER) + struct.pack(">I", 64) + os.urandom(64)

        def call(data):
            return link.handshake(FakeSock(data), me, join, False, "wifi", "fuzz")

        self.drive("handshake.responder", make, call, (CryptoError, ConnectionError))

    def test_initiator_against_a_stranger(self):
        me = me_node()
        join = os.urandom(32)

        def make(f, i):
            kind = i % 3
            if kind == 0:
                return f.blob()
            if kind == 1:
                n = f.r.choice([0, 1, 31, 32, 33, 36, 37, 64, 100, 4096])
                return struct.pack(">I", n) + f.blob(n)
            n = f.r.choice([32, 64, 100])
            return struct.pack(">I", n) + f.r.choice(SMALL_ORDER) + os.urandom(n - 32)

        def call(data):
            return link.handshake(FakeSock(data), me, join, True, "wifi", "fuzz")

        self.drive("handshake.initiator", make, call, (CryptoError, ConnectionError))

    def test_wrong_join_key_and_tampered_hello_are_refused_and_the_right_key_connects(self):
        """Two real sockets: the initiator with another join key gets refused; with the same key both sides hold a Link."""
        import socket
        a, b = socket.socketpair()
        me_a, me_b = me_node("a"), me_node("b")
        out = {}

        def side(sock, me, join, initiator, key):
            try:
                out[key] = link.handshake(sock, me, join, initiator, "wifi", key)
            except Exception as e:   # noqa: BLE001
                out[key] = e
        for same in (False, True):
            a, b = socket.socketpair()
            ja, jb = (b"J" * 32, b"J" * 32) if same else (b"J" * 32, b"K" * 32)
            ta = threading.Thread(target=side, args=(a, me_a, ja, True, "a"))
            tb = threading.Thread(target=side, args=(b, me_b, jb, False, "b"))
            ta.start(), tb.start(), ta.join(10)
            if not isinstance(out.get("a"), link.Link):
                a.close()   # as the node does after a refused handshake: the responder sees the end of the connection
            tb.join(10)
            if same:
                self.assertIsInstance(out["a"], link.Link, out["a"])
                self.assertIsInstance(out["b"], link.Link, out["b"])
                self.assertEqual(out["a"].id, me_b.signing_key.id)
            else:
                self.assertIsInstance(out["a"], CryptoError, out["a"])
                self.assertIsInstance(out["b"], (CryptoError, ConnectionError, OSError), out["b"])
            a.close(), b.close()


# ---------- codebook of the slow ways ----------
class Codebook(FuzzCase):
    def test_unpack_raises_value_error_only(self):
        def make(f, i):
            if i % 4 == 0:
                return f.blob()
            h = f.r.choice(WireFrames.HEADERS) if i % 4 == 1 else {"type": f.text(5), "v": f.value()}
            try:
                seed = codebook.pack(h, f.blob(f.r.choice([0, 1, 50])))
            except (TypeError, ValueError, OverflowError, RecursionError):   # a sender cannot encode it: no network input
                return f.blob()
            return f.mutate_bytes(seed)

        def check(x, out, i):
            self.assertIsInstance(out[0], dict, f"codebook.unpack returned a header that is no dict: {type(out[0])}")
        self.drive("codebook.unpack", make, codebook.unpack, (ValueError,), check)

    def test_deflate_bomb_and_deep_nesting_are_refused(self):
        bomb = b"\x01" + zlib.compressobj(9, zlib.DEFLATED, -15).compress(b"\x08" + b"\x00" * (8 << 20)) + zlib.compressobj(9, zlib.DEFLATED, -15).flush()
        with self.assertRaises(ValueError):
            codebook.decode_header(bomb)
        nested = b"\x00" + b"\x08\x01" * 100_000 + b"\x00"   # 100,000 nested one-element lists
        with self.assertRaises(ValueError):
            codebook.decode_header(nested)
        self.assertEqual(codebook.unpack(codebook.pack({"a": [[[1]]]}))[0], {"a": [[[1]]]})


# ---------- gossip into a ledger: receipts, certificates, stakes, checkpoints ----------
class Gossip(FuzzCase):
    def setUp(self):
        self.g, self.clk, self.payer, self.b, self.c, self.keys, self.L = setup()
        self.net = self.g["network"]
        payer = self.L[self.payer.id]
        self.q = payer.pay(self.b.id, 10 * 10 ** 8)
        com = payer.committee()
        self.cert = certify(self.q, self.keys, self.L, com)
        self.assertIsNotNone(self.cert)
        self.stake = notary.sign_stake(SigningKey(), self.net, 10 ** 8, int(self.clk[0]))
        self.rule = reward.rule_receipts(self.net, 3, {self.b.id: 1, self.c.id: 2}, "ab" * 32)
        self.tpm = FakeTpm()
        self.tpm_q = {"network": self.net, "from": self.payer.id, "to": self.b.id, "amount": 10 ** 8, "counter": 41,
                      "reference": "", "chip": {"kind": "tpm", "proof": self.tpm.proof(b"x", 41)}}
        self.tpm_q["sig"] = self.payer.sign(b"x")
        self.victim = self.L[self.c.id]   # an honest node that hears everything

    def seeds(self):
        return [self.q, self.cert["receipt"], self.stake, self.rule[0], self.rule[1], self.tpm_q, self.cert, self.g["allocation"][0]]

    def test_absorb_list_never_raises(self):
        def make(f, i):
            if i % 7 == 0:
                return f.value()
            if i % 7 == 1:
                return [f.mutate_json(f.r.choice(self.seeds())) for _ in range(f.r.choice([1, 3, 20]))]
            return [f.mutate_json(f.r.choice(self.seeds()))]

        def check(x, out, i):
            self.assertIsInstance(out, dict)
        self.drive("Ledger.absorb_list", make, self.victim.absorb_list, (), check)
        self.after()

    def test_accept_raises_rejected_only(self):
        def make(f, i):
            seed = f.r.choice([self.q, self.tpm_q, self.rule[0], dict(self.q, to=self.c.id)])
            return (f.mutate_json(seed), f.r.choice([True, False]), f.r.choice([None, [], [f.mutate_json(self.q)], f.value()]),
                    f.r.choice([None, f.mutate_json(self.cert)]))

        def call(x):
            q, online, ctx, cert = x
            return self.victim.accept(q, online, ctx, cert)
        self.drive("Ledger.accept", make, call, (Rejected,))
        self.after()

    def test_take_cert_take_stake_adopt_checkpoint_return_bool(self):
        cp = self.victim.checkpoint_body(self.victim.now_epoch())
        cp_cert = {"checkpoint": cp, "epoch": self.victim.now_epoch(), "votes": []}

        def make(f, i):
            k = i % 3
            if k == 0:
                return ("cert", f.mutate_json(self.cert) if i % 6 else f.value())
            if k == 1:
                return ("stake", f.mutate_json(self.stake) if i % 6 else f.value())
            return ("cp", f.mutate_json(cp_cert) if i % 6 else f.value())

        def call(x):
            kind, v = x
            fn = {"cert": self.victim.take_cert, "stake": self.victim.take_stake, "cp": self.victim.adopt_checkpoint}[kind]
            return fn(v)

        def check(x, out, i):
            self.assertIsInstance(out, bool, f"{x[0]} returned {out!r}")
        self.drive("Ledger.take_cert/take_stake/adopt_checkpoint", make, call, (), check)
        self.after()

    def after(self):
        """After the garbage the honest node still works: the real receipt stands, a fresh payment is taken, sums hold."""
        self.victim.absorb_list([self.q])   # the real receipt by gossip (the accept test never listed it: it is to b)
        self.assertIn(f"{self.payer.id}:{self.q['counter']}", self.victim.redeemed)
        self.assertEqual(self.victim.redeemed[f"{self.payer.id}:{self.q['counter']}"]["sig"], self.q["sig"])
        q2 = self.L[self.payer.id].pay(self.c.id, 10 ** 8)
        self.victim.accept(q2, True, None, certify(q2, self.keys, self.L, self.L[self.payer.id].committee()))
        self.assertGreaterEqual(self.victim.balance(), 10 ** 8)
        total = sum(self.victim.balance(a) for a in {x["to"] for x in self.g["allocation"]} | {self.b.id, self.c.id})
        self.assertEqual(total, sum(x["amount"] for x in self.g["allocation"]), "garbage changed the sum of the balances")


# ---------- release manifests ----------
class Manifests(FuzzCase):
    def test_open_manifest_returns_none_or_body(self):
        key = SigningKey()
        good = update.sign_manifest(key, 5, 1, 1, 137, "https://x/a.apk", "a" * 64, 100, files={"windows": {"url": "u", "sha256": "b" * 64, "size": 1}},
                                    source={"url": "s", "sha256": "c" * 64, "size": 2}, commit="abc", rules=("units:8",), name="0.137")
        self.assertIsNotNone(update.open_manifest(good))

        def make(f, i):
            if i % 5 == 0:
                return f.value()
            m = f.mutate_json(good)
            if i % 5 == 1 and isinstance(m, dict):   # a mutated BODY re-signed by the publisher: the field checks must hold alone
                try:
                    body = json.loads(good["body"])
                    body = f.mutate_json(body)
                    s = canonical(body).decode()
                    return {"body": s, "sig": key.sign(b"BYTE-update|" + s.encode()), "pub": key.id}
                except (TypeError, ValueError, RecursionError):
                    return m
            return m

        def check(x, out, i):
            self.assertIsInstance(out, dict)
            for k in ("serial", "min_app", "min_proto", "latest_app", "apk_size"):
                self.assertIs(type(out[k]), int)
            self.assertIsInstance(out["files"], dict)
            self.assertIsInstance(out["rules"], list)
        self.drive("update.open_manifest", make, update.open_manifest, (), check)


# ---------- name forms ----------
class Names(FuzzCase):
    def test_parse_split_check_target_never_raise(self):
        def make(f, i):
            k = i % 4
            if k == 0:
                return f.r.choice(["blog.myname.byte/shop/a.html", "myname", "@hanspeter", "byte://x.byte/a?b#c"])
            if k == 1:
                return f.text(f.r.choice([1, 5, 30, 300, 5000]))
            if k == 2:
                return f.mutate_json({"kind": f.r.choice(list(names.KINDS)), "value": "a" * 64})
            return f.value()

        def call(x):
            if isinstance(x, str):
                names.parse(x), names.split(x), names.check_name(x), names.check_label(x), names.normalize_nick(x)
                names.target_ok({"kind": "name", "value": x})
                names.path_key(x)
            else:
                names.target_ok(x)
                names.path_key(x)
            return True
        self.drive("names.parse/split/target_ok", make, call, ())


# ---------- SMS frames and seals, stick messages ----------
class SmsAndStick(FuzzCase):
    def setUp(self):
        self.me, self.sender = Sealer(), SigningKey()
        self.sealed = sms.pack_message(self.sender, self.me.pub, b"hello over sms " * 20)
        self.frames = sms.split(self.sealed, self.me.pub)
        self.stick = sneakernet.pack_message(self.sender, self.me.pub, b"on a stick")

    def test_reassembly_add_returns_none_forward_or_bytes(self):
        re = sms.Reassembly(self.me.pub)

        def make(f, i):
            if i % 3 == 0:
                return f.blob(f.r.choice([0, 7, 8, 9, 20, 133, 140, 1000]))
            return f.mutate_bytes(f.r.choice(self.frames))

        def check(x, out, i):
            self.assertTrue(out == "forward" or isinstance(out, bytes), out)
        self.drive("sms.Reassembly.add", make, re.add, (), check)
        re2 = sms.Reassembly(self.me.pub)
        got = [re2.add(fr) for fr in self.frames[:-2]] + [re2.add(self.frames[-1])]   # one data segment lost, parity repairs it
        self.assertEqual(got[-1], self.sealed)

    def test_from_text_raises_value_error_only(self):
        def make(f, i):
            return f.text(f.r.choice([0, 3, 4, 100])) if i % 2 else sms.to_text(f.mutate_bytes(self.frames[0])) + f.r.choice(["", "=", "!", " x"])
        self.drive("sms.from_text", make, sms.from_text, (ValueError,))

    def test_open_message_raises_crypto_error_only(self):
        def make(f, i):
            k = i % 4
            if k == 0:
                return ("sms", f.blob(f.r.choice([0, 31, 32, 47, 48, 49, 100, 200])))
            if k == 1:
                return ("sms", f.mutate_bytes(self.sealed))
            if k == 2:
                return ("stick", f.mutate_bytes(self.stick))
            return (f.r.choice(["sms", "stick"]), f.r.choice(SMALL_ORDER) + os.urandom(f.r.choice([16, 100])))

        def call(x):
            kind, data = x
            return (sms.open_message if kind == "sms" else sneakernet.open_message)(self.me, data)
        self.drive("sms/sneakernet.open_message", make, call, (CryptoError,))
        self.assertEqual(sms.open_message(self.me, self.sealed), (self.sender.id, b"hello over sms " * 20))
        self.assertEqual(sneakernet.open_message(self.me, self.stick), (self.sender.id, b"on a stick"))


# ---------- audio-call frames ----------
class CallFrames(FuzzCase):
    def test_read_frame_returns_none_or_a_frame(self):
        def make(f, i):
            if i % 3 == 0:
                return f.blob(f.r.choice([0, 1, frames.FRAME_BYTES - 1, frames.FRAME_BYTES, frames.FRAME_BYTES + 1, 2 * frames.FRAME_BYTES]))
            return f.mutate_bytes(frames.make_frame(f.r.randrange(256), f.blob(f.r.randrange(frames.PAYLOAD + 1))))

        def check(x, out, i):
            self.assertIsInstance(out, tuple)
            self.assertLessEqual(len(out[1]), frames.PAYLOAD)
        self.drive("phone.frames.read_frame", make, frames.read_frame, (), check)
        seq, chunk = frames.read_frame(frames.make_frame(7, b"abc"))
        self.assertEqual((seq, chunk), (7, b"abc"))


# ---------- TPM structures ----------
class Tpm(FuzzCase):
    def setUp(self):
        self.tpm = FakeTpm()
        self.att = self.tpm.attest(b"text", 41)

    def test_parsers_raise_bad_only(self):
        import base64
        ak, cpub = self.tpm.ak_public, self.tpm.cpub
        att, sig = base64.b64decode(self.att["attest"]), base64.b64decode(self.att["sig"])

        def make(f, i):
            k = i % 5
            seed = [ak, cpub, att, sig, f.blob()][k]
            return (k, f.blob() if i % 10 == 9 else f.mutate_bytes(seed))

        def call(x):
            k, b = x
            if k == 0:
                return tpmproof.ak_key(b)
            if k == 1:
                return tpmproof.check_counter(b)
            if k == 2:
                return tpmproof.parse_attest(b)
            if k == 3:
                return tpmproof.parse_signature(b)
            return tpmproof.parse_ecc_public(b), tpmproof.parse_nv_public(b)
        self.drive("tpmproof.parse_*", make, call, (tpmproof.Bad,))
        tpmproof.ak_key(ak), tpmproof.check_counter(cpub), tpmproof.parse_attest(att), tpmproof.parse_signature(sig)

    def test_verify_spend_raises_bad_only(self):
        self.assertEqual(tpmproof.verify_spend(self.att, b"text", self.tpm.ak_public, self.tpm.cpub, 41)["value"], 41)

        def make(f, i):
            k = i % 4
            if k == 0:
                return f.r.choice([f.value(), f.text(f.r.choice([1, 10, 64, 500])), f.blob().hex()])
            if k == 1:
                return f.mutate_json(self.att)
            if k == 2:   # the hex form a receipt carries (proof_of): damaged bytes, then read back as the proof dict
                try:
                    return tpmproof.proof_of(f.mutate_bytes(bytes.fromhex(tpmproof.proof_hex(self.att))).hex())
                except (tpmproof.Bad, ValueError):
                    return f.mutate_json(self.att)
            return {"attest": f.blob().hex(), "sig": f.text()}

        def call(p):
            return tpmproof.verify_spend(p, b"text", self.tpm.ak_public, self.tpm.cpub, 41)
        self.drive("tpmproof.verify_spend", make, call, (tpmproof.Bad,))


# ---------- meeting-point datagrams and attestation chains ----------
class Datagrams(FuzzCase):
    def test_meet_handle_returns_a_list(self):
        m = meet.Meet(None)
        good = meet.MAGIC + b"R" + json.dumps({"tag": "t" * 32, "id": "a" * 64, "t": int(time.time()), "mac": "m" * 32, "name": "n"}).encode()
        src = ("203.0.113.9", 4711)

        def make(f, i):
            if i % 3 == 0:
                return f.blob(f.r.choice([0, 4, 5, 6, 100, 1200, 1201, 2000]))
            if i % 3 == 1:
                return f.mutate_bytes(good)
            try:
                return meet.MAGIC + b"R" + json.dumps(f.mutate_json(json.loads(good[5:]))).encode()
            except (TypeError, ValueError, RecursionError):
                return good

        def check(x, out, i):
            self.assertIsInstance(out, list)
            for pkt, to in out:
                self.assertIsInstance(pkt, bytes)
        self.drive("meet.Meet.handle", make, lambda d: m.handle(d, (f"203.0.113.{len(d) % 250}", 4711), me="z" * 64), (), check)
        self.assertGreaterEqual(len(m.handle(good, src, me="z" * 64)), 1)   # the answer, plus intros to members the fuzzing registered

    def test_verify_chain_raises_bad_only(self):
        def make(f, i):
            k = i % 4
            if k == 0:
                return f.value()
            if k == 1:
                return [f.blob(f.r.choice([0, 1, 10, 100, 8192, 8193])) for _ in range(f.r.choice([1, 2, 6, 7]))]
            if k == 2:
                return [b"\x30\x82" + f.blob(f.r.choice([10, 100, 1000]))]   # starts like DER
            return [f.r.choice([f.text(), None, 1, f.blob(20)])]

        def call(chain):
            return attest.verify_chain(chain, [])
        self.drive("attest.verify_chain", make, call, (attest.Bad,))


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="fuzz the network parsers")
    ap.add_argument("--iter", type=int, default=ITER)
    ap.add_argument("--seed", type=int, default=SEED)
    a, rest = ap.parse_known_args(argv)
    os.environ["BYTE_FUZZ_ITER"], os.environ["BYTE_FUZZ_SEED"] = str(a.iter), str(a.seed)
    globals()["ITER"], globals()["SEED"] = a.iter, a.seed
    unittest.main(argv=[sys.argv[0]] + rest, verbosity=2)


if __name__ == "__main__":
    main(sys.argv[1:])
