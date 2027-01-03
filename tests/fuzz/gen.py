"""Seeded generator and mutators for the parser fuzzing (release checklist R10).

Two kinds of input are made from one `random.Random(seed)`:
- bytes: random blobs, and mutations of a valid seed message (bit flips, byte insert/delete/overwrite, truncation, length
  fields set to interesting values, the message doubled, a chunk repeated);
- JSON values: mutations of a valid dict (a key dropped, a value swapped for another type, interesting ints and floats,
  huge strings, deep nesting, lone surrogates, duplicated entries in lists).

Every case is reproducible: `Fuzzer(seed)` and the case number give the same input again. Sizes are bounded (`MAX_BYTES`)
so the fuzzing itself never builds a bomb; the parsers must bound what they inflate themselves (that is what is tested).
"""
import copy
import random
import struct

MAX_BYTES = 64 * 1024

INTERESTING_INTS = [0, 1, -1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1023, 1024, 4095, 4096, 65535, 65536,
                    2 ** 31 - 1, 2 ** 31, 2 ** 32 - 1, 2 ** 32, 2 ** 63 - 1, 2 ** 63, 2 ** 64 - 1, 2 ** 64, 2 ** 80, 2 ** 128,
                    -(2 ** 31), -(2 ** 63), 10 ** 8, 10 ** 8 - 1, 10 ** 8 + 1, 10 ** 30]
INTERESTING_FLOATS = [0.0, -0.0, 1.0, 1.5, 1e308, -1e308, 5e-324, float("inf"), float("-inf"), float("nan"), 1e16, 2 ** 53 + 1.0]
INTERESTING_STRS = ["", " ", "0", "1", "-1", "1.0", "true", "null", "[]", "{}", "a" * 64, "f" * 64, "0" * 128, "f" * 128,
                    "\x00", "\ud800", "\udfff", "￿", "\U0010ffff", "é" * 40, "💥" * 20, "byte://", "http://x/../..",
                    "..", "/", "//", "\\", "%00", "\n", "\r\n", "A" * 4096, "name.byte", "@nick", "x" * 70 + ".byte"]


class Fuzzer:
    def __init__(self, seed: int):
        self.seed = seed
        self.r = random.Random(seed)

    # ---------- bytes ----------
    def blob(self, n=None) -> bytes:
        if n is None:
            n = self.r.choice([0, 1, 2, 3, 4, 5, 8, 13, 16, 32, 37, 48, 64, 100, 256, 1000, 4096, self.r.randrange(0, MAX_BYTES)])
        n = min(n, MAX_BYTES)
        return self.r.randbytes(n)

    def mutate_bytes(self, seed: bytes, rounds=None) -> bytes:
        b = bytearray(seed)
        for _ in range(rounds if rounds is not None else self.r.randint(1, 4)):
            op = self.r.randrange(9)
            if op == 0 and b:          # bit flip
                i = self.r.randrange(len(b))
                b[i] ^= 1 << self.r.randrange(8)
            elif op == 1 and b:        # byte overwrite
                b[self.r.randrange(len(b))] = self.r.randrange(256)
            elif op == 2:              # insert
                i = self.r.randrange(len(b) + 1)
                b[i:i] = self.r.randbytes(self.r.choice([1, 2, 4, 8, 64, 1024]))
            elif op == 3 and b:        # delete
                i = self.r.randrange(len(b))
                del b[i:i + self.r.choice([1, 2, 4, 8, 64])]
            elif op == 4 and b:        # truncate
                del b[self.r.randrange(len(b)):]
            elif op == 5 and len(b) >= 4:   # an interesting 32-bit value at a 4-byte boundary (length fields)
                i = self.r.randrange(0, len(b) - 3)
                v = self.r.choice([0, 1, 4, 5, 36, 37, 38, 255, 4096, 65535, 2 ** 20, 4 * 1024 * 1024, 4 * 1024 * 1024 + 1,
                                   2 ** 31 - 1, 2 ** 32 - 1])
                b[i:i + 4] = struct.pack(">I", v)
            elif op == 6 and b:        # a chunk repeated
                i = self.r.randrange(len(b))
                j = min(len(b), i + self.r.choice([1, 4, 16, 128]))
                b[j:j] = b[i:j] * self.r.choice([1, 2, 8])
            elif op == 7:              # whole message doubled
                b += bytes(b)
            elif op == 8 and b:        # a byte set to an interesting value
                b[self.r.randrange(len(b))] = self.r.choice([0, 1, 0x7f, 0x80, 0xff, 0xc0, 0xc1, 0xc2])
        return bytes(b[:MAX_BYTES])

    # ---------- JSON values ----------
    def value(self, depth=0):
        """A random JSON-ish value (bounded depth)."""
        k = self.r.randrange(10 if depth < 3 else 7)
        if k == 0:
            return None
        if k == 1:
            return self.r.choice([True, False])
        if k == 2:
            return self.r.choice(INTERESTING_INTS + [self.r.randrange(-10 ** 6, 10 ** 6)])
        if k == 3:
            return self.r.choice(INTERESTING_FLOATS)
        if k in (4, 5, 6):
            return self.r.choice(INTERESTING_STRS + [self.hex(self.r.choice([2, 16, 32, 64, 128])), self.text()])
        if k == 7:
            return [self.value(depth + 1) for _ in range(self.r.choice([0, 1, 2, 5]))]
        if k == 8:
            return {self.text(8): self.value(depth + 1) for _ in range(self.r.choice([0, 1, 2, 5]))}
        return self.deep(self.r.choice([50, 400, 3000]))

    def deep(self, n):
        """Nested lists n levels deep (the parsers must not recurse without a bound)."""
        v = []
        for _ in range(n):
            v = [v]
        return v

    def hex(self, n):
        return self.r.randbytes(n // 2).hex()

    def text(self, n=None):
        n = n if n is not None else self.r.choice([1, 3, 8, 20, 64, 200])
        return "".join(self.r.choice("abcdefghijklmnopqrstuvwxyz0123456789-_.@/:éß💥 ") for _ in range(n))

    def mutate_json(self, seed, rounds=None):
        """Structure-aware mutation of a dict or list; the seed is not changed."""
        v = copy.deepcopy(seed)
        for _ in range(rounds if rounds is not None else self.r.randint(1, 3)):
            try:
                v = self._mutate_once(v)
            except RecursionError:   # a deep value planted earlier: copying it again is deeper than the interpreter allows
                break
        return v

    def _mutate_once(self, v, depth=0):
        if isinstance(v, dict) and v:
            op = self.r.randrange(6)
            key = self.r.choice(list(v))
            if op == 0:
                del v[key]
            elif op == 1:
                v[key] = self.value()
            elif op == 2:
                v[self.text(6)] = self.value()
            elif op == 3 and depth < 6:
                v[key] = self._mutate_once(v[key], depth + 1)
            elif op == 4:
                v[key] = self._mutate_scalar(v[key])
            else:
                v[key] = {"x": v[key]} if self.r.random() < 0.5 else [v[key]]
            return v
        if isinstance(v, list):
            op = self.r.randrange(5)
            if op == 0 and v:
                del v[self.r.randrange(len(v))]
            elif op == 1:
                v.insert(self.r.randrange(len(v) + 1), self.value())
            elif op == 2 and v and depth < 6:
                i = self.r.randrange(len(v))
                v[i] = self._mutate_once(v[i], depth + 1)
            elif op == 3 and v:
                v = v + v[:self.r.randrange(len(v)) + 1]
            else:
                v = v + [copy.deepcopy(self.r.choice(v))] * self.r.choice([1, 2, 50]) if v else [self.value()]
            return v
        return self._mutate_scalar(v)

    def _mutate_scalar(self, v):
        op = self.r.randrange(7)
        if isinstance(v, bool):
            return self.r.choice([not v, 0, 1, "true", None])
        if isinstance(v, int):
            return self.r.choice([v + 1, v - 1, -v, v * 2, 0, str(v), float(v), v + 10 ** 8, v - 10 ** 8, True]
                                 + INTERESTING_INTS) if op < 6 else None
        if isinstance(v, float):
            return self.r.choice(INTERESTING_FLOATS + [int(v) if v == v and abs(v) < 1e18 else 0, str(v)])
        if isinstance(v, str):
            if op == 0:
                return v + self.r.choice(["", "0", "a", " ", "\x00", "\ud800", "x" * 1000])
            if op == 1 and v:
                i = self.r.randrange(len(v))
                return v[:i] + self.r.choice("0fzg!/.:\x00\ud800") + v[i + 1:]
            if op == 2:
                return v[:-1] if v else "a"
            if op == 3:
                return v.upper() if v != v.upper() else v.lower()
            if op == 4:
                return self.r.choice(INTERESTING_STRS)
            if op == 5:
                return self.r.choice([0, 1, None, [], {}, True, 1.5])
            return v * 2 if len(v) < 2048 else v[:2048]
        if v is None:
            return self.r.choice([0, "", [], {}, False])
        return self.value()
