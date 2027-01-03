"""Codebook for slow ways (phone call, SMS, sound, ultrasound): compact binary form of the link messages and a preset
dictionary for free text. The first byte carries the version; a different version is refused instead of misread.

- Header: dict/list/int/float/str values as tagged binary; keys and common words by table index; long hex strings
  (ids, keys, hashes) as raw bytes (half the size).
- Larger headers additionally go through deflate with the preset dictionary (keys, types, multilingual phrases).
- Text: deflate with the same dictionary (DE/EN/FR/IT/ES phrases).
The raw part (onion, images, audio, video: encrypted or already compressed) is never touched.
"""
import re
import struct
import zlib

from . import codebook_data as D

VERSION = 1
MAGIC = 0xC0 | VERSION
_KEY = {k: i for i, k in enumerate(D.KEYS)}
_WORD = {w: i for i, w in enumerate(D.WORDS)}
ZDICT = ("\n".join(D.KEYS + D.WORDS + [p for v in D.PHRASES.values() for p in v])).encode()[-32768:]
_HEX = re.compile(r"^(?:[0-9a-f]{2}){4,}$")


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _read_varint(d, i):
    n = s = 0
    while True:
        b = d[i]
        i += 1
        n |= (b & 0x7F) << s
        s += 7
        if not b & 0x80:
            return n, i
        if s > 70:   # more than 64 bits: no length and no number of ours (a run of continuation bytes from the network)
            raise ValueError("codebook: varint too long")


def _enc(v, out):
    if v is None:
        out.append(0)
    elif v is False:
        out.append(1)
    elif v is True:
        out.append(2)
    elif isinstance(v, int):
        out.append(3)
        out += _varint(v * 2 if v >= 0 else -v * 2 - 1)
    elif isinstance(v, float):
        out.append(4)
        out += struct.pack(">d", v)
    elif isinstance(v, str):
        if v in _WORD:
            out.append(0x80 + _WORD[v])
        elif _HEX.match(v):
            out.append(7)
            out += _varint(len(v) // 2) + bytes.fromhex(v)
        else:
            b = v.encode()
            out.append(5)
            out += _varint(len(b)) + b
    elif isinstance(v, (bytes, bytearray)):
        out.append(6)
        out += _varint(len(v)) + bytes(v)
    elif isinstance(v, (list, tuple)):
        out.append(8)
        out += _varint(len(v))
        for x in v:
            _enc(x, out)
    elif isinstance(v, dict):
        out.append(9)
        out += _varint(len(v))
        for k, x in v.items():
            if k in _KEY:
                out.append(_KEY[k])
            else:
                kb = str(k).encode()
                out.append(255)
                out += _varint(len(kb)) + kb
            _enc(x, out)
    else:
        raise TypeError(type(v))


DEPTH_MAX = 64             # nesting of lists and dicts a header may have (deeper = no header of ours, never a RecursionError)


def _dec(d, i, depth=0):
    if depth > DEPTH_MAX:
        raise ValueError("codebook: nested too deep")
    t = d[i]
    i += 1
    if t >= 0x80:
        return D.WORDS[t - 0x80], i
    if t == 0:
        return None, i
    if t in (1, 2):
        return t == 2, i
    if t == 3:
        n, i = _read_varint(d, i)
        return ((n >> 1) if not n & 1 else -((n + 1) >> 1)), i
    if t == 4:
        return struct.unpack(">d", d[i:i + 8])[0], i + 8
    if t in (5, 6, 7):
        n, i = _read_varint(d, i)
        b = bytes(d[i:i + n])
        return (b.decode() if t == 5 else b if t == 6 else b.hex()), i + n
    if t == 8:
        n, i = _read_varint(d, i)
        out = []
        for _ in range(n):
            x, i = _dec(d, i, depth + 1)
            out.append(x)
        return out, i
    if t == 9:
        n, i = _read_varint(d, i)
        out = {}
        for _ in range(n):
            k = d[i]
            i += 1
            if k == 255:
                m, i = _read_varint(d, i)
                key, i = bytes(d[i:i + m]).decode(), i + m
            else:
                key = D.KEYS[k]
            out[key], i = _dec(d, i, depth + 1)
        return out, i
    raise ValueError("codebook: bad tag")


def _safe(fn, *a):
    """Every malformed input is a ValueError (release checklist R10, fuzzing 29.12.2026): a truncated structure
    (IndexError, struct.error), a bad deflate stream (zlib.error), a word index beyond the table, bad UTF-8."""
    try:
        return fn(*a)
    except ValueError:
        raise
    except (IndexError, KeyError, TypeError, struct.error, zlib.error, UnicodeDecodeError, RecursionError) as e:
        raise ValueError(f"codebook: malformed ({type(e).__name__})") from e


def _deflate(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY, ZDICT)
    return c.compress(b) + c.flush()


INFLATE_MAX = 1 << 20      # 1 MiB: a header or text of a slow way is never larger (against a deflate bomb)


def _inflate(b):
    d = zlib.decompressobj(-15, ZDICT)
    out = d.decompress(b, INFLATE_MAX)
    if d.unconsumed_tail or len(out) >= INFLATE_MAX:
        raise ValueError("codebook: unpacked part too large")
    return out + d.flush()


def encode_header(h) -> bytes:
    body = bytearray()
    _enc(h, body)
    if len(body) > 60:
        z = _deflate(bytes(body))
        if len(z) + 1 < len(body) + 1:
            return b"\x01" + z
    return b"\x00" + bytes(body)


def _decode_header(b: bytes):
    if not b:
        raise ValueError("codebook: empty header")
    body = _inflate(b[1:]) if b[0] == 1 else b[1:]
    v, i = _dec(body, 0)
    if i != len(body):
        raise ValueError("codebook: trailing bytes after the header")
    if not isinstance(v, dict):
        raise ValueError("codebook: header is no object")
    return v


def decode_header(b: bytes):
    return _safe(_decode_header, b)


def pack(header: dict, raw: bytes = b"") -> bytes:
    """Message for slow links: version byte, header length, header, raw part."""
    h = encode_header(header)
    return bytes([MAGIC]) + _varint(len(h)) + h + raw


def _unpack(data: bytes):
    if not data or data[0] != MAGIC:
        raise ValueError("codebook version differs")
    n, i = _read_varint(data, 1)
    if i + n > len(data):
        raise ValueError("codebook: header length beyond the message")
    return _decode_header(data[i:i + n]), data[i + n:]


def unpack(data: bytes):
    """Header dict and raw part; ValueError for every malformed message (see _safe)."""
    return _safe(_unpack, data)


def pack_text(text: str) -> bytes:
    b = text.encode()
    z = _deflate(b)
    return b"\x01" + z if len(z) < len(b) else b"\x00" + b


def unpack_text(b: bytes) -> str:
    return (_inflate(b[1:]) if b[0] == 1 else b[1:]).decode()
