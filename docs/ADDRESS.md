# Three-word address

2026-12-10: devices should find each other easily, without an account and without typing long keys.

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-levels).*

**Level:** ✅ working: derivation from the key, word list, check characters, directory and contacts (25 tests pass). 🔧 in development: scanning the QR text with a real camera (the code is in the app, byte-app `ui/nick.js` with `BarcodeDetector` on WebView 83 and newer; no recorded scan on a real device yet).

## What the user sees

- **My code:** three large words, four check characters (e.g. `7R4Z`), QR code, share, copy.
- **Send to:** type three words (suggestions while typing, typos turn into similar words), scan a QR code (camera or photo),
 pick a contact or tap a device nearby.
- **Contacts:** voluntary, stored locally only (`data/contacts.json`), free name, no mandatory identity.
- **Warning:** two devices with the same three words are shown as a "mix-up", each with its own check characters.
 Forged codes (wrong signature, address does not match the key) are rejected: "Forgery detected".

## Derivation (version 1, unchangeable)

```
h = SHA-256("BYTE-address-v1" | Ed25519 key) n = first 8 bytes of h (big-endian) mod 7776^3
address = (n / 7776^2, (n / 7776) mod 7776, n mod 7776) -> three numbers 0..7775
p = SHA-256("BYTE-check-v1" | key) -> 4 characters out of 31 (without 0 O 1 I L)
```

The numbers index one wordlist: `mesh/words/en.txt` (7776 words, only a-z, at least 3 letters). The list is pinned with
SHA-256 (`LIST_SHA`), otherwise addresses would silently shift. Origin: EFF Long Wordlist (CC BY 3.0; 10 words replaced:
hyphenated and sensitive words). The test `test_wordlist` checks a blocklist against the list.

## Security limit (honest)

7776^3 = 4.7*10^11 addresses (38.8 bits). Random collisions are rare (about 1 % at 100,000 devices) but possible; whoever
computes a great deal (about 2^39 keys) can deliberately generate a key with the same three words. Therefore:

1. The address **finds**, it **proves nothing**. Trust goes to the key: first contact by QR (contains the whole key),
 after that the contact is bound to the key.
2. A second key with the same address shows up as `mix_up` with its own check characters (20 bits from the whole
 key); the person compares them with the other party. An attacker would have to hit the address **and** the check
 characters (about 2^59).
3. A node keeps at most 4 cards per address (protection against floods with deliberately identical addresses).

## Resolution without a central place

An **address card** is `{v, id, x, sig}`: Ed25519 key, X25519 key for sealing, signature over both. The address follows
from `id`; it is never sent along and can therefore never differ from the key.

- Every node keeps a **directory** (up to 5000 cards). Cards spread over the neighbor connections (`addresses`), on
 connecting and with every new card. When the directory is full, the cards that are farthest from the own node in XOR
 distance (Kademlia metric, SHA-256 of address or node) are dropped; the own card always stays.
- If an address is missing locally, the node asks its neighbors (`addr_query`, time to live 4 hops, reply over the return
 path). Only valid cards that match the requested address are accepted.
- **Offline:** the same card as text `BYTE1:<base64url(id 32 | x 32 | signature 64 | address 3x2 bytes)>` (185 characters,
 one QR code), by camera, photo or paste. A scanned code is checked immediately and added to the directory.
- Limit today: cards are passed on to all neighbors (flooding, bounded by eviction). A real Kademlia responsibility
 (store a card only at the k nearest nodes, route there deliberately) is the next step once the mesh grows beyond a few
 thousand nodes; the metric for it is already in `Directory._trim`.

## Files

`mesh/address.py` (logic), `mesh/node.py` (messages `addresses`/`addr_query`/`addr_reply`, API), `tests/test_address.py`.
User interface: the shared app UI in byte-app (all platforms), camera permission in `platforms/android` and texts on iPhone/macOS.
