# BYTE contacts: friend requests, calls, chat, files and BYTE only between contacts

*Status levels: ✅ working (really tested) · 🔧 in development (code started, untested) · 💡 planned (idea only); legend in the [README](../README.md#status-of-every-feature).*

Nobody can call or write to a BYTE device just because it is connected. Two devices first become **contacts**: one asks,
the other accepts. Only then do calls (`mesh/call`, [CALLS.md](CALLS.md)) and chat go through, and the **node** enforces
it, not only the app. Code: `mesh/contacts.py` (store, messages, limits), `mesh/node.py` (gate, API), app: byte-app
`ui/contacts.js`.

**decision of 14.12.2026:** only contacts may write, call, share files or send BYTE. A stranger can only send a friend
request, and a request **costs**: the one who asks pays the receiver's price. The fee stays with the receiver, also when it declines: spam costs, and new people get
their first BYTE. A declined sender gets no second request through. Names to the outside are always anonymous
(`BYTE-<word><2 hex>`, `mesh/anonname.py`).

**decision of 15.12.2026: no list of people nearby, anywhere.** A list of who is around destroys the anonymity, so the
«Visible to people nearby» switch (14.12.) and every «Nearby» list are gone: not on the wallet, not under Add
contact, not under Add device, not as a switch, not on the Look around page (it shows only how many links it reaches).
Contacts come only by **QR code / invitation** or **BYTE name / @name**. The invisible links nearby (BLE, Wi-Fi, hotspot,
sound: the `nearby` drivers) stay, the mesh needs them; they carry only the anonymous node name and the node key, never
the profile name or picture (those travel only in the signed contact messages to the one device asked). `set_visible`
and `POST /api/contacts/visible` answer with an error, a `visible` message of an older node is ignored, `GET
/api/contacts` has no `near` and no `visible`, `GET /api/own` has `near: []`.

**decision of 15.12.2026: the app never says «sent» when it did not arrive.** The phone A showed its invitation QR, the phone E scanned it, the app said «Saved: the request goes out as soon as your friend is in reach», and
nothing arrived: with the Relays setting 3 (default since 14.12.) and only one usable relay between the two phones the
request found no route, was tried again every 5 s without a word, and the phone A's invitation stayed unused. Since 0.44 a
request keeps its signed content (`wait`) until the other side **confirms** it (`contact_got`, `contact_accept` or
`contact_decline`); the app shows the real state (`send` on the outgoing card, `request` in the answer of
`/api/contacts/request`): **underway** with the reason (no route, «Only 1 of 3 relays reachable right now» with
`privacy.possible`), **delivered** (waiting for the answer), **failed** with the reason (invitation used up, price higher
than paid, nothing for a week), or contacts at once. The node tries again by itself (every 5 s, after two minutes every
30 s, after an hour every 5 minutes, at most 7 days) with the same nonce, so a fee is never paid twice and the receiver
counts the request once. «Send with X relays» (`POST /api/contacts/retry {id, relays}`) sends it over exactly the way
that IS reachable, its level shown first. An answer to a request that came as an onion rides back in the onion's reply,
so the way back needs no route of its own. Over relays a contact message is a small control packet priced flat like a
payment (`flat`, PAY_UNITS per relay, `mesh/pricing.py`) and carries no picture (0.45: the first real run on 15.12.
showed the phone A's request with its picture at 3464 B asking up to 6997 BYTE of relay fees, «Balance is not enough»; now a
few BYTE, `tests/test_names.py` Network: relay cost of a request with a 40 kB picture under 10 BYTE, 42'139 BYTE before).

**A refused fee and a lost yes (19.12.2026, real devices, task 6246).** Two holes in the same rule. (A) A request of the PC
to a phone still waited from the previous network; that phone's ledger refused its fee receipt («Receipt from a
different network») and dropped the request without a word, while the PC showed «Delivered: waiting for the answer» (the
onion came back, so it counted as taken). Now the receiver answers `contact_decline` with `reason: fee_refused`, `why` (the
ledger's reason) and the `nonce`; the sender shows **failed** with that reason and never overwrites it with «delivered».
A waiting request whose fee receipt is of another network (`network` ≠ the ledger's) is not sent at all: **failed** «its
fee was paid in another network», asking again pays the fee once in this network. (B) The phone accepted, but its yes
found no way (Relays 3, four devices) and `_contact_try` dropped it without a word; «Try again» on the PC answered «This
request is already delivered», only a second PAID request helped (the phone got two fees). Now: my yes / no stays in an
outbox (`answer {type, state, note, privacy?, tries}` on the contact card) with the real reason and goes out by itself
with the same backoff as a request; `POST /api/contacts/retry {id, relays?}` on that contact sends it now / «Send with X
relays». And the sender keeps a confirmed request as `sent`: «Try again» on a delivered request without an answer, and a
new request to the same device, send THAT request again (same nonce and fee receipt of this network, covering the price):
the yes rides back in the reply, nothing is paid twice. `tests/test_contact_answer.py` 4/4 (red before the fix: 3
failures, 1 error).

**Retries need a node that does not hang (0.46).** In the same real run the retries stood still on the phone A: its Wi-Fi
link to the phone D hotspot hung, `sendall` to it blocked for ever, and with it the node's tick (offers, chat and friend
request retries). Since 0.46 every link socket gives a send up after 15 s (`mesh/link.py` `SEND_TIMEOUT`, `SO_SNDTIMEO`)
and the link counts as closed; `tests/test_link_send_timeout.py` (Windows and Linux).
One rule for everybody: the same price rule for every request. Named openly: an **invitation** (QR, short
code, link) is the receiver's yes in advance, so the request it carries pays no fee.

| What | Level | Evidence |
|---|---|---|
| Request to a device nearby, accept, decline, withdraw, remove, block / unblock | ✅ working | `tests/test_contacts.py` (real nodes on 127.0.0.1) |
| Core refuses calls of non-contacts (incoming invitation dropped, outgoing start refused) and of blocked devices | ✅ working | `tests/test_contacts.py`; byte-app `tools/call_ui_test.py` (non-contact call refused, then request, accept, call from the profile) |
| Chat only between contacts (sending refused, incoming message of a non-contact not delivered) | ✅ working | `tests/test_contacts.py` |
| QR contact code (both become contacts with the scan) and short code (the inviter still confirms) | ✅ working | `tests/test_contacts.py`; the app shows the QR, there is no camera scanner yet (paste the QR text) |
| Own devices (My devices) count as contacts, marked «own device»; this device itself is never in its own lists (task 4c8f, G19) | ✅ working | `tests/test_contacts.py` test_request_accept_and_lists |
| Own profile: name and a small picture (data URL, max 64 kB), sent to contacts | ✅ working | `tests/test_contacts.py`, `tools/call_ui_test.py` |
| Spam guard: blocked senders dropped silently, max 5 requests per sender and 10 in total per hour | ✅ working | `tests/test_contacts.py` |
| Requests to devices that are not a direct neighbour (over relays): the same signed message as an onion over the normal route (`kind: contact`), the answer back the same way | ✅ working | `tests/test_names.py` `Network.test_nickname_found_contact_and_payment_over_a_relay` (C asks A through B) |
| Find a person by nickname `@name` and add (`POST /api/names/search`, `POST /api/contacts/request {"text": "@hanspeter"}`); contact cards and the own profile carry the handle (the main one: `POST /api/names/main`); since 0.48 the same word is the own site `word.byte` (one name for contacts and web site) | ✅ working | `tests/test_names.py` (`Nicknames`, `Network`); byte-app `tools/nick_test.py`; concept byte `docs/NAMES.md` §9, §10 |
| Friend request fee: the request carries a receipt of the receiver's price (`contact_fee` in the offer, `POST /api/contacts/price`), bound to the request's nonce (reference `contact:<nonce>`, one request per receipt); the receiver takes it as a normal payment (secure, or marked «offline payment» until the online check, task cb43; an offline fee must at least be covered by the payer's money in the receiver's list, else the request is dropped and answered `contact_decline` `fee_refused` «fee not covered», 0.130, security audit 6373 A6, task 3812, `tests/test_security_3812_node.py` OfflineFeeCoverage) and keeps it when it declines; without the confirmed amount the sender's node refuses (`pay` in `/api/contacts/request`), underpaid requests are answered `contact_decline` with `reason: fee` | ✅ working | `tests/test_contact_fee.py` 4/4 (three real nodes with balance: refused without `pay`, the fee moves the default 10 MB and stays on decline, a free-field price of 1 GB and some passes exact as text, one unit less is refused, offline fee marked then secure, a request over a relay pays its target 250 BYTE); `tests/test_names.py` (request by @name over a relay pays); byte-app `tools/friends_ui_test.py` 29/29 |
| Declined stays declined: the receiver keeps `declined` (by me) and drops later requests silently, the sender keeps `declined` (by them) and its node refuses a second paid request; «Allow again» (`unblock`) on either side clears it | ✅ working | `tests/test_contact_fee.py`, `tests/test_contacts.py` test_decline_withdraw_remove |
| BYTE to anyone (1.1.2027, lifting «only between contacts» of 14.12. for payments): `pay` sends to every known device or `@name`, contact or not; the receiver takes every payment except one from a device it blocked (`reason: blocked`, «The recipient has blocked you»), and a blocked person is no recipient («You blocked this person …»). Chat and calls keep the contact gate | ✅ working | `tests/test_contact_fee.py` test_payments_to_anyone_blocked_refused_and_free_invitation |
| No list of people nearby: no `near`/`visible` in `/api/contacts`, `set_visible` refused, the profile name and picture never reach a neighbour that is not a contact; the app has no Nearby list on the wallet, Add contact, Add device, Advanced or Look around | ✅ working | `tests/test_contact_fee.py` test_names_visibility_fee_decline, `tests/test_contacts.py` test_request_accept_and_lists, `tests/test_own_devices.py`; byte-app `tools/friends_ui_test.py` 30/30, `tools/connect_test.js` |
| Real state of a request until it is confirmed: underway + reason / delivered / failed + reason, retried with the same nonce, «Send with X relays», answers back in the onion's reply | ✅ working | `tests/test_contacts.py` test_request_never_says_sent_before_it_arrived (Relays 3, one relay: underway with «Only 1 of 1 relays», then «Send with 1» makes both contacts), test_request_confirmed_and_repeated_once (delivered only with `contact_got`, a lost yes comes again, the same nonce counts once); byte-app `tools/friends_ui_test.py` («Delivered · waiting for the answer»), `tools/chat_invite_e2e.py` |
| Anonymous names outward: hello, offer, relay errors and `stored` carry only `BYTE-<word><2 hex>`; the owner's name (on the PC the profile name, e.g. «Dana») stays on the device; contacts see the profile name of the signed contact messages, `name_of` prefers the contact book | ✅ working | `tests/test_contact_fee.py` («Dana» nowhere in the neighbours' topology); byte-app `tools/friends_ui_test.py` |
| Sender of a chat message proven by signature | 💡 planned | the gate checks the sender id inside the end-to-end encrypted message; the id is not signed yet |
| On real devices | ✅ working | in every build since the common build; real 12.12.2026 a contact request from phone A to the PC went out over Bluetooth; 31.12.2026 the contact gate answered on the real devices («BYTE only to contacts», lifted for payments on 1.1.2027); `tests/test_contacts.py` 15 passed (2027-01-01) |

## States

`pending_out` (I asked) · `pending_in` (I was asked) · `accepted` (both said yes) · `blocked` · `declined` (`by`: `me` =
I declined it, its requests are dropped; `them` = it declined mine, no second request). A request entry may carry
`fee` `{amount, state: secure|offline, rid}`. Stored in the node's data
folder, `contact-book.json` (the older address book `contacts.json` / `/api/contact` is a different thing and stays).
When both ask each other, that counts as a yes on both sides.

## Messages (free control channel, never priced)

`contact_req` (`nonce`, optional `proof` of a code, `inv: "link"` for a QR / invitation link, `fee` = the receipt of the
price), `contact_got` (`nonce`: the request is here, the answer follows; since 0.44), `contact_accept`, `contact_decline`
(optional `reason: fee` + `price`, `reason: invite` = the QR / link was used up or too old, `reason: fee_refused` + `why`
+ `nonce` = the ledger refused the fee receipt, since task 6246), `contact_remove`,
`contact_profile`. The same `contact_req` again (same `nonce`) is answered, not processed twice: `contact_got` while it
waits, `contact_accept` once accepted. Every message carries `from`, `to`, `t`, `name`,
`pic`, `account` (the sender's wallet: the receiver knows which payments come from a contact) and is signed with the node key (context
`BYTE-contact|`). The receiver checks: sender = the link's device, receiver = me, at most 5 minutes old. Blocking sends
`contact_remove` (the other side never learns it was blocked) and drops everything of that device afterwards.

## Codes (nothing typed but a short code)

- **Invitation link** (0.22):
 `byte://add/<device id>/<secret of 32 characters>`. It carries no address and no name, only the device id (a public
 key) and a one-time secret; valid 7 days, single use, kept in `contact-book.json` (`links`) over a restart. The app
 shows it with Copy, Share (system menu: WhatsApp, SMS, mail) and a QR; the friend taps it (Android opens BYTE at Add
 contact, intent filter `byte://add`), scans the QR with the camera, or pastes it. The request travels over the mesh
 (directly or as an onion over relays, `kind: contact`) with the proof of the secret, so both become contacts at once.
 If the inviting device is out of reach, the request waits («pending_out» with `wait`) and goes out by itself as
 soon as the device appears (tried every 5 s). No server, no forwarding service. Relays on the way are paid like any
 request (a free relay or a direct link costs nothing). `tests/test_contacts.py` test_invitation_link_without_address.

- **QR**: `byte-contact:1:<device id>:<host:port,...>:<secret of 32 characters>`, valid 10 minutes, single use. The
 scanning device dials the address, sends `contact_req` with `proof = sha("BYTE-contact-invite", secret, nonce, my id)`;
 showing the QR was the inviter's yes, so both become contacts at once.
- **Short code**: 8 characters (`ABCD-EFGH`), sent to every neighbour; only the device that handed it out recognises the
 proof and shows the request (marked «used your code"); its owner still accepts.

## One identity (16.12.2026, 0.72)

A contact is a person, not a device: `contact_req`, `contact_accept` and `contact_profile` carry `own` (the sender's
own-devices certificates), the receiver keeps device -> identity (`identities.json`) and the entry gets `idn`. A friend
accepted on one of my devices is a friend of all of them: the contact book syncs between own devices (`own_chat`
messages, accepted / blocked / declined and removals), and `may_talk` is true for every device of an accepted person.
Details: `docs/IDENTITY.md` §3.

## Gate

`Node.may_talk(id)`: accepted contact or own device, never blocked. Config `contacts_only` (default `true`; the mesh
tests that exercise transport switch it off). Checked in `Calls.start`, `Calls._invited` (the invitation is dropped
before anything rings; `calls.refused` counts them), `Node.send_chat`, the destination of a `message` request and file cards
(`mesh/filegrant.py`). **Payments are not gated since 1.1.2027** (owner 15:43: BYTE to a `@name` need no contact, like a
bank transfer to an IBAN): `Node.pay` sends to every known device, the destination of a `payment` request takes every
receipt except one whose account belongs to a device this owner blocked (`Node._blocked_accounts`, `reason: blocked`);
sending to a blocked device is refused on the sender's side. Until then the receipt's account had to be a contact's or an
own device's (`Node._contact_accounts`, still used for the friend-request fee path). Honest limit: a receipt is a signed
transfer; one a blocked device sends anyway is refused at the door but still counts in the list once gossip brings it.

## Phone way

The way «Phone call» (`call`, [PHONE_CALL.md](PHONE_CALL.md)) is now a switch like the others in `nearby` (`WAYS["call"]`,
default off, `POST /api/nearby/ways`). `GET /api/status` and `GET /api/contacts` report `phone_way`
`{id, title, allowed, present, state, line}`; without a headset bridge `line` is «needs a headset bridge (the laptop/PC)».
A contact's profile lists `call` among its ways while the switch is on.

## API

See [INTERFACE.md](INTERFACE.md): `GET /api/contacts` (`fee` = my price, `balance`, `declined`; an outgoing card carries
`send {state: underway|delivered|failed, note, privacy?, tries}`), `POST /api/contacts/request {id|text, pay}` (answer
with `request {id, state, note, privacy?}`; a waiting or delivered unanswered request to the same device is sent again,
no second fee), `POST /api/contacts/retry {id, relays?}` («Try now» / «Send with X relays»; on a delivered request without
answer: the same request again; on a contact whose card carries `answer`: my yes / no that did not go out, answer with
`answer {id, type, state, note}`),
`POST /api/contacts/price {id|text}` -> `{id, fee, name, balance}`, `POST /api/contacts/invite|accept|decline|block|unblock|remove`
(`POST /api/contacts/visible` is gone since 0.44 and answers with an error),
`GET/POST /api/profile` (`fee` sets my price in units, 0 = free or at least 1.00 BYTE, no upper limit, a number or a string of
digits for prices past 2^53). `GET /api/contacts` also carries `fee_presets` (1 MB, 10 MB, 100 MB, 1 GB in units) and
`fee_default` (10 MB); `POST /api/contacts/price` carries `fee_text` (the exact price as text; the app pays with it).
