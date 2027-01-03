# Seller mode: payment requests and ratings bound to real payments

Owner's idea 1.1.2027 15:45 (task 6d91), corrected 16:39: ratings go to the **@name (the profile)** only, after a paid
deal; pages and domains are ranked by ByteSearch, not by stars. Code: `mesh/seller.py` (records, store, checks),
`mesh/node.py` (gossip, API, the payment path), app `ui/seller.js`. Not a consensus rule: no money moves by a seller
card or a rating, the ledger is untouched, old nodes ignore the three new message types.

## What a person sees

1. **My profile › Seller mode** (one switch, off by default). Off = everything as before. On = buyers see «Seller» with
   the rating next to the @name (Find by @name, Send, a contact's profile) and the rows «Payment request» and «Your
   rating» appear under the switch.
2. **Payment request**: the seller types what it is for («Coffee») and, if it likes, the amount, and gets a QR code
   (the same text as a link). The code is shown on the phone, printed, or shared. One code may be paid as often as
   wanted (a price tag on the counter): every payment is its own receipt, the page says «Paid · last by …».
3. **The buyer** scans the code with the camera (Android opens BYTE at Wallet › Send) or with Send › Scan, or pastes
   the code into the @name field. Before anything is paid the sheet says: who (the @name, checked by the node: the code
   was signed by the owner of that name), «Seller · 4.8 ★ · 12 ratings» or «no ratings yet», what it is for, the amount
   (fixed, or typed when the seller left it open), the fee of the route. One tap pays. A changed code («Tea» instead of
   «Coffee») is refused: «The request is not signed by the seller · Nothing was paid».
4. **Rate**: right after paying a seller the rating sheet opens (stars, a few words, «Later»); History keeps «Rate
   seller» / «Change rating» on that payment. One rating per payment; a new one replaces the old one.
5. **The profile of a seller** (Find by @name, a contact's profile, the pay sheet): average, number of ratings, number
   of **different buyers**, number of deals, the latest ratings with their words.

## Data model (all public, all signed, spread by gossip like name records)

| Record | Fields | Signed by | Where |
|---|---|---|---|
| Seller card | `op: seller, owner, on, t, sig` | the wallet's account key (`BYTE-seller\|`) | `Sellers.cards`, one per owner, the newest `t` wins |
| Payment request | `v: 1, s (seller account), n (@name or ""), a (units, 0 = buyer types), i (item ≤ 80), r (16 hex), t, sig` | the seller's account key (`BYTE-sale-request\|`) | the seller keeps its own (`Sellers.requests`, with the receipt ids paid on it); the buyer gets it as the QR text `byte://pay/@name?a=…&i=…&r=…&t=…&s=…&sig=…` |
| The payment | an ordinary receipt with `reference = "sale:<r>"` | the buyer's account key (the receipt itself) | the ledger of every node |
| Rating | `op: rating, rid (receipt id), seller, rater, stars 1-5, text ≤ 140, item ≤ 80, t, receipt (the whole receipt), sig` | the buyer's account key (`BYTE-rating\|`) | `Sellers.ratings`, one per receipt id; the newest of the same payer replaces it |

The plain Receive code of the app (`byte://pay/@name`, task 0b79) still parses: a code without `sig=` is a name, not a
request; `@name?amount=12` gives an amount in BYTE.

## Why a rating cannot be faked (the checks every node runs, `seller.rating_check` + `seller.receipt_proof`)

1. The rating's signature must verify against `rater`, and `rater` must equal the receipt's `from`: only the payer's key
   can produce it.
2. The receipt inside must verify against its own `from` (the payer signed a payment of that number to `to`), and `to`
   must equal `seller`. A seller cannot rate itself (`from == to` is refused).
3. The payment must be real **here**: the ledger holds this very receipt (same signature) → «known»; or a checkpoint of
   the confirmers already settled the payer's number (`base[from].next > counter`) → «settled»: the number was spent,
   and a second version of it would be a provable double spend that blocks the key (mesh/fraud.py). A rating over
   another version of a number the ledger holds is «conflict» and never counted. A rating whose payment is not here
   yet waits in a bounded park (`PARK_MAX`, `PARK_S` = 7 days) and is checked again whenever receipts arrive
   (`Node._seller_recheck` from `_ledger_list` and `_accept_payment`).
4. The seller must have a card (on or off): a rating for an account that never said «I sell» waits in the park too.
5. One rating per receipt: a second rating of the same payment by the same key replaces the first (an edit), so a buyer
   cannot stack ratings on one payment. The profile shows the number of **different payers** next to the number of
   ratings, and a payment of at least one receipt (1 BYTE) is needed per rating.

Bought ratings over second devices therefore cost real payments to the seller (they come back to the same person) plus
the relay fees, and they show as «12 ratings from 3 buyers». What they do NOT cost is a fee into the network: a fee on
every rating (like the name fee, into the round reward) would make them cost for real. That is the owner's decision
(`RATING_FEE = 0` in `mesh/seller.py` is the hook; the report of task 6d91 asks it as a yes/no).

## Honest limits

- A device that never saw the payment and that no checkpoint settled yet does not count the rating (park, 7 days).
  With a settled checkpoint the «settled» path covers old payments as well.
- The words of a rating are public like the note of a payment; the rater shows as the first 8 characters of its account.
- Deals = receipts to the seller with a `sale:` reference in this device's ledger plus every rated receipt; payments
  to a seller without a request (a plain @name payment) count only once rated.
- Nothing is verified about the item itself: the seller's words, signed by the seller, shown to the buyer before paying.

## API (`docs/CORE-API.md` style, token like every other call)

| Call | Body | Answer |
|---|---|---|
| `GET /api/seller` | | `{on, nick, summary, requests: [{id, item, amount, t, link, paid: [{rid, amount, from, state, rated}]}], item_max, text_max, rating_fee}` |
| `POST /api/seller` | `{on}` | the same as GET (signs and spreads a new card) |
| `POST /api/seller/request` | `{amount: units digits or "", item}` | `{id, item, amount, t, link, paid: []}` (`link` is the QR text) |
| `POST /api/seller/preview` | `{text}` (QR text, link or @name) | `{name, account, request: {id, item, amount, link} \| null, amount, seller: summary, device, online, error?}`; nothing is paid |
| `POST /api/pay` | `{to, amount, gift, ref, request}` | as before; `request` = the QR text: checked (signature, made by the recipient's wallet, the amount it asks for), the receipt carries `sale:<r>` |
| `POST /api/seller/lookup` | `{account}` or `{name: "@x"}` | `summary = {account, on, since, ratings, stars, buyers, deals, histogram, recent: [{stars, text, item, t, rid, amount, rater}]}` |
| `POST /api/seller/rate` | `{rid, stars, text}` | `{ok, rating, summary}`; only for a payment of this wallet |

`/api/names/search` hits carry `seller` (the summary, only while the card says on); `/api/status` `payments_out` rows
carry `item`, `sale`, `to_account`, `rated`, `seller`; the events `sent` / `received` carry `item` and `sale`.

## Gossip

`seller_cards {cards, ratings}` on every fresh link (the newest `SYNC_MAX` = 400 of each) and for every new record
(checked by the receiver, passed on only when new); `seller_query {rid, owner, ttl}` / `seller_reply` when a buyer meets
a seller nobody here knows yet (the first scan of a code, 3 hops, like a name query). All three are network-bound
(`NET_BOUND`: a rating carries a receipt of one network).

## Tests

- `tests/test_seller.py`: records (card, request, link round trip, the plain Receive code, rating checks, forged
  ratings, the ledger proof, the store with park / replace / different buyers / deals / reload) and two real nodes
  (switch, request, preview, the refused wrong amount and foreign request, the payment with `sale:`, the rating's way
  to the seller, a forged rating parked, a changed rating, the lookup over the link, off again).
- App: `byte-app/tools/seller_test.py` (two real nodes, headless browser, every screen as a picture).
