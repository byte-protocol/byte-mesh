# BYTE over SMS (way "sms")

Research (11.12.2026)
- MMS is gone in the home country of the research: the mobile carrier and Salt since 10.1.2023, the mobile carrier since 17.3.2024. SMS stays. No source found for a 2026 change.
 (carrier help pages and a trade-press article of 2024-02-20)
- EU: Telekom and 1&1 (DE), O2 switch MMS off too; RCS is the successor (test.de). the mobile carrier has RCS; no public API for third-party apps (Google keeps it hidden).
- Google Play only allows SEND_SMS/RECEIVE_SMS for default SMS handlers (support.google.com/googleplay/android-developer/answer/9047303): side-load only, or become default SMS app.
- Costs: abo flat rates usually cover SMS in CH (+EU/UK), details per abo NOT verified; roaming SMS older source 25 Rp. Check the maintainer's abo first.

Design: see docstring of mesh/sms.py. Data SMS to port 9477, 124 bytes payload per segment, sealed and signed, XOR parity repairs one lost segment,
max 12 segments, daily limit, cost confirmation, numbers only local. Test: python -m unittest tests.test_sms.
Android: SmsWay.java compiles against android-34 (javac, no APK built, not run on a device). Node side: mesh.sms.SmsWay (outbox/inbox), tested with two simulated phones incl. a lost segment.
Node interface (this is how the phone app and the node meet; sealing, limits and parity stay in the node)
- GET /api/sms (state), GET /api/sms/out (frames waiting: number + base64 frame), POST /api/sms/in {frame}, /api/sms/send {to (sealer key), text}, /api/sms/number {to, number}, /api/sms/confirm.
- The way is off until "sms" is in Ways to connect (nearby allowed); then send needs a saved number, the confirmed cost and stays under cfg sms_per_day (20).
- Number check (audit 11.12.2026, since 15.12.2026 per home country, `mesh.numberplan.check` via `mesh.sms.check_number`): every device picks its own home country (app Settings > Calls, `POST /api/settings {"phone_home": "XX"}`, stored in `sms.json`); there is no factory home country, and without one no number is saved or used. With one, only ordinary numbers of that country pass, stored as E.164: foreign numbers, satellite/global codes (+870, +881 ...), short numbers and control characters (#*;,pw) never; premium/special/shared-cost prefixes are refused for the countries with a listed plan (CH positive list after the BAKOM plan; DE, AT, FR, IT, GB, ES, NL, BE, LI, US/CA block lists), other countries get the length check (E.164 at most 15 digits). Numbers saved for another country stay saved but are never used. Frames for other phones (anybody can text this number) are kept at most 200 (`RELAY_MAX`). Tests: `tests/test_sms.py::Sms::test_number_check_blocks_costly_numbers` (CH, DE, US, IT, JM, IN, no home), `test_foreign_frames_kept_bounded`.
- Android: SmsWay.pump polls /api/sms/out every 5 s while the app is open and sends each frame as data SMS; the receiver posts received frames to /api/sms/in (falls back to a spool when the node is down, at most 200 frames). The app asks for SEND_SMS/RECEIVE_SMS at start. APK builds with android/build.sh (test key, side-load only).
- Local port safety (audit fix 11.12.2026): while the node is down any other app could listen on 127.0.0.1:8480 and list numbers under /api/sms/out. Now every call is signed and the app sends only frames from a reply with the node's proof (`NodeAuth.java`, docs/INTERFACE.md); on top the phone itself sends only to full E.164 numbers outside the satellite/global ranges (the node already allows only the home country), at most 13 frames per round and 40 per day (`SmsWay.DAY_MAX`), whatever the node says. The page with the token is loaded only after the node proved itself; a different start token from another app needs the user's yes. Built with android/build.sh; not yet run on a phone.
- Tests: python -m unittest tests.test_sms tests.test_sms_node (12 tests: sealing, lost segment, tag, cost guard, number check, bounded relay list, two nodes, HTTP interface).

"NMS": no mobile service of that name exists in CH/DE/EU (web search 11.12.2026: no hit). Most likely MMS (picture messages): gone there, see above.

Costs (checked 11.12.2026, sources are price sheets, the maintainer's own plan is NOT known):
- the mobile carrier postpaid: SMS in CH included; abroad ~0.20-0.27 USD; prepaid basic 0.15 per SMS.
- Salt (price sheet Feb 2026): from CH abroad 0.49 USD per SMS, sent while roaming 0.99 USD; plans include SMS in CH and the EUROPE zone.
- the mobile carrier: a travel plan includes SMS in CH only, abroad at standard rate; Iconic Mobile unlimited SMS to all countries (factsheets on storyblok). No per-SMS price found for 2026.
- All phones of the maintainer carry the mobile carrier SIMs (memory sim-karten). Plan/tariff of the SIMs is not in any file or mail; only the mobile carrier or the the mobile carrier app tells it.

SIM facts for the test (from the assistant notes, not re-measured today):
- phone D "phone E": the mobile carrier business SIM, SMS receiving works (16.11.), sending not tried. Best candidate for the first test.
- phone C +1 555 0100: registered but no real SMS ever arrived, sending refused with IMS error 16 (26.11.): do not use until the mobile carrier fixed it.
- phone B (Alpine Linux): modem does not work under a custom Linux, no SMS possible there.
- Test plan: phone E sends max 5 data SMS to a second phone with the test APK, the maintainer confirms cost first.
Not done: device test (no phone reachable 11.12. 00:3x-00:50: adb offline, SSH channel refused, phone C/phone D not reachable via WireGuard, the laptop sees no USB device).
