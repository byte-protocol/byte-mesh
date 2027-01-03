"""Phone numbers per home country: the cost guard of the SMS way and the way «Phone call» (docs/SMS.md, docs/PHONE_CALL.md).

Every device picks its own home country (Settings > Calls in the app, POST /api/settings {"phone_home": "XX"}). There is no
factory home country: without one this node saves and dials no number at all. With one, only ordinary numbers of that
country pass, stored as E.164 (+<dial code><number>):
- foreign numbers never (roaming and international costs), satellite and global codes never (+870, +881 ...),
- premium and special numbers of the countries with a listed plan never (BLOCK below), short numbers never,
- for a country without a listed plan the length of the number is checked (E.164: at most 15 digits in all).
The dial codes are the same as in the app (byte-app ui/phone.js COUNTRIES), so both sides judge a number alike.
"""
import re

# ISO 3166-1 -> dial codes (several separated by commas). Members of the North American plan other than US/CA carry their
# area code, so a home in Jamaica never allows the United States and the other way round.
_CODES = """
AD:376 AE:971 AF:93 AG:1268 AI:1264 AL:355 AM:374 AO:244 AR:54 AS:1684 AT:43 AU:61 AW:297 AX:35818 AZ:994
BA:387 BB:1246 BD:880 BE:32 BF:226 BG:359 BH:973 BI:257 BJ:229 BM:1441 BN:673 BO:591 BQ:599 BR:55 BS:1242
BT:975 BW:267 BY:375 BZ:501 CA:1 CC:6189162 CD:243 CF:236 CG:242 CH:41 CI:225 CK:682 CL:56 CM:237 CN:86 CO:57
CR:506 CU:53 CV:238 CW:599 CX:6189164 CY:357 CZ:420 DE:49 DJ:253 DK:45 DM:1767 DO:1809,1829,1849 DZ:213 EC:593
EE:372 EG:20 ER:291 ES:34 ET:251 FI:358 FJ:679 FK:500 FM:691 FO:298 FR:33 GA:241 GB:44 GD:1473 GE:995 GF:594
GH:233 GI:350 GL:299 GM:220 GN:224 GP:590 GQ:240 GR:30 GT:502 GU:1671 GW:245 GY:592 HK:852 HN:504 HR:385 HT:509
HU:36 ID:62 IE:353 IL:972 IN:91 IO:246 IQ:964 IR:98 IS:354 IT:39 JM:1876 JO:962 JP:81 KE:254 KG:996 KH:855
KI:686 KM:269 KN:1869 KP:850 KR:82 KW:965 KY:1345 KZ:76,77 LA:856 LB:961 LC:1758 LI:423 LK:94 LR:231 LS:266
LT:370 LU:352 LV:371 LY:218 MA:212 MC:377 MD:373 ME:382 MG:261 MH:692 MK:389 ML:223 MM:95 MN:976 MO:853 MP:1670
MQ:596 MR:222 MS:1664 MT:356 MU:230 MV:960 MW:265 MX:52 MY:60 MZ:258 NA:264 NC:687 NE:227 NF:672 NG:234 NI:505
NL:31 NO:47 NP:977 NR:674 NU:683 NZ:64 OM:968 PA:507 PE:51 PF:689 PG:675 PH:63 PK:92 PL:48 PM:508 PR:1787,1939
PS:970 PT:351 PW:680 PY:595 QA:974 RE:262 RO:40 RS:381 RU:7 RW:250 SA:966 SB:677 SC:248 SD:249 SE:46 SG:65
SH:290 SI:386 SK:421 SL:232 SM:378 SN:221 SO:252 SR:597 SS:211 ST:239 SV:503 SX:1721 SY:963 SZ:268 TC:1649
TD:235 TG:228 TH:66 TJ:992 TK:690 TL:670 TM:993 TN:216 TO:676 TR:90 TT:1868 TV:688 TW:886 TZ:255 UA:380 UG:256
US:1 UY:598 UZ:998 VA:379 VC:1784 VE:58 VG:1284 VI:1340 VN:84 VU:678 WF:681 WS:685 YE:967 ZA:27 ZM:260 ZW:263
"""
DIALS = {k: d.split(",") for k, d in (e.split(":") for e in _CODES.split())}
NANP_OTHERS = sorted({d for k, ds in DIALS.items() for d in ds if d.startswith("1") and d != "1"})

# The prefix dialled before a national number inside the country ("0" where nothing else is listed). Countries whose
# numbers carry no such prefix take the national number as it is (Italy keeps the 0 of its landlines).
TRUNK = {"US": "1", "CA": "1", "RU": "8", "KZ": "8", "BY": "8", "LT": "8", "HU": "06"}
NO_TRUNK = {"IT", "ES", "PT", "GR", "DK", "NO", "IS", "LU", "MT", "CY", "EE", "LV", "SM", "VA", "MC", "AD", "PL", "CZ",
            "SG", "HK", "MO", "QA", "BH", "KW", "OM", "MX"}

# Countries with a listed plan: national number (after the dial code, without the trunk prefix) -> ordinary numbers
# only. ALLOW = positive list (everything else refused), BLOCK = premium/special/shared-cost prefixes refused.
ALLOW = {
    "CH": re.compile(r"^(?:2[1246-7]|3[1-4]|4[134]|5[256]|58|6[12]|7[1-9]|81|91|44)\d{7}$"),   # BAKOM plan
}
BLOCK = {
    "US": re.compile(r"^(?:900|976)"), "CA": re.compile(r"^(?:900|976)"),
    "DE": re.compile(r"^(?:900|137|118|180|19|11|12)"), "AT": re.compile(r"^(?:9[0-3]|118|8(?:10|20|21))"),
    "FR": re.compile(r"^(?:8[1-9]|118)"), "IT": re.compile(r"^(?:89|4\d|1)"), "GB": re.compile(r"^(?:9|87|84|118)"),
    "ES": re.compile(r"^(?:80[3-7]|90[5-7]|118)"), "NL": re.compile(r"^(?:90[069]|118)"), "BE": re.compile(r"^(?:70|90)"),
    "LI": re.compile(r"^(?:90)"),
}
LENGTH = {"US": (10, 10), "CA": (10, 10), "CH": (9, 9), "DE": (6, 13), "AT": (6, 13), "FR": (9, 9), "IT": (6, 11),
          "GB": (9, 10), "ES": (9, 9), "NL": (9, 9), "BE": (8, 9), "LI": (7, 7)}
GLOBAL = re.compile(r"^(?:800|808|870|871|872|873|874|878|881|882|883|888|979|991)")   # satellite, global, shared-cost


def home_ok(home) -> str:
    """-> the ISO code, or ValueError. Empty = no home country chosen yet."""
    h = str(home or "").strip().upper()
    if not h:
        raise ValueError("Choose your home country first (Settings > Calls): without it no number is used")
    if h not in DIALS:
        raise ValueError(f"unknown home country {h!r}")
    return h


def check(number, home) -> str:
    """-> E.164 for an ordinary number of the home country, otherwise ValueError.
    Accepts +<code>..., 00<code>... and the national notation of the home country."""
    h = home_ok(home)
    if not isinstance(number, str) or not re.fullmatch(r"[+\d\s().\-/]{1,30}", number.strip()):
        raise ValueError("phone number: only digits, spaces and + allowed")
    s = number.strip()
    z = re.sub(r"\D", "", s)
    dials = DIALS[h]
    trunk = "" if h in NO_TRUNK else TRUNK.get(h, "0")
    if s.startswith("+"):
        pass
    elif z.startswith("00"):
        z = z[2:]
    elif dials[0].startswith("1") and len(z) == 10:    # North American plan: 10 digits without the trunk 1
        z = "1" + z
    elif trunk and z.startswith(trunk):
        z = dials[0] + z[len(trunk):]
    elif not trunk and z:
        z = dials[0] + z
    else:
        raise ValueError("phone number without country code or trunk prefix")
    if GLOBAL.match(z):
        raise ValueError("satellite and global numbers are never used")
    d = next((d for d in sorted(dials, key=len, reverse=True) if z.startswith(d)), None)
    if d is None or (h in ("US", "CA") and any(z.startswith(o) for o in NANP_OTHERS)):
        raise ValueError("only numbers of your home country: no foreign or roaming costs")
    national = z[len(dials[0]):] if dials[0] == "1" else z[len(d):]
    if h not in NO_TRUNK and national.startswith("0"):   # "+41 (0)79 ..."
        national = national.lstrip("0")
    lo, hi = LENGTH.get(h, (6, 15 - len(d)))
    if not (lo <= len(national) <= hi) or len(d) + len(national) > 15:
        raise ValueError("not an ordinary number of your home country (length)")
    if h in ALLOW and not ALLOW[h].match(national):
        raise ValueError("not an ordinary landline/mobile number of your home country (premium/special/short blocked)")
    if h in BLOCK and BLOCK[h].match(national):
        raise ValueError("premium, special and shared-cost numbers are always blocked")
    return "+" + (dials[0] if dials[0] == "1" else d) + national
