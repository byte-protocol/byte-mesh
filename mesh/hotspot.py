"""BYTE hotspot: when no Wi-Fi with BYTE nodes is around, one device opens a Wi-Fi "BYTE-Mesh-XXXX" and the others join it.

- Naming is fixed (the Android app reproduces it): ssid_for(node id), passphrase_for(ssid).
- The rule is one pure function, decide(state) -> (action, ssid, reason), no I/O; see docs/HOTSPOT.md.
- Drivers per platform: WindowsDriver (Mobile Hotspot, never joins), LinuxDriver (NetworkManager + iw),
  WpaDriver (Linux without NetworkManager: wpa_cli + iw + hostapd, Ambio OS), TermuxDriver
  (the BYTE app does the hotspot on Android), NoDriver, FakeDriver (tests).
- Hotspot ticks every 5 s in the background, never raises; state in hotspot.json of the node's data dir.
- Own hotspot (share): a switch of its own (owner 11.12. 19:45): on = this device opens its hotspot now so others can
  join, off = it never opens one (it may still join or stay); unset = the automatic rule below decides.
- While the own hotspot is open, mesh/welcome.py serves a local welcome page with the app to download (never online).
- Open (owner 11.12. 21:50): BYTE's own hotspot has no password where the platform allows it (Linux hostapd,
  NetworkManager); the Windows Mobile Hotspot always needs WPA2 (8+ characters), there the password and a QR code are
  shown. Its name is changeable but always starts with "BYTE-" so devices see it is BYTE. Joiners use no password for a
  network the scan reports open, else the offered or computed one.
- Wi-Fi list (GET /api/wifi/scan) and a join on the user's tap (POST /api/wifi/join) reuse the same drivers.
- Offers: an Android phone that runs a LocalOnlyHotspot (random name and password) hands the credentials to its node
  (POST /api/hotspot/offer); a device that can join may join an offered network under the same rules.
- Lock (owner 15.12.2026): hotspot.json "lock": "<reason>" = the owner fixed the hotspot of this device on purpose (the PC
  hosts Hotspot-24 for the Laptop, the Laptop must never join a BYTE network). Then no switch of the app changes anything
  (enabled, share, name answer with the reason), BYTE never opens or closes a hotspot here, and the state carries
  `locked` so the switch says why instead of staying silent. Only the file lifts it.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from xml.sax.saxutils import escape as xml_escape

from . import welcome

PREFIX = "BYTE-Mesh-"         # the automatic name of a BYTE hotspot
BYTE_PREFIX = "BYTE-"         # every BYTE hotspot name starts with this (also a name the owner chose)
HOTSPOT_WORD = "BYTE"         # a BYTE hotspot whose platform insists on a password: the name says BYTE, the device's @name, the password
HOTSPOT_PASSWORD = "12345678"  # the one password of every such BYTE hotspot (owner 1.1.2027 15:39: the same everywhere, a simple
# eight-digit number, because guests only reach the BYTE welcome page anyway; 15:38: the order is fixed, «BYTE @name 12345678»,
# the @name is the wallet's free or bought handle, shortened when the 32 bytes of an SSID run out, BYTE and the password never)
SSID_MAX = 32                 # bytes an SSID may have
P2P_PREFIX = "DIRECT-"        # Android's Wi-Fi Direct group: the name must start with «DIRECT-xy» (two characters, no hyphen
# after them is demanded: WifiP2pConfig.Builder.setNetworkName checks ^DIRECT-[a-zA-Z0-9]{2}.*), so «BY» of BYTE are the xy:
# «DIRECT-BYTE @glen482913 12345678» (32 bytes). P2P_PREFIX_OLD = the classic form with its own two characters, the fallback.
P2P_PREFIX_OLD = "DIRECT-By-"
PW_NAME = re.compile(r"(?:BYTE(?: @\S+)? |Password: ?|PW: ?|Passwort: ?|Passwort |BYTE pw )(\d{8})(?!\d)")   # a name that carries
# its password: «BYTE @name 12345678» / «BYTE 12345678» (since 0.191) and the older «Password:…» (0.150-0.190), «PW:…» (0.148),
# «Passwort:…» / «Passwort …» (0.144-0.149), «BYTE pw …» (0.120-0.143): every reader takes them all, anywhere in the name
APP_HOST_TTL = 150          # the app's own hotspot (Android) counts as open while the app re-posts it (every 30 s)
TICK = 5                    # seconds between ticks (and re-scans while waiting)
NO_ROOT_PORTAL = ("Android without root: the system runs this hotspot's DHCP and DNS and no app may change them, so the "
                  "BYTE page cannot open by itself; with root the app sends the guests' DNS here. Guests open the page by "
                  "its address or the QR code.")   # the honest limit (docs/WELCOME.md «Limits»)
KNOWN_FOR = 600             # s a guest of the owner's hotspot counts as a device with the app after its last link here
RANK = {"fixed_parallel": 0, "fixed_exclusive": 1, "random": 2}
FAILED_FOR = 60             # a network we could not join is skipped this long
OFFER_TTL = 3600            # offers older than this are dropped
MAX_OFFERS = 20
CON_NAME = "byte-mesh"      # NetworkManager connection of our hotspot
LEAK_REASON = ("No own hotspot: on this device the system itself would give everyone who joins this device's internet "
               "directly, outside BYTE. Guests reach the internet only through BYTE (owner 21.12.2026).")
WAIT_HOST = "Looking for a BYTE network, opening one in"
# Why the own hotspot does not open next to the Wi-Fi (owner 15.12.2026: never sacrifice the uplink, say why in one line)
NO_AP = "This device's Wi-Fi chip cannot open a hotspot. BYTE only joins and your Wi-Fi stays as it is."
NO_PARALLEL = ("This device's Wi-Fi chip cannot stay on your Wi-Fi and open a hotspot at the same time, "
               "so BYTE keeps your Wi-Fi.")
NO_PARALLEL_CHANNEL = "Your Wi-Fi runs on a channel this device cannot share with a hotspot, so BYTE keeps your Wi-Fi."
MAC_REASON = ("macOS shares a hotspot only from a cable or another network, never from the Wi-Fi it is on, "
              "so BYTE keeps your Wi-Fi and only uses it.")
WIN_CAP = {   # Windows TetheringCapability for the current connection -> one plain line
    "DisabledByHardwareLimitation": ("This PC's Wi-Fi chip cannot open a Mobile Hotspot next to its current connection, "
                                     "so BYTE keeps your Wi-Fi."),
    "DisabledByGroupPolicy": "A rule of this PC (group policy) does not allow a Mobile Hotspot.",
    "DisabledByOperator": "The mobile operator does not allow sharing this connection as a hotspot.",
    "DisabledBySku": "This Windows edition has no Mobile Hotspot.",
    "DisabledBySystemCapability": "This PC has no Mobile Hotspot.",
}
GUARD_CHECKS = 3            # after opening a hotspot next to the Wi-Fi: check this many times that the Wi-Fi is still there
GUARD_GAP = 2               # seconds between those checks


class Locked(ValueError):
    """The owner locked the hotspot of this device (hotspot.json "lock"): the message is the reason."""


# ---------- naming (pure) ----------
def ssid_for(node_id: str) -> str:
    return PREFIX + node_id[:4].upper()


def passphrase_for(ssid: str) -> str:
    return "bytemesh-" + hashlib.sha256(("BYTE-Mesh-v1|" + ssid).encode()).hexdigest()[:16]


def digits_for(node_id: str) -> str:
    """The 8 digits a BYTE hotspot uses as its password where the platform insists on one (from the node id, stable)."""
    return f"{int(hashlib.sha256(('BYTE-pw-v1|' + node_id).encode()).hexdigest(), 16) % 10 ** 8:08d}"


def hotspot_name_for(nick=None, prefix: str = "") -> str:
    """The name of a BYTE hotspot where a password is a must (Windows, a phone without root): «BYTE @glen482913 12345678»
    (owner 1.1.2027 15:38: first BYTE, then the device's @name, then the password; the password is HOTSPOT_PASSWORD for
    every BYTE hotspot, 15:39). `prefix` = what the platform puts in front («DIRECT-» for a Wi-Fi Direct group); the whole
    name stays within the 32 bytes of an SSID: the @name is shortened first, BYTE and the password are always complete,
    and a name without room for a single character of the @name is «BYTE 12345678»."""
    label = str(nick or "").strip().lstrip("@").strip()
    label = "".join(ch for ch in label if ch.isprintable() and not ch.isspace())
    tail = " " + HOTSPOT_PASSWORD
    room = SSID_MAX - len((prefix + HOTSPOT_WORD + " @" + tail).encode("utf-8"))   # bytes left for the label itself
    while label and len(label.encode("utf-8")) > room:
        label = label[:-1]
    return prefix + HOTSPOT_WORD + (" @" + label if label else "") + tail


def p2p_name_for(nick=None) -> str:
    """The Wi-Fi Direct group name of a phone without root: «DIRECT-BYTE @glen482913 12345678» (the BY of BYTE are the two
    characters Android demands after DIRECT-)."""
    return hotspot_name_for(nick, P2P_PREFIX)


def pw_in_name(ssid):
    """The password a name carries, else None: «BYTE @name 12345678» / «BYTE 12345678» (0.191), also behind a platform's
    prefix («DIRECT-BYTE @name 12345678», «DIRECT-By-BYTE …»), and the older «Password:dddddddd» (0.150-0.190), «PW:…»,
    «Passwort:…», «Passwort …», «BYTE pw …» of nodes not yet updated."""
    m = PW_NAME.search(str(ssid or ""))
    return m.group(1) if m else None


def is_byte(ssid) -> bool:
    return str(ssid or "").startswith(BYTE_PREFIX) or pw_in_name(ssid) is not None


def clean_name(text) -> str:
    """The owner's hotspot name: printable, at most 32 bytes, always starting with "BYTE-"."""
    t = "".join(ch for ch in str(text or "") if ch.isprintable() and ch not in '"\\').strip()
    if not t:
        raise ValueError("hotspot name is empty")
    if not t.upper().startswith(BYTE_PREFIX.upper()):
        t = BYTE_PREFIX + t
    elif not t.startswith(BYTE_PREFIX):
        t = BYTE_PREFIX + t[len(BYTE_PREFIX):]
    while len(t.encode("utf-8")) > 32:
        t = t[:-1]
    if len(t) <= len(BYTE_PREFIX):
        raise ValueError("hotspot name is empty")
    return t


def _qr_escape(v: str) -> str:
    return "".join("\\" + c if c in '\\;,:"' else c for c in v)


def wifi_qr(ssid, passphrase=None) -> str:
    """Standard Wi-Fi QR text (phones' cameras join with it): open = T:nopass, else T:WPA with the password."""
    if not passphrase:
        return f"WIFI:T:nopass;S:{_qr_escape(ssid)};;"
    return f"WIFI:T:WPA;S:{_qr_escape(ssid)};P:{_qr_escape(passphrase)};;"


def percent_from_dbm(d: int) -> int:
    return int(max(0, min(100, 2 * (int(d) + 100))))


def host_delay(host_class: str, node_id: str) -> int:
    """Seconds to look for a BYTE network before hosting: better hosts first, the id spreads equal devices."""
    try:
        spread = int(node_id[:4], 16) % 10
    except ValueError:
        spread = 0
    return RANK.get(host_class, 0) * 15 + spread


def dbm_from_percent(p: int) -> int:
    return int(max(0, min(100, p)) / 2 - 100)


# ---------- the rule (pure) ----------
def decide(s: dict):
    """s: enabled, connected (ssid|None), peers (int), seen [(ssid, dbm)], host_class, own_ssid, node_id,
    search_s (seconds since the search started), hosting (bool), can_join (bool), why (the chip's own reason, optional),
    share (True = open the own hotspot now, False = never open one, None = automatic).
    Returns (action, ssid|None, reason); action: stay | wait | join | host | stop_host | idle."""
    hc, own, conn = s["host_class"], s["own_ssid"], s.get("connected")
    seen = [(n, d) for n, d in s.get("seen") or [] if n and n != own]
    share = s.get("share")
    if share:   # own hotspot switched on: open it now, whatever the automatic rule would do
        if s.get("hosting"):
            return "host", None, f"Your own hotspot {own} is open for others."
        if hc == "fixed_parallel" or (hc == "fixed_exclusive" and not conn):
            return "host", None, f"Opening your own hotspot {own}."
        if hc == "fixed_exclusive":
            return "wait", None, s.get("why") or NO_PARALLEL    # never leaves the Wi-Fi for the own hotspot
        return "wait", None, s.get("why") or NO_AP
    if share is False and s.get("hosting"):
        return "stop_host", None, "Own hotspot switched off, closing it."
    if not s.get("enabled", True):
        if s.get("hosting"):
            return "stop_host", None, "Hotspot switched off, closing it."
        return "idle", None, "Hotspot is switched off."
    fixed = hc in ("fixed_parallel", "fixed_exclusive")
    if s.get("hosting"):
        smaller = sorted(n for n, _ in seen if is_byte(n) and n < own)
        if fixed and smaller:
            if s.get("can_join") and not conn:
                return "join", smaller[0], f"Another BYTE hotspot ({smaller[0]}) is nearby, joining it."
            return "stop_host", None, f"Another BYTE hotspot ({smaller[0]}) is nearby, closing mine."
        return "host", None, f"Sharing the BYTE network {own}."
    if conn and s.get("peers", 0) > 0:
        return "stay", conn, f"Your Wi-Fi {conn} already has BYTE devices."
    if conn and is_byte(conn):
        return "stay", conn, f"Connected to the BYTE network {conn}."
    if seen and s.get("can_join") and not conn:
        best = sorted(seen, key=lambda x: (-x[1], x[0]))[0][0]
        return "join", best, f"Found the BYTE network {best}, joining it."
    if share is False:
        return "wait", None, "Own hotspot is off, looking for BYTE networks only."
    if hc not in RANK:
        return "wait", None, "This device cannot open a hotspot, still looking for one."
    if hc == "fixed_exclusive" and conn:
        return "wait", None, f"Connected to {conn}. " + (s.get("why") or NO_PARALLEL)
    if seen and not (fixed and all(is_byte(n) and n > own for n, _ in seen)):
        return "wait", None, "A BYTE hotspot is nearby, waiting for it."
    left = host_delay(hc, s.get("node_id", "")) - s.get("search_s", 0)
    if left > 0:
        return "wait", None, f"{WAIT_HOST} {int(round(left))} s."
    return "host", None, f"No BYTE network nearby, opening {own}."


# ---------- drivers ----------
def _run(cmd, timeout=15, env=None):
    """(returncode, stdout); never raises, never blocks longer than timeout. Outside Windows the tools answer in English
    (LC_ALL=C): a German nmcli says "ja" instead of "yes", and the device looked off its Wi-Fi (laptop 15.12.2026), so a
    chip that cannot do both would have opened its hotspot on the only interface and lost the Wi-Fi."""
    if env is None and os.name != "nt":
        env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=env,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return -1, ""


class Driver:
    name = "none"
    opens_open = False          # can host a network without a password
    os_internet = False         # the system itself passes its internet to everyone on the hotspot (NAT outside BYTE)

    def networks(self) -> list:
        """Wi-Fi list for the app: [{"ssid", "signal" (0-100 %), "secure", "connected"}]; never raises."""
        conn = self.connected()
        return [{"ssid": n, "signal": percent_from_dbm(d), "secure": True, "connected": n == conn} for n, d in self.scan()]

    def secure(self, ssid):
        """Does the last scan say this network needs a password? True / False / None (unknown)."""
        return getattr(self, "_secure", {}).get(ssid)

    def join_user(self, ssid, pw):
        """The user's own tap in the Wi-Fi list: (ok, error)."""
        return False, "Joining a Wi-Fi is not possible on this device."

    def foreign_secret(self):
        """Password of the owner's own hotspot (shown only in the local app so others can join), else None."""
        return None

    def caps(self) -> dict:
        """{host_class, can_join, present, reason}"""
        return {"host_class": "none", "can_join": False, "present": False, "reason": "No Wi-Fi control on this device."}

    def scan(self) -> list:
        return []

    def connected(self):
        return None

    def join(self, ssid, pw) -> bool:
        return False

    def host_start(self, ssid, pw) -> bool:
        return False

    def host_stop(self) -> bool:
        return True

    def restore(self, ssid) -> bool:
        """Bring the Wi-Fi `ssid` back after opening the hotspot took it away (the uplink guard in Hotspot._tick)."""
        return False

    def foreign(self):
        """Name of a hotspot this device runs that is not BYTE's (the owner's own), else None."""
        return None

    def hosting(self) -> bool:
        return False

    def hosting_ssid(self):
        """The name the running own hotspot really has (None = unknown): a hotspot left from an earlier run under an old
        name is closed and reopened under the current one."""
        return None


def iptables_bin():
    """The iptables that works on this kernel: phone B (kernel 4.9) has `iptables` = nf_tables, which fails with "Could
    not fetch rule set generation id", and `iptables-legacy`, which works (21.12.2026). None when neither answers."""
    for b in ("iptables-legacy", "iptables"):
        if _run([b, "-S", "FORWARD"], timeout=5)[0] == 0:
            return b
    return None


def guest_firewall(ifname, on):
    """HART (owner 21.12.2026 18:39): guests of the BYTE hotspot never reach this device's internet directly, only BYTE.
    The hotspot has no NAT; on top the kernel must not forward anything from the hotspot interface (FORWARD DROP).
    Returns True when the rule is in place (or removed); False when no working iptables is found."""
    ipt = iptables_bin()
    if not ipt:
        return False
    rule = ["FORWARD", "-i", ifname, "-j", "DROP"]
    if on:
        if _run([ipt, "-C", *rule], timeout=5)[0] != 0:
            return _run([ipt, "-I", *rule], timeout=5)[0] == 0
        return True
    while _run([ipt, "-C", *rule], timeout=5)[0] == 0:
        if _run([ipt, "-D", *rule], timeout=5)[0] != 0:
            break
    return True


class NoDriver(Driver):
    def __init__(self, reason="No Wi-Fi control on this device."):
        self.reason = reason

    def caps(self):
        return dict(Driver.caps(self), reason=self.reason)


class TermuxDriver(NoDriver):
    name = "termux"

    def __init__(self):
        super().__init__("The BYTE app does the hotspot on Android.")


class FakeDriver(Driver):
    """Tests: `air` is shared between fake devices: ssid -> {"pw", "dbm"}."""
    name = "fake"

    def __init__(self, air=None, host_class="fixed_exclusive", can_join=True, connected=None, dbm=-50, opens_open=True):
        self.air = air if air is not None else {}
        self.host_class, self.can_join, self.conn, self.dbm = host_class, can_join, connected, dbm
        self.opens_open = opens_open
        self.hosted = None
        self.calls = []

    def caps(self):
        return {"host_class": self.host_class, "can_join": self.can_join, "present": True, "reason": ""}

    def scan(self):
        self._secure = {n: bool(v.get("pw")) for n, v in self.air.items()}
        return [(n, v["dbm"]) for n, v in self.air.items() if n != self.hosted]

    def networks(self):
        conn = self.connected()
        return [{"ssid": n, "signal": percent_from_dbm(d), "secure": bool(self.air[n].get("pw")), "connected": n == conn}
                for n, d in self.scan()]

    def join_user(self, ssid, pw):
        self.calls.append(("join_user", ssid))
        v = self.air.get(ssid)
        if not v:
            return False, "Network not found."
        if (v.get("pw") or None) != (pw or None):
            return False, "Wrong password."
        self.conn = ssid
        return True, None

    def connected(self):
        if self.conn and self.conn not in self.air and is_byte(self.conn):
            self.conn = None    # the host went away
        return self.conn

    def join(self, ssid, pw):
        self.calls.append(("join", ssid))
        v = self.air.get(ssid)
        if not v or v["pw"] != pw or not self.can_join:
            return False
        self.conn = ssid
        return True

    def host_start(self, ssid, pw):
        self.calls.append(("host_start", ssid))
        if self.host_class == "none" or (self.host_class == "fixed_exclusive" and self.conn):
            return False
        self.hosted = ssid
        self.air[ssid] = {"pw": pw, "dbm": self.dbm}
        return True

    def host_stop(self):
        self.calls.append(("host_stop",))
        if self.hosted:
            self.air.pop(self.hosted, None)
        self.hosted = None
        return True

    def hosting(self):
        return self.hosted is not None

    def hosting_ssid(self):
        return self.hosted


# Windows Mobile Hotspot through WinRT (Windows PowerShell 5.1). Arguments come in env vars, output is one JSON line.
WIN_HELPER = r"""
$ErrorActionPreference = 'Stop'
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $m = [System.WindowsRuntimeSystemExtensions].GetMethods()
  $gen = ($m | ? { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
  $act = ($m | ? { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
  function AwaitOp($op, $t) { $k = $gen.MakeGenericMethod($t).Invoke($null, @($op)); if (-not $k.Wait(20000)) { throw 'timeout' }; $k.Result }
  function AwaitAct($a) { $k = $act.Invoke($null, @($a)); if (-not $k.Wait(20000)) { throw 'timeout' } }
  $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime]
  $null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime]
  $cp = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType=WindowsRuntime]::GetInternetConnectionProfile()
  if ($cp -eq $null) { '{"ok":false,"error":"no internet connection profile"}'; exit }
  $tm = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($cp)
  $cfg = $tm.GetCurrentAccessPointConfiguration()
  $out = @{ ok = $true; state = [string]$tm.TetheringOperationalState; ssid = $cfg.Ssid; pass = $cfg.Passphrase; clients = $tm.ClientCount }
  try { $out.cap = [string][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::GetTetheringCapabilityFromConnectionProfile($cp) } catch { }
  $cmd = $env:BYTE_HS_CMD
  if ($cmd -eq 'start' -or $cmd -eq 'configure') {
    $out.prev_ssid = $cfg.Ssid; $out.prev_pass = $cfg.Passphrase
    $cfg.Ssid = $env:BYTE_HS_SSID; $cfg.Passphrase = $env:BYTE_HS_PASS
    AwaitAct ($tm.ConfigureAccessPointAsync($cfg))
  }
  if ($cmd -eq 'start') { $r = AwaitOp ($tm.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]); $out.result = [string]$r.Status }
  if ($cmd -eq 'stop') { $r = AwaitOp ($tm.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult]); $out.result = [string]$r.Status }
  if ($cmd -ne 'status') { $out.state = [string]$tm.TetheringOperationalState; $out.ssid = $tm.GetCurrentAccessPointConfiguration().Ssid }
  $out | ConvertTo-Json -Compress
} catch { @{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress }
"""


def parse_netsh_networks(text: str) -> list:
    """`netsh wlan show networks mode=bssid` -> [(ssid, dbm)], strongest BSSID per SSID (signal is in %)."""
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"^SSID \d+\s*:\s?(.*)$", line.strip())
        if m:
            cur = m.group(1).strip()
            continue
        m = re.match(r"^Signal\s*:\s*(\d+)\s*%", line.strip())
        if m and cur:
            d = dbm_from_percent(int(m.group(1)))
            out[cur] = max(out.get(cur, -200), d)
    return [(n, d) for n, d in out.items() if n]


_OPEN_WORDS = ("open", "offen", "ouvert", "aperto", "abierta")
_NONE_WORDS = ("none", "keine", "aucun", "aucune", "nessuna", "ninguna", "")


def parse_netsh_full(text: str) -> list:
    """`netsh wlan show networks mode=bssid` -> [{"ssid", "signal" %, "secure"}], strongest BSSID per SSID.
    Works with English and German output (Authentication/Authentifizierung, Encryption/Verschl\u00fcsselung)."""
    out, order, cur = {}, [], None
    for line in text.splitlines():
        t = line.strip()
        m = re.match(r"^SSID \d+\s*:\s?(.*)$", t)
        if m:
            cur = m.group(1).strip()
            if cur and cur not in out:
                out[cur] = {"ssid": cur, "signal": 0, "auth": "", "enc": None}
                order.append(cur)
            continue
        if not cur or cur not in out:
            continue
        m = re.match(r"^(Authentication|Authentifizierung)\s*:\s*(.*)$", t)
        if m:
            out[cur]["auth"] = m.group(2).strip().lower()
            continue
        m = re.match(r"^(Encryption|Verschl\S*sselung)\s*:\s*(.*)$", t)
        if m:
            out[cur]["enc"] = m.group(2).strip().lower()
            continue
        m = re.match(r"^Signal\s*:\s*(\d+)\s*%", t)
        if m:
            out[cur]["signal"] = max(out[cur]["signal"], int(m.group(1)))
    res = []
    for n in order:
        e = out[n]
        open_ = e["auth"] in _OPEN_WORDS and (e["enc"] is None or e["enc"] in _NONE_WORDS)
        res.append({"ssid": n, "signal": e["signal"], "secure": not open_})
    return res


def windows_profile_xml(ssid: str, pw=None) -> str:
    """WLAN profile for `netsh wlan add profile`: open (no password) or WPA2-Personal; connection mode manual, so
    Windows never switches to it by itself later."""
    name = xml_escape(ssid)
    sec = ("<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX>"
           "</authEncryption>") if not pw else (
          "<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX>"
          "</authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
          f"<keyMaterial>{xml_escape(pw)}</keyMaterial></sharedKey>")
    return ('<?xml version="1.0"?>\n<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
            f"<name>{name}</name><SSIDConfig><SSID><hex>{ssid.encode('utf-8').hex().upper()}</hex><name>{name}</name></SSID>"
            "</SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
            f"<MSM><security>{sec}</security></MSM></WLANProfile>")


def parse_netsh_interfaces(text: str):
    """`netsh wlan show interfaces` -> connected ssid or None (the SSID line exists only while connected)."""
    for line in text.splitlines():
        m = re.match(r"^\s*SSID\s*:\s?(.*)$", line)
        if m and m.group(1).strip():
            return m.group(1).strip()
    return None


class WindowsDriver(Driver):
    """Scan read-only with netsh; host with the Windows Mobile Hotspot; never joins (the PC keeps its own Wi-Fi).
    The Mobile Hotspot is used only while it is off or already ours; the owner's settings are put back on stop."""
    os_internet = True          # the Mobile Hotspot always shares the internet connection profile (ICS), outside BYTE
    name = "windows"

    def __init__(self, state_path=None, ps="powershell.exe"):
        self.ps = ps
        self.state_path = state_path        # where the owner's hotspot settings are kept while ours is configured
        self.own_ssid = None
        self._st, self._st_t = None, 0

    def helper(self, cmd="status", ssid="", pw="", timeout=15):
        env = dict(os.environ, BYTE_HS_CMD=cmd, BYTE_HS_SSID=ssid, BYTE_HS_PASS=pw)
        code, out = _run([self.ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WIN_HELPER],
                         timeout=timeout, env=env)
        try:
            return json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "error": "helper gave no answer" if code else "unreadable answer"}

    def status(self, max_age=4):
        if self._st is None or time.time() - self._st_t > max_age:
            self._st, self._st_t = self.helper("status"), time.time()
        return self._st

    def _ours(self, st):
        return is_byte(st.get("ssid"))

    def caps(self):
        st = self.status(25)
        if not st.get("ok"):
            return {"host_class": "none", "can_join": False, "present": True,
                    "reason": "Mobile hotspot not available (" + str(st.get("error", "?"))[:60] + ")."}
        if st.get("state") != "Off" and not self._ours(st):
            return {"host_class": "none", "can_join": False, "present": True,
                    "reason": f"Mobile hotspot busy ({st.get('ssid')})."}
        cap = str(st.get("cap") or "Enabled")   # Windows' own answer for the current connection (Wi-Fi or cable)
        if cap != "Enabled" and st.get("state") == "Off":
            return {"host_class": "none", "can_join": False, "present": True, "parallel": False,
                    "reason": WIN_CAP.get(cap, f"Windows does not allow a Mobile Hotspot here ({cap[:40]}).")}
        # the Mobile Hotspot runs next to the PC's own Wi-Fi (a virtual Wi-Fi Direct adapter); the guard checks it
        return {"host_class": "fixed_parallel", "can_join": False, "present": True, "parallel": True, "reason": ""}

    def scan(self):
        _, out = _run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=10)
        self._secure = {e["ssid"]: e["secure"] for e in parse_netsh_full(out)}
        return parse_netsh_networks(out)

    def networks(self):
        _, out = _run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=10)
        conn = self.connected()
        return [dict(e, connected=e["ssid"] == conn) for e in parse_netsh_full(out)]

    def connected(self):
        _, out = _run(["netsh", "wlan", "show", "interfaces"], timeout=10)
        return parse_netsh_interfaces(out)

    def join(self, ssid, pw):
        return False      # never by the automatic: the PC must not leave its Wi-Fi

    def restore(self, ssid):
        if not ssid or '"' in ssid:
            return False
        return _run(["netsh", "wlan", "connect", f"name={ssid}"], timeout=20)[0] == 0

    def join_user(self, ssid, pw):
        """Only on the user's tap in the Wi-Fi list: a profile (open or WPA2, connection mode manual) via netsh, then
        connect. A secure network without a password given: connect with the profile Windows already has."""
        if '"' in ssid:
            return False, "This network name cannot be used here."
        if pw or not self.secure(ssid):
            fd, path = tempfile.mkstemp(suffix=".xml", prefix="byte-wlan-")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(windows_profile_xml(ssid, pw))
                code, out = _run(f'netsh wlan add profile filename="{path}" user=current', timeout=15)
            finally:
                try:
                    os.remove(path)        # the password is in the file only for this moment
                except OSError:
                    pass
            if code != 0:
                return False, "Windows did not take the network profile."
        code, out = _run(f'netsh wlan connect name="{ssid}"', timeout=15)
        if code != 0:
            return False, "Password needed." if not pw and self.secure(ssid) else "Windows could not connect."
        for _ in range(10):
            if self.connected() == ssid:
                return True, None
            time.sleep(1)
        return False, "No connection after 10 s (wrong password?)."

    def _save_prev(self, st):
        if not self.state_path or is_byte(st.get("prev_ssid")) or not st.get("prev_ssid"):
            return
        try:
            with open(self.state_path, "w", encoding="utf-8") as f:
                json.dump({"ssid": st["prev_ssid"], "pass": st.get("prev_pass") or ""}, f)
            try:
                os.chmod(self.state_path, 0o600)
            except OSError:
                pass
        except OSError:
            pass

    def host_start(self, ssid, pw):
        st = self.status(0)
        if not st.get("ok") or (st.get("state") != "Off" and not self._ours(st)):
            return False          # busy with the owner's hotspot: never touch it
        if st.get("state") == "On" and st.get("ssid") == ssid:
            return True
        r = self.helper("start", ssid, pw, timeout=40)
        self._save_prev(r)
        self._st = None
        return bool(r.get("ok")) and r.get("result") == "Success"

    def host_stop(self):
        st = self.status(0)
        if not st.get("ok") or not self._ours(st):
            return True           # not ours: leave it alone
        ok = True
        if st.get("state") != "Off":
            r = self.helper("stop", timeout=40)
            ok = bool(r.get("ok")) and r.get("result") == "Success"
        prev = None
        if self.state_path and os.path.exists(self.state_path):
            try:
                with open(self.state_path, encoding="utf-8") as f:
                    prev = json.load(f)
            except (OSError, ValueError):
                prev = None
        if ok and prev and prev.get("ssid"):   # put the owner's name and password back
            r = self.helper("configure", prev["ssid"], prev.get("pass", ""), timeout=40)
            if r.get("ok"):
                try:
                    os.remove(self.state_path)
                except OSError:
                    pass
        self._st = None
        return ok

    def hosting(self):
        st = self.status()
        return bool(st.get("ok")) and st.get("state") == "On" and self._ours(st)

    def hosting_ssid(self):
        """The name the Mobile Hotspot runs under: a "BYTE pw …" or "Passwort …" left from before is reopened as "PW:…"."""
        st = self.status()
        return st.get("ssid") if st.get("ok") and st.get("state") == "On" else None

    def foreign(self):
        st = self.status()
        return st.get("ssid") if st.get("ok") and st.get("state") == "On" and not self._ours(st) else None

    def foreign_secret(self):
        st = self.status()
        return (st.get("pass") or None) if self.foreign() else None


def parse_iw_list(text: str) -> dict:
    """`iw list` -> {"ap", "ap_with_managed", "channels", "no_ap_mhz"} (first wiphy).
    ap: the chip can be an access point at all; ap_with_managed: one of its "valid interface combinations" holds a client
    (managed) and an AP at the same time; channels: how many different channels that combination allows (1 = the hotspot
    must use the channel of the connected Wi-Fi, 0 = no such combination); no_ap_mhz: frequencies where the chip may not
    send first ("no IR", "radar detection"), so no hotspot can open there. A driver without combinations ("interface
    combinations are not supported", Broadcom wl) can do only one interface: never both."""
    modes, combos, sect, cur, no_ap = set(), [], None, None, set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("Wiphy ") and (modes or combos):
            break
        if line.endswith(":") and not line.startswith("*"):
            sect = line[:-1].lower()
            continue
        if sect == "frequencies" and line.startswith("*"):
            m = re.match(r"\*\s*(\d+)(?:\.\d+)?\s*MHz", line)
            if m and ("no IR" in line or "radar detection" in line or "disabled" in line):
                no_ap.add(int(m.group(1)))
            continue
        if sect == "supported interface modes":
            if line.startswith("*"):
                modes.add(line[1:].strip())
            else:
                sect = None
        elif sect == "valid interface combinations":
            if line.startswith("*"):
                cur = line[1:]
                combos.append(cur)
            elif line.startswith(("total", "#")) or "<=" in line:
                combos[-1] = combos[-1] + " " + line if combos else line
            else:
                sect = None
    both, channels = False, 0
    for c in combos:
        groups = [(set(x.strip() for x in g.split(",")), int(n)) for g, n in re.findall(r"#\{([^}]*)\}\s*<=\s*(\d+)", c)]
        t = re.search(r"total\s*<=\s*(\d+)", c)
        total = int(t.group(1)) if t else sum(n for _, n in groups)
        ch = re.search(r"#channels\s*<=\s*(\d+)", c)
        for i, (gm, nm) in enumerate(groups):
            for j, (ga, na) in enumerate(groups):
                if "managed" in gm and "AP" in ga and total >= 2 and (i != j or na >= 2):
                    both = True
                    channels = max(channels, int(ch.group(1)) if ch else 1)
    return {"ap": "AP" in modes, "ap_with_managed": both, "channels": channels, "no_ap_mhz": sorted(no_ap)}


def channel_of(mhz) -> int:
    """Wi-Fi channel of a frequency in MHz (2.4 and 5 GHz; 0 = unknown or 6 GHz)."""
    try:
        f = int(float(mhz))
    except (TypeError, ValueError):
        return 0
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5150 <= f <= 5895:
        return (f - 5000) // 5
    return 0


def parse_iw_link(text: str) -> dict:
    """`iw dev X link` -> {"ssid", "mhz"} of the connected Wi-Fi ({} when not connected)."""
    if "Connected to" not in text:
        return {}
    out = {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("SSID:"):
            out["ssid"] = line[5:].strip()
        elif line.startswith("freq:"):
            try:
                out["mhz"] = int(float(line[5:].strip()))
            except ValueError:
                pass
    return out


def parallel_block(mhz, no_ap_mhz=()) -> str:
    """Why a hotspot next to the connected Wi-Fi cannot open on its channel ("" = it can). The chip has one radio: the
    hotspot must share the channel of the Wi-Fi, and on radar (DFS) or no-IR channels nobody may open an access point."""
    ch = channel_of(mhz)
    if not ch:
        return NO_PARALLEL_CHANNEL
    if int(mhz) in set(no_ap_mhz) or 52 <= ch <= 144:
        return (f"Your Wi-Fi runs on channel {ch}, a radar channel where no hotspot may open; "
                "BYTE keeps your Wi-Fi.")
    return ""


def nm_split(line: str) -> list:
    """One line of `nmcli -t` output: fields split at unescaped colons, "\\:" and "\\\\" unescaped."""
    out, cur, i = [], [], 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if c == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def parse_nmcli_list(text: str) -> list:
    """`nmcli -t -f SSID,SIGNAL,SECURITY,ACTIVE dev wifi list` -> [{"ssid", "signal" %, "secure", "connected"}]."""
    best = {}
    for line in text.splitlines():
        p = nm_split(line)
        if len(p) < 4 or not p[0] or not p[1].isdigit():
            continue
        e = best.get(p[0])
        sec = p[2].strip() not in ("", "--")
        if e is None or int(p[1]) > e["signal"]:
            best[p[0]] = {"ssid": p[0], "signal": int(p[1]), "secure": sec,
                          "connected": (e or {}).get("connected", False) or p[3] == "yes"}
        elif p[3] == "yes":
            e["connected"] = True
    return list(best.values())


class LinuxDriver(Driver):
    """NetworkManager (nmcli) + iw. While connected, a parallel hotspot runs on a second interface (bytemesh0).
    The BYTE hotspot is open (no password): a plain AP connection without wifi-sec. Address 10.42.0.1; with dnsmasq or
    busybox udhcpd present NetworkManager only sets the address (ipv4 manual, no NAT: no free internet for visitors) and
    BYTE hands out the addresses with the hotspot address as router and DNS (captive portal, mesh/welcome.py); without
    them NetworkManager's shared mode runs (its own DNS on port 53 and NAT), then there is no portal."""
    name = "linux"
    VIF = "bytemesh0"
    ADDR = "10.42.0.1"
    opens_open = True

    def __init__(self, run_dir=None):
        self._caps = None
        self.run_dir = run_dir or ("/run/byte-hotspot" if os.path.isdir("/run") else "/tmp/byte-hotspot")

    def _dev(self):
        _, out = _run(["nmcli", "-t", "-f", "DEVICE,TYPE", "dev"], timeout=10)
        for line in out.splitlines():
            p = line.split(":")
            if len(p) >= 2 and p[1] == "wifi" and p[0] != self.VIF:
                return p[0]
        return None

    def caps(self):
        if self._caps is None:
            code, out = _run(["iw", "list"], timeout=10)
            nm, _ = _run(["nmcli", "-v"], timeout=10)
            if code != 0 or nm != 0:
                return {"host_class": "none", "can_join": False, "present": False,
                        "reason": "No NetworkManager or iw on this device."}
            c = parse_iw_list(out)
            self._iw = c
            hc = "fixed_parallel" if c["ap"] and c["ap_with_managed"] else "fixed_exclusive" if c["ap"] else "none"
            self._caps = {"host_class": hc, "can_join": True, "present": True, "parallel": hc == "fixed_parallel",
                          "same_channel": c["channels"] == 1,
                          "reason": NO_AP if hc == "none" else NO_PARALLEL if hc == "fixed_exclusive" else ""}
        return self._caps

    def _link(self, dev):
        """{"ssid", "mhz"} of the Wi-Fi the client interface is on."""
        return parse_iw_link(_run(["iw", "dev", dev, "link"], timeout=10)[1]) if dev else {}

    def _uplink_con(self, dev):
        """NetworkManager connection that holds the client interface (to bring it back if the hotspot took it)."""
        _, out = _run(["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"], timeout=10)
        for line in out.splitlines():
            p = nm_split(line)
            if len(p) >= 2 and p[1] == dev and p[0] != CON_NAME:
                return p[0]
        return None

    def _parallel_vif(self):
        """Prepare the second interface for a hotspot next to the connected Wi-Fi: (ifname, [band/channel settings]) or
        (None, []) with last_error saying why not. The chip has one radio, so the hotspot takes the channel of the Wi-Fi."""
        dev = self._dev()
        if not dev:
            self.last_error = "No Wi-Fi interface found."
            return None, []
        link = self._link(dev)
        if link.get("mhz"):
            why = parallel_block(link["mhz"], getattr(self, "_iw", {}).get("no_ap_mhz", ()))
            if why:
                self.last_error = why
                return None, []
        self._uplink = (link.get("ssid") or self.connected(), self._uplink_con(dev))
        _run(["iw", "dev", dev, "interface", "add", self.VIF, "type", "__ap"], timeout=10)
        ch = channel_of(link.get("mhz"))
        if not ch:
            return self.VIF, []
        return self.VIF, ["802-11-wireless.band", "a" if ch > 14 else "bg", "802-11-wireless.channel", str(ch)]

    def restore(self, ssid):
        name = (getattr(self, "_uplink", None) or (None, None))[1] or ssid
        return bool(name) and _run(["nmcli", "con", "up", "id", name], timeout=45)[0] == 0

    def networks(self):
        _, out = _run(["nmcli", "-t", "-f", "SSID,SIGNAL,SECURITY,ACTIVE", "dev", "wifi", "list", "--rescan", "auto"], timeout=20)
        return parse_nmcli_list(out)

    def scan(self):
        nets = self.networks()
        self._secure = {e["ssid"]: e["secure"] for e in nets}
        return [(e["ssid"], dbm_from_percent(e["signal"])) for e in nets]

    def connected(self):
        _, out = _run(["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"], timeout=10)
        for line in out.splitlines():
            if line.startswith("yes:"):
                return line[4:].replace("\\:", ":") or None
        return None

    def join(self, ssid, pw):
        code, _ = _run(["nmcli", "dev", "wifi", "connect", ssid] + (["password", pw] if pw else []), timeout=45)
        return code == 0

    def join_user(self, ssid, pw):
        if self.join(ssid, pw):
            return True, None
        return False, "Password needed." if not pw and self.secure(ssid) else "Could not connect (wrong password?)."

    def host_start(self, ssid, pw):
        if pw:   # a password was asked for: NetworkManager's own hotspot command
            self.last_error = ""
            cmd = ["nmcli", "dev", "wifi", "hotspot", "ssid", ssid, "password", pw, "con-name", CON_NAME]
            if self.connected():
                vif, chan = self._parallel_vif()
                if not vif:
                    return False
                cmd += ["ifname", vif] + (["band", chan[1], "channel", chan[3]] if chan else [])
            return _run(cmd, timeout=45)[0] == 0
        self.last_error = ""
        ifname, chan = self._dev(), []
        if self.connected():      # keep the own Wi-Fi: second interface on its channel (only fixed_parallel gets here)
            ifname, chan = self._parallel_vif()
        if not ifname:
            return False
        dhcp = self._dhcp_cmd(ifname)
        ip4 = (["ipv4.method", "manual", "ipv4.addresses", f"{self.ADDR}/24"] if dhcp else ["ipv4.method", "shared"])
        _run(["nmcli", "con", "delete", CON_NAME], timeout=15)
        code, _ = _run(["nmcli", "con", "add", "type", "wifi", "ifname", ifname, "con-name", CON_NAME, "autoconnect", "no",
                        "ssid", ssid, "802-11-wireless.mode", "ap"] + (chan or ["802-11-wireless.band", "bg"])
                       + ["ipv6.method", "ignore"] + ip4,
                       timeout=20)
        if code != 0 or _run(["nmcli", "con", "up", CON_NAME], timeout=45)[0] != 0:
            _run(["nmcli", "con", "delete", CON_NAME], timeout=15)
            return False
        if dhcp:
            _run(dhcp, timeout=10)
            self.guest_fw = guest_firewall(ifname, True)   # no forwarding from the hotspot: guests reach only BYTE
            self.fw_if = ifname
        return True

    @property
    def os_internet(self):
        """Without dnsmasq/udhcpd NetworkManager's shared mode runs: NAT to the own uplink for everyone who joins."""
        return self._dhcp_tool() is None

    def _dhcp_tool(self):
        if not hasattr(self, "_dhcp_seen"):   # looked up once per run (the tick asks every 5 s)
            self._dhcp_seen = ("dnsmasq" if _run(["dnsmasq", "--version"], timeout=5)[0] == 0 else
                               "udhcpd" if _run(["udhcpd", "-h"], timeout=5)[0] in (0, 1) else None)
        return self._dhcp_seen

    def _dhcp_cmd(self, ifname):
        """DHCP for the open hotspot without NAT: dnsmasq (DHCP only, port 0) or busybox udhcpd; router and DNS = us."""
        os.makedirs(self.run_dir, exist_ok=True)
        net = self.ADDR.rsplit(".", 1)[0]
        pid = os.path.join(self.run_dir, "dhcp.pid")
        if _run(["dnsmasq", "--version"], timeout=5)[0] == 0:
            return ["dnsmasq", "--port=0", f"--interface={ifname}", "--bind-interfaces", f"--dhcp-range={net}.10,{net}.60,1h",
                    f"--dhcp-option=3,{self.ADDR}", f"--dhcp-option=6,{self.ADDR}", f"--pid-file={pid}", "--conf-file=/dev/null"]
        if _run(["udhcpd", "-h"], timeout=5)[0] in (0, 1):
            conf = os.path.join(self.run_dir, "udhcpd-nm.conf")
            with open(conf, "w", encoding="utf-8") as f:
                f.write(f"start {net}.10\nend {net}.60\ninterface {ifname}\noption subnet 255.255.255.0\n"
                        f"option router {self.ADDR}\noption dns {self.ADDR}\npidfile {pid}\n"
                        f"lease_file {os.path.join(self.run_dir, 'udhcpd-nm.leases')}\n")
            return ["udhcpd", conf]
        return None

    def host_stop(self):
        try:
            with open(os.path.join(self.run_dir, "dhcp.pid")) as f:
                os.kill(int(f.read().strip()), 15)
        except (OSError, ValueError):
            pass
        code, _ = _run(["nmcli", "con", "down", CON_NAME], timeout=20)
        _run(["nmcli", "con", "delete", CON_NAME], timeout=15)
        _run(["iw", "dev", self.VIF, "del"], timeout=10)
        if getattr(self, "fw_if", None):
            guest_firewall(self.fw_if, False)
            self.fw_if = None
        return code == 0

    def hosting(self):
        _, out = _run(["nmcli", "-t", "-f", "NAME", "con", "show", "--active"], timeout=10)
        return CON_NAME in out.splitlines()


def parse_wpa_scan(text: str) -> list:
    """`wpa_cli scan_results` (bssid / freq / signal dBm / flags / ssid) -> [(ssid, dbm)], strongest per name."""
    best = {}
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) >= 5 and p[4] and re.fullmatch(r"-?\d+", p[2].strip()):
            best[p[4]] = max(best.get(p[4], -200), int(p[2]))
    return list(best.items())


def parse_wpa_list(text: str) -> list:
    """`wpa_cli scan_results` -> [{"ssid", "signal" %, "secure"}], strongest per name (flags WPA/RSN/WEP/SAE = secure)."""
    best = {}
    for line in text.splitlines():
        p = line.split("\t")
        if len(p) >= 5 and p[4] and re.fullmatch(r"-?\d+", p[2].strip()):
            sig = percent_from_dbm(int(p[2]))
            sec = any(w in p[3] for w in ("WPA", "RSN", "WEP", "SAE"))
            if p[4] not in best or sig > best[p[4]]["signal"]:
                best[p[4]] = {"ssid": p[4], "signal": sig, "secure": sec}
    return list(best.values())


def parse_wpa_status(text: str) -> dict:
    return dict(l.split("=", 1) for l in text.splitlines() if "=" in l)


class WpaDriver(Driver):
    """Linux without NetworkManager (Ambio OS on the Phone B): wpa_supplicant owns the Wi-Fi, scan/join via wpa_cli,
    hosting via hostapd on a second interface (bytemesh0) only, so the own Wi-Fi stays. A joined BYTE network is added
    to the running wpa_supplicant only (never saved). MediaTek wmt chips (/dev/wmtWifi) have no AP in their nl80211
    interface combinations (`iw dev wlan0 interface add … type __ap` -> EINVAL); their AP comes from the driver itself:
    writing "A" to /dev/wmtWifi adds the interface ap0 (type AP) next to the station, verified on the Phone B 12.12.2026
    without an oops; hostapd then runs on ap0. Opt-in only (BYTE_HOTSPOT_MTK_AP=1): no second device has joined such a
    hotspot yet, so the Phone B keeps joining BYTE hotspots by default."""
    name = "wpa"
    VIF = "bytemesh0"
    MTK = "/dev/wmtWifi"
    MTK_VIF = "ap0"
    ADDR = "192.168.72.1"
    opens_open = True

    def __init__(self, dev=None, run_dir=None, mtk_ap=False):
        self._caps = None
        self.dev = dev or self._find_dev()
        self.run_dir = run_dir or ("/run/byte-hotspot" if os.path.isdir("/run") else "/tmp/byte-hotspot")
        self.net_id = None
        self.mtk_ap = bool(mtk_ap)   # node config "hotspot_mtk_ap": true (phone B, 21.12.2026) or BYTE_HOTSPOT_MTK_AP=1

    @staticmethod
    def _find_dev():
        try:
            for n in sorted(os.listdir("/sys/class/net")):
                if os.path.isdir(f"/sys/class/net/{n}/wireless") and n not in (WpaDriver.VIF, WpaDriver.MTK_VIF, "p2p0"):
                    return n
        except OSError:
            pass
        return "wlan0"

    def _cli(self, *args, timeout=8):
        return _run(["wpa_cli", "-i", self.dev, *args], timeout=timeout)

    def restore(self, ssid):
        return self._cli("reconnect")[0] == 0

    def _mtk_ap(self):
        """MediaTek: the driver adds ap0 (type AP) when "A" is written to /dev/wmtWifi; the station on wlan0 stays."""
        if not os.path.isdir(f"/sys/class/net/{self.MTK_VIF}"):
            try:
                with open(self.MTK, "w") as f:
                    f.write("A")
            except OSError:
                return False
            for _ in range(12):
                if os.path.isdir(f"/sys/class/net/{self.MTK_VIF}"):
                    break
                time.sleep(0.5)
        if os.path.isdir(f"/sys/class/net/{self.MTK_VIF}"):
            self.VIF = self.MTK_VIF
            return True
        return False

    def caps(self):
        if self._caps is None:
            iw, out = _run(["iw", "list"], timeout=10)
            st, _ = self._cli("status")
            if iw != 0 or st != 0:
                missing = ", ".join(n for n, c in (("iw", iw), ("wpa_supplicant/wpa_cli", st)) if c != 0)
                return {"host_class": "none", "can_join": False, "present": False,
                        "reason": f"Wi-Fi control missing on this device ({missing})."}
            c = parse_iw_list(out)
            hostapd = _run(["hostapd", "-v"], timeout=5)[0] in (0, 1)   # hostapd -v exits 1 after the version
            mtk = os.path.exists(self.MTK)
            mtk_on = mtk and (os.environ.get("BYTE_HOTSPOT_MTK_AP") == "1" or self.mtk_ap)
            if mtk and not mtk_on:
                why = "Hotspot on this MediaTek Wi-Fi is not enabled yet, this device joins BYTE hotspots instead."
            elif mtk and self._mtk_ap():
                why = "" if hostapd else "hostapd is missing, this device joins BYTE hotspots instead."
            elif mtk:
                why = "The MediaTek Wi-Fi did not open its AP interface, this device joins BYTE hotspots instead."
            elif not c["ap"]:
                why = NO_AP
            elif not c["ap_with_managed"]:   # wpa_supplicant keeps the only interface: no hotspot at all, only joining
                why = "The Wi-Fi chip has no second interface for a hotspot, this device joins BYTE hotspots instead."
            elif not hostapd:
                why = "hostapd is missing, this device joins BYTE hotspots instead."
            else:
                why = ""
            self._caps = {"host_class": "none" if why else "fixed_parallel", "can_join": True, "present": True,
                          "reason": why}
        return self._caps

    def scan(self):
        self._cli("scan")          # FAIL-BUSY is fine: the last results are read anyway
        out = self._cli("scan_results")[1]
        self._secure = {e["ssid"]: e["secure"] for e in parse_wpa_list(out)}
        return parse_wpa_scan(out)

    def networks(self):
        self._cli("scan")
        out = self._cli("scan_results")[1]
        self._secure = {e["ssid"]: e["secure"] for e in parse_wpa_list(out)}
        conn = self.connected()
        return [dict(e, connected=e["ssid"] == conn) for e in parse_wpa_list(out)]

    def join_user(self, ssid, pw):
        if self.join(ssid, pw):
            return True, None
        return False, "Password needed." if not pw and self.secure(ssid) else "Could not connect (wrong password?)."

    def connected(self):
        s = parse_wpa_status(self._cli("status")[1])
        return (s.get("ssid") or None) if s.get("wpa_state") == "COMPLETED" else None

    def join(self, ssid, pw):
        code, nid = self._cli("add_network")
        nid = nid.strip()
        if code != 0 or not nid.isdigit():
            return False
        q = lambda v: '"' + v.replace('"', "") + '"'   # noqa: E731
        key = ("set_network", nid, "psk", q(pw)) if pw else ("set_network", nid, "key_mgmt", "NONE")   # open network
        ok = all(self._cli(*a)[1].strip() == "OK" for a in (("set_network", nid, "ssid", q(ssid)),
                                                              key,
                                                              ("set_network", nid, "priority", "0"),
                                                              ("enable_network", nid)))
        if ok:
            for _ in range(15):
                if self.connected() == ssid:
                    self.net_id = nid
                    return True
                time.sleep(1)
        self._cli("remove_network", nid)
        return False

    def _pid(self, name):
        try:
            with open(os.path.join(self.run_dir, name)) as f:
                pid = int(f.read().strip())
            os.kill(pid, 0)
            return pid
        except (OSError, ValueError):
            return None

    def host_start(self, ssid, pw):
        if self.caps().get("host_class") != "fixed_parallel":
            return False
        os.makedirs(self.run_dir, exist_ok=True)
        freq = parse_wpa_status(self._cli("status")[1]).get("freq", "")
        ch = (int(freq) - 2407) // 5 if freq.isdigit() and 2412 <= int(freq) <= 2472 else 6   # same channel as the own Wi-Fi
        conf = os.path.join(self.run_dir, "hostapd.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(f"interface={self.VIF}\ndriver=nl80211\nssid={ssid}\nhw_mode=g\nchannel={ch}\n")
            if pw:   # BYTE's own hotspot is open (no wpa= lines); a password only when one is asked for
                f.write(f"wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase={pw}\n")
        dhcp = os.path.join(self.run_dir, "udhcpd.conf")
        net = self.ADDR.rsplit(".", 1)[0]
        with open(dhcp, "w", encoding="utf-8") as f:
            f.write(f"start {net}.10\nend {net}.60\ninterface {self.VIF}\noption subnet 255.255.255.0\n"
                    f"option router {self.ADDR}\noption dns {self.ADDR}\n"   # DNS = us: captive portal (mesh/welcome.py), no NAT
                    f"pidfile {os.path.join(self.run_dir, 'udhcpd.pid')}\n"
                    f"lease_file {os.path.join(self.run_dir, 'udhcpd.leases')}\n")
        if not os.path.isdir(f"/sys/class/net/{self.VIF}"):   # MediaTek ap0 exists already (driver), others get a VIF
            _run(["iw", "dev", self.dev, "interface", "add", self.VIF, "type", "__ap"], timeout=10)
        _run(["ip", "link", "set", self.VIF, "up"], timeout=5)
        code, _ = _run(["hostapd", "-B", "-P", os.path.join(self.run_dir, "hostapd.pid"), conf], timeout=20)
        if code != 0 or not self._pid("hostapd.pid"):
            self.host_stop()
            return False
        _run(["ip", "addr", "add", f"{self.ADDR}/24", "dev", self.VIF], timeout=5)
        _run(["ip", "link", "set", self.VIF, "up"], timeout=5)
        _run(["udhcpd", dhcp], timeout=5)
        self.guest_fw = guest_firewall(self.VIF, True)   # guests never reach this device's internet directly
        return True

    def host_stop(self):
        for name in ("hostapd.pid", "udhcpd.pid"):
            pid = self._pid(name)
            if pid:
                try:
                    os.kill(pid, 15)
                except OSError:
                    pass
        guest_firewall(self.VIF, False)
        if self.VIF == self.MTK_VIF:   # the MediaTek ap0 belongs to the driver: address off, interface stays
            _run(["ip", "addr", "flush", "dev", self.VIF], timeout=5)
        else:
            _run(["iw", "dev", self.VIF, "del"], timeout=10)
        return True

    def hosting(self):
        return self._pid("hostapd.pid") is not None

    def hosting_ssid(self):
        try:
            with open(os.path.join(self.run_dir, "hostapd.conf"), encoding="utf-8") as f:
                for line in f:
                    if line.startswith("ssid="):
                        return line[5:].strip()
        except OSError:
            pass
        return None


def pick_driver(state_path=None, cfg=None) -> Driver:
    cfg = cfg or {}
    if "com.termux" in os.environ.get("PREFIX", "") or os.environ.get("BYTE_HOST") == "android-app":
        return TermuxDriver()   # node in Termux or inside the Android app (byte-app NodeRunner.java): the app does the hotspot
    if os.name == "nt":
        return WindowsDriver(state_path)
    if sys.platform.startswith("linux"):
        if _run(["nmcli", "-v"], timeout=10)[0] != 0 and _run(["wpa_cli", "-v"], timeout=5)[0] == 0:
            return WpaDriver(mtk_ap=bool(cfg.get("hotspot_mtk_ap")))     # no NetworkManager, wpa_supplicant runs the Wi-Fi (Ambio OS)
        return LinuxDriver()
    if sys.platform == "darwin":
        return NoDriver(MAC_REASON)
    return NoDriver()


# ---------- the automatic ----------
class Hotspot:
    def __init__(self, node, driver=None):
        self.node = node
        self.lock = threading.RLock()
        self.path = os.path.join(node.data_dir, "hotspot.json")
        st = {}
        if os.path.exists(self.path):
            try:
                with open(self.path, encoding="utf-8") as f:
                    st = json.load(f)
            except (OSError, ValueError):
                st = {}
        self.enabled = bool(st.get("enabled", True))
        self.share = st.get("share") if st.get("share") in (True, False) else None   # own hotspot switch, None = automatic
        self.locked = str(st.get("lock") or "").strip()[:240]   # the owner's lock with its reason ("" = not locked)
        # learned: opening the hotspot next to the Wi-Fi took the Wi-Fi away once, so this chip only hosts without Wi-Fi
        self.no_parallel = str(st.get("no_parallel") or "").strip()[:240]
        self.blocked = ("", 0)      # (reason, until): the driver said why the hotspot cannot open right now (radar channel)
        self.foreign = None         # the owner's own hotspot on this device (not BYTE's), e.g. Windows Mobile Hotspot "Hotspot-24"
        # the captive portal on the owner's own hotspot (the owner's decision of 31.12.2026 22:04: PCs show it too): off until the owner
        # switches it on, because that hotspot usually carries the owner's other devices; devices with the app that are
        # linked here keep their names (welcome.CaptiveDns forward_ok), see docs/WELCOME.md
        self.captive_foreign = bool(st.get("captive_foreign", False))
        self._known = {}            # guest ip -> last time a link of this node stood there (known device = has the app)
        self.welcome = welcome.Welcome(node)
        self.offers = {o["ssid"]: o for o in st.get("offers", []) if isinstance(o, dict) and o.get("ssid")}
        self.app_host = None        # Android: the app's own hotspot {ssid, addr, open, passphrase, captive, t} (POST /api/hotspot/offer own)
        self.stale_ssid = None      # the running own hotspot carries an old name: reopen under the current one
        self._driver = driver
        self.node_id = node.signing_key.id
        try:
            self.own_name = clean_name(st["name"]) if st.get("name") else None   # the owner's name for the own hotspot
        except ValueError:
            self.own_name = None
        self.own_ssid = self.own_name or ssid_for(self.node_id)
        self.host_open = False      # the running BYTE hotspot has no password
        self.caps_ = None
        self.seen = []
        self.conn = None
        self.is_hosting = False
        self.last = ("idle", None, "Starting.")
        self.search_t0 = None
        self.failed = {}            # ssid -> until
        self.wake = threading.Event()
        self.started = False
        self.clock = time.time
        self.sleep = time.sleep

    @property
    def driver(self):
        if self._driver is None:    # chosen on first use: building a Node never touches the Wi-Fi
            self._driver = pick_driver(os.path.join(self.node.data_dir, "hotspot-owner.json"), getattr(self.node, "cfg", None))
        return self._driver

    def _save(self):
        try:
            with open(self.path, "w", encoding="utf-8") as f:
                json.dump({"enabled": self.enabled, "share": self.share, "name": self.own_name,
                           "captive_foreign": self.captive_foreign,
                           "offers": list(self.offers.values()), **({"lock": self.locked} if self.locked else {}),
                           **({"no_parallel": self.no_parallel} if self.no_parallel else {})}, f)
        except OSError:
            pass

    def start(self):
        if self.started:
            return
        self.started = True
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while self.node.running:
            self.tick()
            self.wake.wait(TICK)
            self.wake.clear()

    # ---------- inputs ----------
    def peers(self) -> int:
        """BYTE nodes on the current network: Wi-Fi/LAN beacons seen by the surroundings scan, else open Wi-Fi links."""
        n = 0
        try:
            d = self.node.nearby.drivers.get("wifi")
            if d is not None and hasattr(d, "found"):
                n = len(d.found())
        except Exception:   # noqa: BLE001
            pass
        try:
            n = max(n, sum(1 for l in list(self.node.links.values()) if l.open and l.kind in ("wifi", "lan")))
        except Exception:   # noqa: BLE001
            pass
        return n

    def _pw(self, ssid):
        """Password to join a network: the offered one, none when the scan reports it open, else the computed one."""
        o = self.offers.get(ssid)
        if o:
            return o["passphrase"] or None
        if pw_in_name(ssid):          # "PW:48213977": the name says it
            return pw_in_name(ssid)
        try:
            if self.driver.secure(ssid) is False:
                return None
        except Exception:   # noqa: BLE001
            pass
        return passphrase_for(ssid)

    def host_pw(self):
        """The own BYTE hotspot is open where the platform allows it; where a password is a must (Windows Mobile Hotspot)
        the name carries it ("PW:48213977"), an owner's own name keeps the computed passphrase."""
        if getattr(self.driver, "opens_open", False):
            return None
        return pw_in_name(self.own_ssid) or passphrase_for(self.own_ssid)

    def nick(self) -> str:
        """The device's @name for the hotspot name (owner 1.1.2027 15:38): the wallet's main handle, else its free name
        (names_free_name: the one it holds or the first nobody took); "" while the node has no names yet (tests, first start)."""
        n = self.node
        try:
            names = getattr(n, "names", None)
            acc = getattr(n, "account", None)
            own = names.nick_of_wallet(acc.id) if names is not None and acc is not None else ""
            if not own and hasattr(n, "names_free_name"):
                own = n.names_free_name()
            return str(own or "")
        except Exception:   # noqa: BLE001
            return ""

    def pw_name(self, prefix: str = "") -> str:
        """The password-carrying name of this device, «BYTE @glen482913 12345678» (prefix «DIRECT-» for the app's group)."""
        return hotspot_name_for(self.nick(), prefix)

    def _name_for_driver(self):
        """Without an owner's name: "BYTE-Mesh-XXXX" where the hotspot can be open, «BYTE @name 12345678» where not (the
        @name follows the wallet's handle: a new handle renames the hotspot at the next tick, a running one reopens)."""
        if self.own_name:
            return
        want = ssid_for(self.node_id) if getattr(self.driver, "opens_open", False) else self.pw_name()
        if want != self.own_ssid:
            self.own_ssid = want

    def _drop_old_offers(self):
        t = self.clock()
        if self.app_host and t - self.app_host.get("t", t) > APP_HOST_TTL:
            self.app_host = None   # the app stopped re-posting: its hotspot is gone
        for k in [k for k, o in self.offers.items() if t - o.get("t", t) > OFFER_TTL]:
            del self.offers[k]

    def inputs(self) -> dict:
        d = self.driver
        self.caps_ = d.caps()
        t = self.clock()
        for k in [k for k, u in self.failed.items() if u < t]:
            del self.failed[k]
        self._drop_old_offers()
        air = d.scan() if self.caps_.get("present") else []
        self.seen = sorted(((n, int(s)) for n, s in air
                            if (is_byte(n) or n in self.offers) and n != self.own_ssid), key=lambda x: -x[1])
        self.conn = d.connected() if self.caps_.get("present") else None
        self._name_for_driver()
        self.is_hosting = bool(self.caps_.get("present")) and d.hosting()
        self.stale_ssid = None
        if self.is_hosting:
            self.host_open = bool(getattr(d, "opens_open", False))   # also a hotspot still open from an earlier run
            try:
                running = d.hosting_ssid()
            except Exception:   # noqa: BLE001
                running = None
            if running and running != self.own_ssid:
                self.stale_ssid = running
        self.foreign = d.foreign() if self.caps_.get("present") and not self.is_hosting else None
        hc, why = self.host_class()
        return {"why": why,"share": False if self.locked else self.share, "enabled": self.enabled, "connected": self.conn, "peers": self.peers(),
                "seen": [x for x in self.seen if x[0] not in self.failed],
                "host_class": hc, "own_ssid": self.own_ssid, "node_id": self.node_id,
                "search_s": t - self.search_t0 if self.search_t0 else 0, "hosting": self.is_hosting,
                "can_join": bool(self.caps_.get("can_join"))}

    def host_class(self):
        """(host class, reason) of this device: the driver's, one step down when the chip once lost the Wi-Fi while it
        opened a hotspot next to it (never again: the uplink is never sacrificed, owner 15.12.2026)."""
        caps = self.caps_ or {}
        hc = caps.get("host_class", "none")
        if hc == "fixed_parallel" and self.no_parallel:
            return "fixed_exclusive", self.no_parallel
        return hc, caps.get("reason") or ""

    def _uplink_kept(self, before):
        """After a hotspot opened next to the Wi-Fi `before`: is that Wi-Fi still there over a few seconds?"""
        for _ in range(GUARD_CHECKS):
            self.sleep(GUARD_GAP)
            if self.driver.connected() != before:
                return False
        return True

    # ---------- one step ----------
    def tick(self):
        try:
            with self.lock:
                self._tick()
            if self.started:   # welcome page only while the own hotspot is open, only in a real node process
                self._sync_welcome()
        except Exception as e:   # noqa: BLE001  the hotspot must never stop the node
            self.last = ("idle", None, "Hotspot error, trying again.")
            try:
                self.node.event("error", f"hotspot: {e}")
            except Exception:   # noqa: BLE001
                pass

    def _sync_welcome(self):
        """The welcome page runs while the own hotspot is open: BYTE's own, the owner's (Windows), or the app's (Android:
        the app posts its hotspot with its address, the page listens there). The captive portal (welcome.py) runs on every
        BYTE hotspot this node hosts (open or with the password in its name, the owner's decision of 31.12.2026 22:02) and on the owner's
        own hotspot only with `captive_foreign`; there the known devices (linked here) keep their names."""
        ah = self.app_host
        if ah:   # captive = the app (root) sends the guests' DNS and HTTP here: the captive DNS runs (port 53 or the fallback)
            self.welcome.sync(True, captive=bool(ah.get("captive")), addr=ah.get("addr"), captive_external=bool(ah.get("captive")),
                              reason=None if ah.get("captive") else NO_ROOT_PORTAL)
        else:
            foreign = bool(self.foreign) and not self.is_hosting
            self.welcome.sync(self.is_hosting or foreign, captive=self.is_hosting or (foreign and self.captive_foreign),
                              forward=self.known_device if foreign else None)

    def known_device(self, ip) -> bool:
        """Is this guest a device with the app? Yes while a link of this node stands (or stood within KNOWN_FOR) at its
        address: links come and go every minute (busy limit), the owner's device must not lose its names in between."""
        now = self.clock()
        try:
            for l in list(getattr(self.node, "links", {}).values()):
                try:
                    if l.open:
                        self._known[l.sock.getpeername()[0]] = now
                except (OSError, AttributeError, IndexError, TypeError):
                    continue
        except Exception:   # noqa: BLE001
            pass
        if len(self._known) > 200:
            self._known = {k: t for k, t in self._known.items() if now - t < KNOWN_FOR}
        return now - self._known.get(ip, -1e12) < KNOWN_FOR

    def set_captive_foreign(self, on):
        """The portal on the owner's own hotspot (not BYTE's): guests without the app land on the BYTE page, devices with
        the app that are linked here keep their names. Not under the owner's hotspot lock: it switches no hotspot."""
        with self.lock:
            self.captive_foreign = bool(on)
            self._save()
            if self.started:
                self._sync_welcome()
        return self.state()

    def leaks_internet(self):
        """Would the own hotspot give everyone who joins this device's internet directly, outside BYTE? HART (the owner
        21.12.2026 18:39): never, whatever "Share internet" says: guests reach the internet only through BYTE, paid, over
        a gateway. So a driver whose hotspot is the system's NAT (Windows Mobile Hotspot = ICS, NetworkManager shared
        mode) never opens the own hotspot. Before 0.85 sharing on allowed it (12.12.). Guard off: cfg hotspot_internet_guard false."""
        cfg = getattr(self.node, "cfg", None) or {}
        if cfg.get("hotspot_internet_guard", True) is False:
            return False
        try:
            return bool(getattr(self.driver, "os_internet", False))
        except Exception:   # noqa: BLE001
            return True

    def _tick(self):
        s = self.inputs()
        if not self.caps_.get("present"):
            self.last = ("idle", None, self.caps_.get("reason") or "No Wi-Fi control on this device.")
            return
        act, ssid, reason = decide(s)
        d = self.driver
        if act in ("host", "wait") and self.leaks_internet():
            if act == "host":
                act, ssid = "wait", None   # keep looking for a BYTE network to join, never open the own one
            reason = "Looking for a BYTE network. " + LEAK_REASON
        if self.is_hosting and self.leaks_internet():   # a hotspot that hands the system's internet to guests: close it
            d.host_stop()
            self.is_hosting = False
            self._event(f"Closed the BYTE hotspot {self.own_ssid}: this system would give guests its internet directly, outside BYTE")
            act, ssid, reason = "idle", None, LEAK_REASON
        if act == "wait":
            if self.search_t0 is None:
                self.search_t0 = self.clock()
        else:
            self.search_t0 = None
        if act in ("stop_host", "join") and self.is_hosting:
            d.host_stop()
            self.is_hosting = False
            self._event(f"Closed the BYTE hotspot {self.own_ssid}")
        if act == "host" and self.is_hosting and self.stale_ssid:   # left from an earlier run under an old name
            d.host_stop()
            self.is_hosting = False
            self._event(f"Closed the hotspot {self.stale_ssid}: it ran under an old name, reopening as {self.own_ssid}")
            self.stale_ssid = None
        if act == "join":
            if d.join(ssid, self._pw(ssid)):
                self.conn = ssid
                self._event(f"Joined the BYTE network {ssid}")
            else:
                self.failed[ssid] = self.clock() + FAILED_FOR
                reason = f"Could not join {ssid}, looking further."
                self.search_t0 = self.clock()
        elif act == "host" and not self.is_hosting and self.blocked[1] > self.clock():
            act, reason = "wait", self.blocked[0]
        elif act == "host" and not self.is_hosting:
            pw = self.host_pw()
            before = self.conn
            if d.host_start(self.own_ssid, pw):
                self.is_hosting = True
                self.host_open = pw is None
                note = " (open, no password)" if pw is None else ""
                if before and not self._uplink_kept(before):
                    # the chip dropped the Wi-Fi for the hotspot: close it at once, bring the Wi-Fi back, never again
                    d.host_stop()
                    self.is_hosting = False
                    back = d.restore(before)
                    self.no_parallel = NO_PARALLEL
                    self._save()
                    self._event(f"Closed the BYTE hotspot {self.own_ssid} again: opening it took the Wi-Fi {before} away"
                                f" ({'Wi-Fi back' if back else 'Wi-Fi not back yet'}); this device keeps its Wi-Fi from now on")
                    act, reason = "wait", NO_PARALLEL
                elif before:
                    self._event(f"Opened the BYTE hotspot {self.own_ssid}{note} next to the Wi-Fi {before} (Wi-Fi kept)")
                else:
                    self._event(f"Opened the BYTE hotspot {self.own_ssid}{note}")
            else:
                why = str(getattr(d, "last_error", "") or "")
                if why:
                    self.blocked = (why, self.clock() + FAILED_FOR)
                reason = why or "Could not open the hotspot, trying again."
                self.search_t0 = self.clock()
        self.last = (act, ssid, reason)

    def _event(self, text):
        try:
            self.node.event("hotspot", text)
        except Exception:   # noqa: BLE001
            pass

    # ---------- control ----------
    def _check_lock(self):
        if self.locked:
            raise Locked(f"Locked on this device: {self.locked}")

    def set_enabled(self, on: bool):
        self._check_lock()
        with self.lock:
            self.enabled = bool(on)
            self.search_t0 = None
            self._save()
        self.tick()
        return self.state()

    def set_name(self, name):
        """The owner's name for the own hotspot (always "BYTE-..."); a running BYTE hotspot is reopened under it."""
        self._check_lock()
        with self.lock:
            new = clean_name(name)
            if new == self.own_ssid:
                return self.state()
            if self.is_hosting:
                self.driver.host_stop()
                self.is_hosting = False
                self._event(f"Closed the BYTE hotspot {self.own_ssid} to rename it")
            self.own_name = new if new != ssid_for(self.node_id) else None
            self.own_ssid = new
            self._save()
        self.tick()
        return self.state()

    def set_share(self, on):
        """The own hotspot switch: True = open it now, False = keep it closed, None = automatic."""
        self._check_lock()
        with self.lock:
            self.share = None if on is None else bool(on)
            self.search_t0 = None
            self._save()
        self.tick()
        return self.state()

    def search(self):
        with self.lock:
            if isinstance(self.driver, WindowsDriver):
                self.driver._st = None
            if isinstance(self.driver, (LinuxDriver, WpaDriver)):
                self.driver._caps = None
        self.tick()
        return self.state()

    def offer(self, ssid, passphrase, frm=None, own=False, addr=None, open_=False, captive=False, closed=False):
        """An offer of a random-name hotspot (Android) to join, or (own=True) the app's own hotspot on this device:
        ssid, addr = the hotspot's own address (the welcome page listens there), open = no password, captive = the app
        redirects the guests' DNS and HTTP to the page (root), closed = it is gone. The app re-posts while it runs."""
        ssid, passphrase = str(ssid or "").strip()[:32], str(passphrase or "")[:63]
        if own:
            with self.lock:
                if closed or not ssid:
                    self.app_host = None
                else:
                    if not open_ and len(passphrase) < 8:
                        raise ValueError("a passphrase of at least 8 characters, or open")
                    a = str(addr or "").strip()
                    if a and not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", a):
                        raise ValueError("addr must be an IPv4 address")
                    self.app_host = {"ssid": ssid, "addr": a or None, "open": bool(open_), "passphrase": "" if open_ else passphrase,
                                     "captive": bool(captive), "t": int(self.clock())}
            if self.started:
                try:
                    self._sync_welcome()
                except Exception as e:   # noqa: BLE001
                    self.node.event("error", f"welcome: {e}")
            return self.state()
        if not ssid or len(passphrase) < 8:
            raise ValueError("ssid and a passphrase of at least 8 characters are needed")
        with self.lock:
            self.offers[ssid] = {"ssid": ssid, "passphrase": passphrase, "from": str(frm or "")[:64], "t": int(self.clock())}
            while len(self.offers) > MAX_OFFERS:
                del self.offers[min(self.offers, key=lambda k: self.offers[k]["t"])]
            self._save()
        self.wake.set()
        return self.state()

    # ---------- Wi-Fi list and a join on the user's tap ----------
    def wifi_scan(self):
        """GET /api/wifi/scan: {"networks": [{"ssid", "signal" (0-100 %), "secure", "byte", "connected"}]}."""
        try:
            d = self.driver
            nets = d.networks() if d.caps().get("present") else []
        except Exception as e:   # noqa: BLE001
            return {"networks": [], "error": f"Wi-Fi scan failed: {e}"[:120]}
        own = self.own_ssid if self.is_hosting else None
        out = [{"ssid": n["ssid"], "signal": int(n.get("signal", 0)), "secure": bool(n.get("secure", True)),
                "byte": is_byte(n["ssid"]) or n["ssid"] in self.offers, "connected": bool(n.get("connected"))}
               for n in nets if n.get("ssid") and n["ssid"] != own]
        out.sort(key=lambda n: (not n["connected"], not n["byte"], -n["signal"], n["ssid"]))
        return {"networks": out}

    def wifi_join(self, ssid, passphrase=None):
        """POST /api/wifi/join: only on the user's own tap (on Windows the automatic never joins). An open network
        without a password; a BYTE network without a password given uses the offered or computed one."""
        ssid = str(ssid or "").strip()
        pw = str(passphrase or "") or None
        if not ssid or len(ssid.encode("utf-8")) > 32:
            return {"ok": False, "error": "Network name missing or too long."}
        if pw is not None and not 8 <= len(pw) <= 63:
            return {"ok": False, "error": "A Wi-Fi password has 8 to 63 characters."}
        d = self.driver
        try:
            if not d.caps().get("present"):
                return {"ok": False, "error": "No Wi-Fi control on this device."}
            if pw is None and (ssid in self.offers or (is_byte(ssid) and d.secure(ssid) is not False)):
                pw = self._pw(ssid)
            with self.lock:
                ok, err = d.join_user(ssid, pw)
        except Exception as e:   # noqa: BLE001
            ok, err = False, f"Join failed: {e}"[:120]
        if ok:
            self.conn = ssid
            self._event(f"Joined the Wi-Fi {ssid} (your choice)")
            self.wake.set()
            return {"ok": True}
        return {"ok": False, "error": err or "Could not connect."}

    # ---------- display ----------
    def _own_access(self, hc):
        """open / passphrase / qr / note of the own hotspot (the passphrase only here, in the local app, never logged)."""
        d = self.driver
        win = isinstance(d, WindowsDriver)
        win_note = ("Windows allows no open hotspot: the Mobile Hotspot always needs a WPA2 password of 8+ characters, "
                    "so others join with this password or the QR code.")
        if self.is_hosting:
            pw = None if self.host_open else (pw_in_name(self.own_ssid) or passphrase_for(self.own_ssid))
            return {"open": pw is None, "passphrase": pw, "qr": wifi_qr(self.own_ssid, pw),
                    "note": win_note if win else ("" if pw is None else "This hotspot needs a password.")}
        if self.foreign:
            try:
                pw = d.foreign_secret()
            except Exception:   # noqa: BLE001
                pw = None
            note = (f"{self.foreign} is this device's own hotspot (not switched by BYTE). " + (win_note if win else "")).strip()
            if not pw:
                note += " Its password could not be read here."
            return {"open": False, "passphrase": pw, "qr": wifi_qr(self.foreign, pw) if pw else None, "note": note}
        can_open = bool(getattr(d, "opens_open", False))
        return {"open": can_open, "passphrase": None, "qr": None,
                "note": win_note if win and hc in ("fixed_parallel", "fixed_exclusive") else ""}

    def own_addr(self):
        """IPv4 address of the own open BYTE hotspot, or None: the app's own hotspot (Android, `POST /api/hotspot/offer`
        own, Wi-Fi Direct group 192.168.49.1 or soft AP) or the driver's AP address while this node hosts. The scanner and
        the listener let every link over this address through, whatever the Wi-Fi / cable switches say (`Nearby.allows_way_of_ip`)."""
        ah = self.app_host
        if ah and ah.get("addr"):
            return ah["addr"]
        if self.is_hosting:
            return getattr(self.driver, "ADDR", None)
        return None

    def state(self):
        with self.lock:
            caps = self.caps_ if self.caps_ is not None else self.driver.caps()
            self.caps_ = caps
            act, ssid, reason = self.last
            present = bool(caps.get("present"))
            hc, why = self.host_class()
            self._drop_old_offers()
            if self.app_host:   # Android: the app's own hotspot, the node only carries its welcome page
                ah = self.app_host
                pw = None if ah["open"] else (ah["passphrase"] or None)
                own = {"on": True, "share": self.share, "byte": True, "ssid": ah["ssid"], "name": ah["ssid"], "can": True,
                       "line": f"Open as {ah['ssid']}" + (" (no password)" if ah["open"] else ""), "open": ah["open"],
                       "passphrase": pw, "qr": wifi_qr(ah["ssid"], pw), "note": "", "addr": ah.get("addr"), "app": True,
                       "nick": self.nick(), "p2p_name": self.pw_name(P2P_PREFIX)}   # what the app names its group (HotspotManager)
                return {"own": own, "welcome": self.welcome.state(), "enabled": self.enabled, "present": present,
                        "role": "hosting", "ssid": self.conn, "host_ssid": ah["ssid"], "hosting": True, "host_class": "random",
                        "parallel": False, "can_join": bool(caps.get("can_join")), "reason": f"The app's own hotspot {ah['ssid']} is open.",
                        "seen": [], "offers": [{"ssid": o["ssid"], "passphrase": o["passphrase"], "from": o.get("from", "")}
                                               for o in self.offers.values()], "wait_s": 0}
            if not self.enabled:
                role, reason = "off", "Hotspot is switched off."
            elif not present:
                role, reason = "unavailable", caps.get("reason") or "No Wi-Fi control on this device."
            elif self.is_hosting:
                role = "hosting"
            elif act in ("join", "stay") and self.conn and (is_byte(self.conn) or self.conn in self.offers):
                role = "joined"
            elif act == "stay":
                role = "staying"
            elif act == "wait" and self.search_t0 is not None and reason.startswith(WAIT_HOST):
                role = "waiting"
            else:
                role = "searching"
                if hc == "none" and caps.get("reason"):
                    reason = caps["reason"]
            left = 0
            if role == "waiting":
                left = max(0, int(round(host_delay(hc, self.node_id) - (self.clock() - self.search_t0))))
            own_on = self.is_hosting or bool(self.foreign)
            own = {"on": own_on, "share": self.share, "byte": self.is_hosting,
                   "ssid": self.own_ssid if self.is_hosting else self.foreign, "name": self.own_ssid,
                   # the portal switch of the owner's own hotspot (docs/WELCOME.md); BYTE's own hotspots always carry the portal
                   "captive_foreign": self.captive_foreign,
                   # the device's @name and the group name the app would open (Android, HotspotManager reads them here)
                   "nick": self.nick(), "p2p_name": self.pw_name(P2P_PREFIX),
                   "can": hc in ("fixed_parallel", "fixed_exclusive") or own_on,
                   "line": (f"Open as {self.own_ssid}" + (" (no password)" if self.host_open else "") if self.is_hosting
                            else f"Open as {self.foreign} (this device's own hotspot, not switched by BYTE)" if self.foreign
                            else "Closed" if hc in ("fixed_parallel", "fixed_exclusive")
                            else caps.get("reason") or "This device cannot open a hotspot.")}
            own.update(self._own_access(hc))
            if self.share and not own_on and not self.locked and self.conn and act == "wait" and (
                    hc != "fixed_parallel" or self.blocked[1] > self.clock()):
                own.update(blocked=True, line=reason)    # switched on, but it would cost the Wi-Fi: says why, stays
            if self.locked:      # the switch says why it does not move (owner 15.12.: never silent)
                chip = f" · {why}" if why and hc != "fixed_parallel" and not own_on else ""   # and what the chip could do
                own.update(locked=self.locked, can=False,
                           line=(own["line"] + " · " if own_on else "") + f"Locked on this device: {self.locked}" + chip)
                reason = f"Locked on this device: {self.locked}"
            return {"own": own, "welcome": self.welcome.state(), **({"locked": self.locked} if self.locked else {}),
                    "enabled": self.enabled, "present": present, "role": role, "ssid": self.conn,
                    "host_ssid": self.own_ssid, "hosting": self.is_hosting, "host_class": hc,
                    "parallel": hc == "fixed_parallel", **({"why": why} if why else {}),
                    "can_join": bool(caps.get("can_join")), "reason": reason,
                    "seen": [{"ssid": n, "signal": d} for n, d in self.seen],
                    "offers": [{"ssid": o["ssid"], "passphrase": o["passphrase"], "from": o.get("from", "")}
                               for o in self.offers.values()],
                    "wait_s": left}
