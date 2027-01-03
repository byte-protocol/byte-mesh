"""Deploys the BYTE mesh node to the PC, a Ultrabook (SSH) and a Phone D phone (Termux over SSH), starts it with a run
time limit, starts from the bundled test network block and makes the devices' app interfaces available on the PC.

Start with the Python of the project virtual environment (paramiko, byte_helper):
  python devices.py start --hours 3     deploy, start
  python devices.py stop                stop all three nodes, disconnect the Bluetooth PAN on the Ultrabook
  python devices.py status
Routes: PC -Wi-Fi- Ultrabook -Bluetooth PAN- Phone D. Only the Ultrabook listens (on its Wi-Fi and its Bluetooth address),
PC and Phone D connect outwards; without the join key nobody gets past the handshake.

Local paths and the SSH target can be set with the environment variables BYTE_TOOLS, BYTE_ADB, BYTE_PC_PYTHON
and BYTE_MAC_SSH (user@host).
"""
import argparse
import io
import json
import os
import secrets
import subprocess
import sys
import tarfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
sys.path.insert(0, os.environ.get("BYTE_TOOLS", os.path.join(HOME, "tools")))
ADB = os.environ.get("BYTE_ADB", os.path.join(HOME, "tools", "platform-tools", "adb.exe"))
PHONE_D_ADB = "172.24.175.101:5555"
PC_PYTHON = os.environ.get("BYTE_PC_PYTHON", os.path.join(HOME, "AppData", "Local", "Programs", "Python", "Python310",
                                                         "python.exe"))   # with cryptography + Pillow
# Open the firewall on the Ultrabook only for the duration of the test and only for exactly these peers
UFW = [("8481", "wlp3s0", "10.21.0.131"), ("8482", "enxaabbcc000001", "10.70.0.129")]
MAC = ["ssh", "-o", "HostKeyAlias=laptop", "-o", "ConnectTimeout=8", os.environ.get("BYTE_MAC_SSH", "user@10.21.0.100")]
MAC_WIFI, MAC_BT = "10.21.0.100", "10.70.0.101"
PHONE_D_WIFI = "10.21.0.186"   # Phone D hotspot in the local Wi-Fi (no internet transport)
PORTS = {"PC": 8480, "Ultrabook": 18480, "Phone D": 28480}   # on the PC: local, ssh -L, adb forward
TERMUX_HOME = "/data/data/com.termux/files/home"
REMOTE_DIR = "byte-mesh"   # relative to the home directory of the remote device; node data lives in REMOTE_DIR/data


PUBLIC_JOIN_KEY = "05474513a2548da0a7f4891f121e0d7e391bd735d21334e5d3b5371655669bbe"   # mesh/network.py: the public link key, the same for every build


def secrets_file():
    p = os.path.join(HERE, ".secret.json")   # file name is read by the byte-app tools
    if not os.path.exists(p):
        json.dump({"token": secrets.token_hex(16), "join_key": PUBLIC_JOIN_KEY}, open(p, "w"))
    return json.load(open(p))


def configs(until):
    g = secrets_file()
    base = {"join_key": g["join_key"], "token": g["token"], "app_port": 8480, "until": until,
            "settings": {"profile": "cheapest"}, "max_unpaid": 50_000_000}
    return {
        "PC": dict(base, name="PC", data_dir=os.path.join(HERE, "data", "PC"), wage=100,   # relay wage 1:1 (mesh/pricing.py)
                   connect=[{"host": MAC_WIFI, "port": 8481, "kind": "wifi"},
                            {"host": PHONE_D_WIFI, "port": 8483, "kind": "wifi"}],   # second, direct route to the Phone D
                   exit={"active": True, "markup": 100, "free": False},   # internet at 1:1 + 100 %
                   services=[{"name": "bulletin_board", "title": "PC bulletin board", "folder": "pages/pc", "price": 0}]),
        "Ultrabook": dict(base, name="Ultrabook", data_dir="data", wage=100,
                        listen=[{"host": MAC_WIFI, "port": 8481, "kind": "wifi"},
                                {"host": MAC_BT, "port": 8482, "kind": "bluetooth"}],
                        exit={"active": True, "markup": 300, "free": False},
                        services=[{"name": "workshop", "title": "Ultrabook workshop", "folder": "pages/laptop",
                                  "price": 0}]),
        "Phone D": dict(base, name="Phone D", data_dir="data", relay_free=True,
                      connect=[{"host": MAC_BT, "port": 8482, "kind": "bluetooth"}],
                      listen=[{"host": PHONE_D_WIFI, "port": 8483, "kind": "wifi"}]),
    }


def package(without_pages=False):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for part in ("mesh", "ui") + (() if without_pages else ("pages",)):
            t.add(os.path.join(HERE, part), arcname=part,
                  filter=lambda i: None if "__pycache__" in i.name else i)
    return b.getvalue()


def mac(cmd, stdin=None, timeout=60):
    r = subprocess.run(MAC + [cmd], input=stdin, capture_output=True, timeout=timeout)
    return (r.stdout + r.stderr).decode("utf-8", "replace").strip()


def phone_d_client():
    import byte_helper
    return byte_helper.phone_connect("phone_d")[0]


def phone_d(cmd, timeout=60):
    import byte_helper
    return byte_helper.phone_exec(cmd, "phone_d", timeout=timeout)[0]


def api(name, path, data=None, timeout=60):
    req = urllib.request.Request(f"http://127.0.0.1:{PORTS[name]}{path}", method="POST" if data is not None else "GET",
                                 data=None if data is None else json.dumps(data).encode(),
                                 headers={"X-Byte-Token": secrets_file()["token"], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def tunnel():
    """ssh -L for the Ultrabook (ends by itself after 4 h), adb forward for the Phone D."""
    subprocess.run([ADB, "-s", PHONE_D_ADB, "forward", f"tcp:{PORTS['Phone D']}", "tcp:8480"], capture_output=True)
    try:
        api("Ultrabook", "/api/info", timeout=3)
        return None
    except Exception:   # noqa: BLE001
        pass
    p = subprocess.Popen(MAC[:-1] + ["-N", "-L", f"{PORTS['Ultrabook']}:127.0.0.1:8480", "-o", "ExitOnForwardFailure=yes",
                                     MAC[-1]], creationflags=0x08000000)
    time.sleep(3)
    return p


def start(hours):
    until = int(time.time() + hours * 3600)
    k = configs(until)
    pids = {}
    # Ultrabook
    for port, ifc, src in UFW:
        mac(f"sudo ufw allow in on {ifc} from {src} to any port {port} proto tcp comment 'byte-mesh-test (temporary)'")
    mac(f"pkill -f '[m]esh.node --config' ; mkdir -p ~/{REMOTE_DIR}/data && cd ~/{REMOTE_DIR} && "
        "rm -rf mesh ui pages && tar xzf -", package())
    mac(f"cat > ~/{REMOTE_DIR}/config.json", json.dumps(k["Ultrabook"], ensure_ascii=False, indent=1).encode())
    pids["Ultrabook"] = mac(f"cd ~/{REMOTE_DIR} && setsid -f python3 -u -m mesh.node --config config.json "
                          ">> data/stdout.log 2>&1 < /dev/null; sleep 1; pgrep -f '[m]esh.node --config'")
    # Phone D (Termux)
    c = phone_d_client()
    try:
        sftp = c.open_sftp()
        for d in (REMOTE_DIR, f"{REMOTE_DIR}/data"):
            try:
                sftp.mkdir(f"{TERMUX_HOME}/{d}")
            except OSError:
                pass
        sftp.putfo(io.BytesIO(package(without_pages=True)), f"{TERMUX_HOME}/{REMOTE_DIR}/package.tgz")
        sftp.putfo(io.BytesIO(json.dumps(k["Phone D"], ensure_ascii=False, indent=1).encode()),
                   f"{TERMUX_HOME}/{REMOTE_DIR}/config.json")
        sftp.close()
    finally:
        c.close()
    phone_d("pkill -f '[m]esh.node --config' ; echo")
    pids["Phone D"] = phone_d(f"cd ~/{REMOTE_DIR} && rm -rf mesh ui && tar xzf package.tgz && "
                          "rm package.tgz && (termux-wake-lock >/dev/null 2>&1 < /dev/null &) ; setsid -f python -u -m mesh.node "
                          "--config config.json >> data/stdout.log 2>&1 < /dev/null; sleep 1; "
                          "pgrep -f '[m]esh.node --config'")
    pids["PC"] = pc_start(k)
    print("PIDs:", pids, "until", time.strftime("%H:%M", time.localtime(until)))
    return follow_up(pids, until)


def pc_stop():
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object CommandLine -like '*mesh.node*config-pc*' "
                    "| ForEach-Object { Stop-Process -Id $_.ProcessId -Force; 'PC stopped ' + $_.ProcessId }"])


def pc_start(k=None):
    if k is None:
        k = {"PC": json.load(open(os.path.join(HERE, "data", "config-pc.json"), encoding="utf-8"))}
    pc_stop()
    os.makedirs(k["PC"]["data_dir"], exist_ok=True)
    json.dump(k["PC"], open(os.path.join(HERE, "data", "config-pc.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    log = open(os.path.join(k["PC"]["data_dir"], "stdout.log"), "ab")
    p = subprocess.Popen([PC_PYTHON, "-u", "-m", "mesh.node", "--config",
                          os.path.join(HERE, "data", "config-pc.json")], cwd=HERE, stdout=log, stderr=log,
                         creationflags=0x08000000 | 0x00000200, env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    return str(p.pid)


def follow_up(pids, until):
    t = tunnel()
    for _ in range(30):
        try:
            infos = {n: api(n, "/api/info", timeout=3) for n in PORTS}
            break
        except Exception:   # noqa: BLE001
            time.sleep(1)
    else:
        raise SystemExit("App interfaces not reachable")
    # No genesis to set: every node starts from the bundled test network block (mesh/testnet_genesis.json), the whole
    # supply sits on the Genesis profile account, all device accounts start with 0.
    os.makedirs(os.path.join(HERE, "data"), exist_ok=True)
    json.dump({"pids": pids, "until": until, "tunnel_pid": t.pid if t else None},
              open(os.path.join(HERE, "data", "run.json"), "w"))
    return pids, until


def stop():
    print(mac("pkill -f '[m]esh.node --config' ; echo Ultrabook stopped"))
    for port, ifc, src in UFW:
        print(mac(f"sudo ufw delete allow in on {ifc} from {src} to any port {port} proto tcp"))
    print(phone_d("pkill -f '[m]esh.node --config' ; termux-wake-unlock 2>/dev/null; echo Phone D stopped"))
    pc_stop()
    subprocess.run([ADB, "-s", PHONE_D_ADB, "forward", "--remove", f"tcp:{PORTS['Phone D']}"], capture_output=True)


def ui():
    """Redeploy only the user interface (the node serves it fresh from disk on every request)."""
    mac(f"cat > ~/{REMOTE_DIR}/ui/app.html", open(os.path.join(HERE, "ui", "app.html"), "rb").read())
    c = phone_d_client()
    try:
        sftp = c.open_sftp()
        sftp.put(os.path.join(HERE, "ui", "app.html"), f"{TERMUX_HOME}/{REMOTE_DIR}/ui/app.html")
        sftp.close()
    finally:
        c.close()
    print("Interface deployed")


def status():
    tunnel()
    for n in PORTS:
        try:
            s = api(n, "/api/status", timeout=5)
            print(n, s["balance"], [(l["name"], l["kind"], l["kbit"], l["rtt_ms"]) for l in s["links"]], s["counters"])
        except Exception as e:   # noqa: BLE001
            print(n, "not reachable", e)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["start", "stop", "status", "pc", "ui"])
    ap.add_argument("--hours", type=float, default=3)
    a = ap.parse_args()
    {"start": lambda: start(a.hours), "stop": stop, "status": status, "pc": lambda: print(pc_start()), "ui": ui}[a.action]()
