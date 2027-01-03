"""Stall watch: a node that is alive but stuck heals itself (task 7f64, 31.12.2026).

What happened (phone B, 0.178, 31.12.2026 20:43): the node's reader threads stopped inside a message, every link was cut a
minute later as «no sign of life for 60 s» (node.BUSY_MAX_S), each new link stuck at the same point of its first frames
(`_link_sync`), the handshake counter of the neighbour's address filled up («8 handshakes in progress from this address»)
and the threads grew from 182 to 340 while the CPU idled: a shared lock was never given back. The node process lived, so
no watchdog restarted it; the app showed «1 device connected» for 17 minutes until a hand restarted the app. There was no
thread dump, so the lock is unknown.

Two things, both here:
1. Evidence: when a reader or a link sync is busy longer than DUMP_S, every thread's whole stack goes to `stall.txt` in
   the data directory (the last STALL_KEEP dumps as stall-<stamp>.txt), once per DUMP_EVERY_S; the app copies the file
   to its diag folder (Android Diag.java), the owner's tools read it over `/api/debug/stall`.
2. Healing: a reader or link sync stuck for EXIT_S (three minutes, nothing legitimate takes that long: a 48 kB probe, a
   ledger page, a vote with 1024 reveals are all seconds) ends the process with EXIT_CODE after a last dump, a ledger save
   (bounded) and a log line. Whoever started the node starts it again: the Android NodeRunner, the desktop watchdog,
   systemd (Restart=always on the VPS and the Ultrabook). At most RESTART_MAX such restarts per RESTART_WINDOW_S (the
   counter lives in `stall-restarts.json`): a node that would flap only dumps and says so, nobody loses a device to a loop.

The watch runs from the heartbeat thread (node.heartbeat_once), which proved to keep running while everything else stood.
"""
import json
import os
import sys
import threading
import time
import traceback

DUMP_S = 60                 # a reader / a link sync busy this long: a thread dump (the heartbeat cuts the link at this age too)
EXIT_S = 180                # ... and this long: the node restarts itself
DUMP_EVERY_S = 300          # at most one dump in this time (the file is a few hundred kB on a busy node)
EXIT_CODE = 4               # «stuck, start me again» (3 = a second process on the data directory, mesh/single.py)
RESTART_MAX = 3             # self-restarts per RESTART_WINDOW_S; more = a dump and a word, no restart
RESTART_WINDOW_S = 3600
STALL_KEEP = 5              # stall-<stamp>.txt files kept
SAVE_WAIT_S = 10            # the last ledger save may hang on the same lock: bounded
FLUSH_WAIT_S = 1.5          # the event writer gets this long to put the last lines into the log


class StallWatch:
    def __init__(self, node, exit_fn=None, clock=time.time):
        self.node = node
        self.lock = threading.Lock()
        self.readers = set()        # links whose reader thread runs (node._read_loop); l.busy = since when it works on a message
        self.syncs = {}             # link -> since when its first frames leave (node._new_link around _link_sync)
        self.refused_at = 0.0       # when a neighbour's address last hit HANDSHAKES_PER_IP_MAX (a symptom of the stall)
        self.refused_n = 0
        self.dumps = 0
        self.last_dump = 0.0
        self.last_why = ""
        self.exiting = False
        self._exit = exit_fn or os._exit
        self._clock = clock

    # ---------- what the node tells the watch ----------
    def reader_begin(self, l):
        with self.lock:
            self.readers.add(l)

    def reader_end(self, l):
        with self.lock:
            self.readers.discard(l)

    def sync_begin(self, l):
        with self.lock:
            self.syncs[l] = self._clock()

    def sync_end(self, l):
        with self.lock:
            self.syncs.pop(l, None)

    def note_refused(self, ip):
        """The listener refused a connection because HANDSHAKES_PER_IP_MAX handshakes from `ip` are still in progress."""
        with self.lock:
            self.refused_at = self._clock()
            self.refused_n += 1

    # ---------- the judgement ----------
    def stuck(self, now=None):
        """[(what, link, seconds)] for every reader and link sync busy for DUMP_S or longer, worst first."""
        now = self._clock() if now is None else now
        out = []
        with self.lock:
            readers, syncs = list(self.readers), dict(self.syncs)
        for l in readers:
            since = getattr(l, "busy", False)
            if since and now - since >= DUMP_S:
                out.append(("reader", l, now - since))
        for l, since in syncs.items():
            if now - since >= DUMP_S:
                out.append(("sync", l, now - since))
        out.sort(key=lambda x: -x[2])
        return out

    def check(self):
        """Called by the heartbeat every tick: dump when something is stuck, restart when it stays stuck. Returns the
        worst age in seconds (0 = nothing stuck)."""
        if self.exiting:
            return 0.0
        now = self._clock()
        stuck = self.stuck(now)
        if not stuck:
            return 0.0
        worst = stuck[0][2]
        why = "; ".join(f"{what} of {self._name(l)} ({getattr(l, 'kind', '?')}) busy for {s:.0f} s" for what, l, s in stuck[:4])
        if now - self.refused_at < RESTART_WINDOW_S and self.refused_n:
            why += f"; {self.refused_n} connection(s) refused for too many handshakes in progress"
        if worst >= EXIT_S:
            self.restart(why)
        elif now - self.last_dump >= DUMP_EVERY_S:
            self.dump(why)
        return worst

    # ---------- the evidence ----------
    def _name(self, l):
        try:
            return l.peer["name"]
        except (AttributeError, KeyError, TypeError):
            return "?"

    def text(self, why):
        """The dump: when, why, every link with its reader state, every thread with its whole stack (newest frame last)."""
        now = self._clock()
        try:
            from . import buildinfo
            ver = json.dumps(buildinfo.current(), sort_keys=True)
        except Exception:   # noqa: BLE001
            ver = "?"
        lines = [f"BYTE node stall dump {time.strftime('%Y-%m-%d %H:%M:%S')} pid {os.getpid()}",
                 f"build: {ver}  name: {getattr(self.node, 'name', '?')}",
                 f"why: {why}", ""]
        try:
            links = list(getattr(self.node, "links", {}).values())
        except Exception:   # noqa: BLE001
            links = []
        with self.lock:
            readers, syncs = list(self.readers), dict(self.syncs)
        lines.append(f"links open: {sum(1 for l in links if getattr(l, 'open', False))}, readers: {len(readers)}, syncs: {len(syncs)}")
        for l in sorted(set(links) | set(readers) | set(syncs), key=self._name):
            busy = getattr(l, "busy", False)
            lines.append(f"  {self._name(l)} kind={getattr(l, 'kind', '?')} open={getattr(l, 'open', '?')} "
                         f"busy={f'{now - busy:.0f} s' if busy else 'no'} heard={now - getattr(l, 'last_rx', now):.0f} s ago "
                         f"sync={f'{now - syncs[l]:.0f} s' if l in syncs else 'no'} "
                         f"in={getattr(l, 'bytes_in', 0)} out={getattr(l, 'bytes_out', 0)}")
        names = {t.ident: t.name for t in threading.enumerate()}
        frames = sys._current_frames()
        lines += ["", f"threads: {len(frames)}", ""]
        for ident, frame in sorted(frames.items(), key=lambda kv: names.get(kv[0], "?")):
            lines.append(f"--- thread {names.get(ident, '?')} ({ident})")
            lines.extend(x.rstrip("\n") for x in traceback.format_stack(frame))
            lines.append("")
        return "\n".join(lines) + "\n"

    def path(self):
        return os.path.join(self.node.data_dir, "stall.txt")

    def dump(self, why):
        """Writes stall.txt (and a dated copy), says one line in the log. Returns the path, or None when the write failed."""
        self.dumps += 1
        self.last_dump = self._clock()
        self.last_why = why
        text = self.text(why)
        p = self.path()
        try:
            os.makedirs(self.node.data_dir, exist_ok=True)
            with open(p + ".tmp", "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(p + ".tmp", p)
            stamp = time.strftime("%Y%m%d-%H%M%S")
            with open(os.path.join(self.node.data_dir, f"stall-{stamp}.txt"), "w", encoding="utf-8") as f:
                f.write(text)
            old = sorted(x for x in os.listdir(self.node.data_dir) if x.startswith("stall-") and x.endswith(".txt"))
            for x in old[:-STALL_KEEP]:
                try:
                    os.remove(os.path.join(self.node.data_dir, x))
                except OSError:
                    pass
        except OSError:
            p = None
        self._say(f"node stuck: {why}; thread dump {'in ' + os.path.basename(p) if p else 'could not be written'} "
                  f"({text.count('--- thread ')} threads)")
        return p

    # ---------- the healing ----------
    def _restarts_path(self):
        return os.path.join(self.node.data_dir, "stall-restarts.json")

    def restarts(self, now=None):
        """The self-restarts within RESTART_WINDOW_S (timestamps)."""
        now = self._clock() if now is None else now
        try:
            with open(self._restarts_path(), encoding="utf-8") as f:
                v = json.load(f)
        except (OSError, ValueError):
            v = []
        return [float(t) for t in v if isinstance(t, (int, float)) and now - float(t) < RESTART_WINDOW_S]

    def restart(self, why):
        """Dump, note the restart, save the ledger (bounded), flush the log, end the process with EXIT_CODE. False when the
        node restarted itself RESTART_MAX times within the window already (then only the dump and a word)."""
        if self.exiting:
            return False
        now = self._clock()
        done = self.restarts(now)
        if len(done) >= RESTART_MAX:
            if now - self.last_dump >= DUMP_EVERY_S:
                self.dump(why + f"; NOT restarting: {len(done)} self-restarts in the last hour already")
            return False
        self.exiting = True
        done.append(now)
        try:
            with open(self._restarts_path(), "w", encoding="utf-8") as f:
                json.dump(done, f)
        except OSError:
            pass
        self.dump(why)
        self._say(f"node restarts itself (exit {EXIT_CODE}): {why}; self-restart {len(done)} of {RESTART_MAX} this hour")
        save = getattr(self.node, "save_ledger", None)
        if save:
            t = threading.Thread(target=self._quiet(save), daemon=True)
            t.start()
            t.join(SAVE_WAIT_S)
        wake = getattr(self.node, "_event_wake", None)
        if wake is not None:
            try:
                wake.set()
            except Exception:   # noqa: BLE001
                pass
        time.sleep(FLUSH_WAIT_S)
        self._exit(EXIT_CODE)
        return True

    def _say(self, text):
        """One log line through node.event, from a side thread with a bound: node.event takes the node lock, and that lock
        may be the one that is stuck (then the line is lost, the dump file still says everything)."""
        ev = getattr(self.node, "event", None)
        if not ev:
            return
        t = threading.Thread(target=self._quiet(lambda: ev("stall", text)), daemon=True)
        t.start()
        t.join(2)

    def report(self):
        """For /api/debug/stall: the state and the text of the last dump file (None when there is none)."""
        try:
            with open(self.path(), encoding="utf-8") as f:
                text = f.read()
        except OSError:
            text = None
        return {"state": self.state(), "text": text}

    @staticmethod
    def _quiet(f):
        def run():
            try:
                f()
            except Exception:   # noqa: BLE001
                pass
        return run

    def state(self):
        now = self._clock()
        return {"stuck": [{"what": what, "name": self._name(l), "kind": getattr(l, "kind", None), "s": round(s)} for what, l, s in self.stuck(now)],
                "dumps": self.dumps, "last_dump_ago_s": round(now - self.last_dump) if self.last_dump else None,
                "last_why": self.last_why, "refused": self.refused_n,
                "restarts_hour": len(self.restarts(now)), "restart_max": RESTART_MAX, "exit_s": EXIT_S, "dump_s": DUMP_S}
