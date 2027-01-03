"""One node process per data directory (release watch run 12, task a316).

Measured on the owner's PC on 30.12.2026: the node hung at 18:11 behind the round lock, the desktop watchdog saw no answer
on «/» and started a new `mesh.node` every ~45 s. Forty-five processes ran with the same identity, the same data directory
and the same keys: they failed to bind 8480/8481 but still dialled the neighbours as the same node, tore down the real
node's links every one or two minutes and all wrote the same rounds.json.tmp.

`hold(data_dir)` takes an exclusive, non-blocking lock on `<data_dir>/node.lock` for the life of the process. A second
process on the same directory gets None and stops before it loads anything or touches the network. The operating system
drops the lock when the process ends (crash, kill, power loss), so a stale file never blocks a restart.
"""
import os

LOCK_NAME = "node.lock"
LOCK_AT = 1 << 30   # Windows locks a byte range; past the end of the file (allowed) and past any read buffer of holder()


def hold(data_dir):
    """The open lock file (keep a reference for the whole process), or None when another process holds the directory."""
    os.makedirs(data_dir, exist_ok=True)
    path = os.path.join(data_dir, LOCK_NAME)
    f = open(path, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            f.seek(LOCK_AT)   # beyond the PID, so another process can still read who holds the directory
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    try:
        f.seek(0)
        f.truncate()
        f.write(str(os.getpid()).encode())
        f.flush()
    except OSError:
        pass   # the lock counts, the PID in the file is only for people
    return f


def holder(data_dir):
    """The PID written by the process that holds the directory (for the message), or None."""
    try:
        with open(os.path.join(data_dir, LOCK_NAME), "rb", buffering=0) as f:
            return int(f.read(32).strip() or 0) or None
    except (OSError, ValueError):
        return None
