"""Bundle several ways into one connection (multipath): chunks with a running number go out over the ways in
proportion to their measured rate; the receiver puts them back in order. A way that fails hands its chunks to the others.

A way is any object with .rate (bit/s, measured), .send(seq, chunk) (raises OSError when down) and
.alive. Examples: a phone call, a second parallel call, Bluetooth, Wi-Fi Direct, SMS (tiny, 140 bytes).
"""
CHUNK = 128


def split(data: bytes):
    return [(i, data[i * CHUNK:(i + 1) * CHUNK]) for i in range(-(-len(data) // CHUNK))]


def distribute(chunks, ways):
    """Weighted round robin by rate; returns {way index: [seq, ...]}. Dead ways get nothing."""
    live = [i for i, w in enumerate(ways) if w.alive and w.rate > 0]
    if not live:
        raise OSError("no way available")
    credit = {i: 0.0 for i in live}
    plan = {i: [] for i in live}
    total = sum(ways[i].rate for i in live)
    for seq, _ in chunks:
        for i in live:
            credit[i] += ways[i].rate / total
        best = max(live, key=lambda i: credit[i])
        credit[best] -= 1
        plan[best].append(seq)
    return plan


def send(data: bytes, ways):
    chunks = dict(split(data))
    pending = set(chunks)
    while pending:
        plan = distribute([(s, chunks[s]) for s in sorted(pending)], ways)
        for i, seqs in plan.items():
            for s in seqs:
                try:
                    ways[i].send(s, chunks[s])
                    pending.discard(s)
                except OSError:
                    ways[i].alive = False
                    break


class Reassembly:
    def __init__(self, total_chunks):
        self.total, self.parts = total_chunks, {}

    def add(self, seq, chunk):
        self.parts[seq] = chunk

    @property
    def done(self):
        return len(self.parts) == self.total

    def data(self):
        return b"".join(self.parts[i] for i in range(self.total))
