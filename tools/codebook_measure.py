"""Wire bytes over a simulated call with and without the codebook: python tools/codebook_measure.py
(moved out of mesh/phone 15.12.2026, task 096e: a measurement script drives a whole node, so it is a tool, not part of the
link layer's call way; mesh/layers.py KNOWN_DEBTS phone -> node is gone)."""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mesh import codebook, link  # noqa: E402
from mesh.node import Node  # noqa: E402
from mesh.phone.modem import Modem  # noqa: E402
from mesh.phone.stream import PhoneSocket, SimLine  # noqa: E402

TEXTS = {"de": "Hallo Ben, wie geht es dir? Treffen wir uns um sechs Uhr?", "en": "Hello Ben, how are you? Shall we meet at six o'clock?",
         "fr": "Bonjour Ben, comment vas-tu ? On se retrouve à six heures ?", "it": "Ciao Ben, come stai? Ci vediamo alle sei?",
         "es": "Hola Ben, ¿cómo estás? ¿Quedamos a las seis?"}
HELD = {"de": "Der Zug hat Versp\u00e4tung, ich komme erst gegen halb sieben an.", "en": "The train is delayed, I will only arrive around half past six.",
        "fr": "Le train a du retard, j'arriverai seulement vers six heures et demie.", "it": "Il treno è in ritardo, arriverò solo verso le sei e mezza.",
        "es": "El tren va con retraso, solo llegaré hacia las seis y media."}


def run(kind):
    from tests.test_mesh import make_config
    f = tempfile.mkdtemp()
    a, b = Node(make_config(f, "Anna", 18651)), Node(make_config(f, "Ben", 18652))
    la, lb = SimLine.pair()
    m = Modem(16, 16)
    sa, sb = PhoneSocket(la, m), PhoneSocket(lb, m)
    a.attach_stream(sa, True, kind)
    b.attach_stream(sb, False, kind)
    while b.signing_key.id not in a.topo or a.signing_key.id not in b.topo:
        time.sleep(0.5)
    time.sleep(3)
    connect = sa.bytes_out + sb.bytes_out
    for t in TEXTS.values():
        a.send_chat(b.signing_key.id, t)
        time.sleep(3)
    total = sa.bytes_out + sb.bytes_out
    n = sum(1 for c in b.chat if c["direction"] == "in")
    for x in (a, b):
        x.running = False
        for l in list(x.links.values()):
            l.close()
    sa.close(); sb.close()
    return connect, total - connect, n


def main():
    link.SLOW_KINDS = ()            # plain JSON form
    plain = run("call")
    link.SLOW_KINDS = ("call",)     # codebook form
    coded = run("call")
    print("phase            plain    codebook  factor")
    for name, p, c in (("connect", plain[0], coded[0]), ("5 chat messages", plain[1], coded[1])):
        print(f"{name:16} {p:6} B {c:6} B  {p / c:.2f}")
    print("chat messages delivered (plain/codebook):", plain[2], coded[2])
    for lang, t in TEXTS.items():
        print("text (close to the training phrases)", lang, len(t.encode()), "->", len(codebook.pack_text(t)))
    for lang, t in HELD.items():
        print("text (held out, not in the dictionary)", lang, len(t.encode()), "->", len(codebook.pack_text(t)))


if __name__ == "__main__":
    main()
