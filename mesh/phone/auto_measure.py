"""Before/after per codec: python -m mesh.phone.auto_measure [codec ...]"""
import sys

from .codec_sim import CODECS, through
from .auto import choose


def main():
    print("codec | before: single tone (goodput bit/s) | after: best profile (goodput bit/s) | table")
    for codec in sys.argv[1:] or CODECS:
        ch = lambda x, c=codec: through(x, c)
        name, md, g, table = choose(ch)
        before = table.get("fsk32x10") or table.get("fsk16x10") or table.get("fsk16x16") or 0
        before = max(table.get(k, 0) for k in ("fsk16x16", "fsk16x10", "fsk32x10"))
        print(codec, "|", before, "|", name, g, "|", table, flush=True)


if __name__ == "__main__":
    main()
