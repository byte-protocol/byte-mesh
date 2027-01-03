"""A separate BYTE node for the real «Whole device» test (tools/whole_device/realtest_windows.py): own data folder, own
join key (it does not join the live mesh), no hotspot or USB stick handling, ends by itself at cfg["until"].

python tools/whole_device/test_node.py --config CONFIG.json
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from mesh.node import Node, app_server  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    k = Node(ap.parse_args().config)
    k.start()
    s = app_server(k)
    k.event("start", f"Test node {k.name} on 127.0.0.1:{s.server_address[1]}")
    s.serve_forever()


if __name__ == "__main__":
    main()
