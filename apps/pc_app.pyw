"""BYTE Mesh as a Windows app (pywebview / WebView2): its own window with the interface of the local PC node."""
import json
import os

import webview

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    token = json.load(open(os.path.join(HERE, ".secret.json")))["token"]
    # Center of the main monitor (1920x1080 at 0,0)
    webview.create_window("BYTE Mesh · PC", f"http://127.0.0.1:8480/#t={token}", width=1300, height=900, x=310, y=90,
                          background_color="#0B1E2D", text_select=False)
    webview.start(private_mode=True)


if __name__ == "__main__":
    main()
