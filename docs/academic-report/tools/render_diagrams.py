"""Render the Mermaid sources of this folder's diagrams to SVG and PNG.

    python render_diagrams.py <mermaid.min.js> [name ...]

Reads ../diagrams/src/*.mmd and writes ../diagrams/svg/<name>.svg and
../diagrams/png/<name>.png. With names given, only those diagrams are rendered.

Needs Microsoft Edge (or another Chromium browser, see EDGE below), the Python
package `websocket-client`, and a local copy of mermaid.min.js (version 10.9.3
was used: https://cdn.jsdelivr.net/npm/mermaid@10.9.3/dist/mermaid.min.js).
The diagrams can also be edited and exported at https://mermaid.live without
this script.
"""
import base64
import json
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import websocket

HERE = Path(__file__).resolve().parent
SOURCES = HERE.parent / "diagrams" / "src"
SVG_OUT = HERE.parent / "diagrams" / "svg"
PNG_OUT = HERE.parent / "diagrams" / "png"
EDGE = next((path for path in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                               r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                               r"C:\Program Files\Google\Chrome\Application\chrome.exe") if Path(path).exists()), None)
DEBUG_PORT = 9395
PNG_SCALE = 2.5          # device pixels per CSS pixel, for print resolution

CONFIG = {
    "startOnLoad": False,
    "securityLevel": "loose",
    "theme": "base",
    "fontFamily": "Segoe UI, Arial, sans-serif",
    "themeVariables": {
        "fontFamily": "Segoe UI, Arial, sans-serif", "fontSize": "18px",
        "primaryColor": "#eef3fb", "primaryBorderColor": "#35507f", "primaryTextColor": "#111111",
        "secondaryColor": "#f6f1e3", "secondaryBorderColor": "#8a6d1f", "tertiaryColor": "#f4f4f4",
        "tertiaryBorderColor": "#777777", "lineColor": "#333333", "textColor": "#111111",
        "clusterBkg": "#fafafa", "clusterBorder": "#999999", "edgeLabelBackground": "#ffffff",
        "actorBkg": "#eef3fb", "actorBorder": "#35507f", "signalColor": "#222222", "signalTextColor": "#111111",
        "noteBkgColor": "#fff8dc", "noteBorderColor": "#8a6d1f", "activationBkgColor": "#dfe7f5",
    },
    "flowchart": {"htmlLabels": False, "useMaxWidth": False, "curve": "basis", "nodeSpacing": 24, "rankSpacing": 30,
                  "padding": 9, "subGraphTitleMargin": {"top": 6, "bottom": 26}},
    "sequence": {"useMaxWidth": False, "mirrorActors": False, "messageFontSize": 17, "actorFontSize": 17,
                 "noteFontSize": 15, "wrap": True, "width": 128, "height": 48, "actorMargin": 14,
                 "messageMargin": 24, "boxMargin": 6, "boxTextMargin": 4, "noteMargin": 6,
                 "diagramMarginX": 10, "diagramMarginY": 8},
    "er": {"useMaxWidth": False, "fontSize": 15},
    "state": {"useMaxWidth": False},
    "class": {"useMaxWidth": False},
}


def main():
    if len(sys.argv) < 2 or EDGE is None:
        raise SystemExit(__doc__)
    mermaid = Path(sys.argv[1]).resolve()
    wanted = set(sys.argv[2:])
    sources = [path for path in sorted(SOURCES.glob("*.mmd")) if not wanted or path.stem in wanted]
    SVG_OUT.mkdir(parents=True, exist_ok=True)
    PNG_OUT.mkdir(parents=True, exist_ok=True)

    work = Path(tempfile.mkdtemp(prefix="mermaid-render-"))
    host = work / "host.html"
    host.write_text(
        "<!doctype html><html><head><meta charset='utf-8'><style>body{margin:0;background:#fff}"
        "#host{display:inline-block;padding:14px;background:#fff}</style></head><body><div id='host'></div>"
        f"<script src='{mermaid.as_uri()}'></script></body></html>", encoding="utf-8")
    browser = subprocess.Popen([EDGE, "--headless=new", f"--remote-debugging-port={DEBUG_PORT}",
                                f"--user-data-dir={work / 'profile'}", "--remote-allow-origins=*", "--no-first-run",
                                "--disable-gpu", "--hide-scrollbars", "--allow-file-access-from-files", host.as_uri()])
    try:
        page = None
        started = time.time()
        while page is None and time.time() - started < 180:
            if browser.poll() is not None:
                raise RuntimeError(f"The browser ended with exit code {browser.returncode}")
            try:
                targets = json.load(urllib.request.urlopen(f"http://127.0.0.1:{DEBUG_PORT}/json", timeout=2))
                page = next(target for target in targets if target["type"] == "page")
            except Exception:
                time.sleep(0.5)
        connection = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=120)
        counter = 0

        def send(method, **params):
            nonlocal counter
            counter += 1
            connection.send(json.dumps({"id": counter, "method": method, "params": params}))
            while True:
                message = json.loads(connection.recv())
                if message.get("id") == counter:
                    if "error" in message:
                        raise RuntimeError(f"{method}: {message['error']}")
                    return message["result"]

        def evaluate(expression):
            result = send("Runtime.evaluate", expression=expression, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in result:
                details = result["exceptionDetails"]
                raise RuntimeError(details.get("exception", {}).get("description") or details.get("text"))
            return result["result"].get("value")

        send("Page.enable")
        send("Runtime.enable")
        send("Emulation.setDeviceMetricsOverride", width=2400, height=1600, deviceScaleFactor=PNG_SCALE, mobile=False)
        for _ in range(120):
            if evaluate("typeof mermaid !== 'undefined'"):
                break
            time.sleep(0.5)
        evaluate(f"mermaid.initialize({json.dumps(CONFIG)})")

        for index, source in enumerate(sources):
            text = source.read_text(encoding="utf-8")
            try:
                svg = evaluate(
                    f"mermaid.render('diagram{index}', {json.dumps(text)}).then((result) => {{"
                    "document.getElementById('host').innerHTML = result.svg; return result.svg; })")
            except RuntimeError as error:
                print(f"FAILED {source.name}: {str(error)[:400]}")
                continue
            time.sleep(0.3)
            box = evaluate("(() => { const r = document.getElementById('host').getBoundingClientRect();"
                           " return [r.left, r.top, r.width, r.height]; })()")
            (SVG_OUT / f"{source.stem}.svg").write_text(svg, encoding="utf-8")
            data = send("Page.captureScreenshot", format="png", captureBeyondViewport=True,
                        clip={"x": box[0], "y": box[1], "width": box[2], "height": box[3], "scale": 1})["data"]
            (PNG_OUT / f"{source.stem}.png").write_bytes(base64.b64decode(data))
            print(f"rendered {source.stem}: {round(box[2])} x {round(box[3])} CSS px")
        try:
            send("Browser.close")
        except Exception:
            pass
    finally:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(browser.pid)], capture_output=True)


if __name__ == "__main__":
    main()
