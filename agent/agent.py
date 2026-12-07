"""
TrustScan agent - run this on the machine you want to scan.

    python agent.py                 popup window (needs tkinter)
    python agent.py --console       prompts in the terminal instead
    python agent.py --console --demo   auto-approves (testing on ONE machine only)

The agent only answers when the owner approves the request on this machine
and the 6-digit code shown here is entered correctly on the dashboard.
"""
import argparse
import json
import queue
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import collector
from otp import PairingError, PairingManager

VERSION = "1.0"
manager = PairingManager()
incoming = queue.Queue()


class Handler(BaseHTTPRequestHandler):
    server_version = "TrustScanAgent/" + VERSION

    # ---- helpers
    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            return json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}

    def log_message(self, fmt, *args):
        print(f"[agent] {self.client_address[0]} {fmt % args}")

    # ---- routes
    def do_GET(self):
        url = urlparse(self.path)
        ip = self.client_address[0]

        if url.path == "/ping":
            info = collector.system_info()
            info.update({"agent": "TrustScan", "version": VERSION})
            return self._send(200, info)

        if url.path == "/pair/status":
            rid = parse_qs(url.query).get("request_id", [""])[0]
            st = manager.status(rid)
            if not st:
                return self._send(404, {"error": "Unknown request."})
            return self._send(200, st)

        if url.path == "/software":
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            if not manager.check_token(token):
                return self._send(401, {"error": "Not authorized. Pair with this device first."})
            items = collector.collect()
            manager.revoke_token(token)  # session ends after one scan
            return self._send(200, {"system": collector.system_info(), "items": items})

        self._send(404, {"error": "Not found."})

    def do_POST(self):
        ip = self.client_address[0]
        data = self._json_body()

        if self.path == "/pair/request":
            try:
                req = manager.create_request(ip)
            except PairingError as exc:
                return self._send(429, {"error": str(exc)})
            incoming.put(req)
            return self._send(200, {"request_id": req["id"]})

        if self.path == "/pair/verify":
            ok, token, state, left = manager.verify(
                str(data.get("request_id", "")), str(data.get("code", "")), ip)
            return self._send(200, {"ok": ok, "token": token, "state": state, "attempts_left": left})

        self._send(404, {"error": "Not found."})


def main():
    ap = argparse.ArgumentParser(description="TrustScan agent")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--console", action="store_true", help="ask for approval in the terminal")
    ap.add_argument("--demo", action="store_true", help="auto-approve (testing only, console mode)")
    args = ap.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"TrustScan agent {VERSION} listening on {args.host}:{args.port}")

    use_window = not (args.console or args.demo)
    if use_window:
        try:
            import tkinter  # noqa: F401
        except ImportError:
            print("tkinter is not installed, so using console mode instead.")
            print("Linux fix: sudo apt install python3-tk")
            use_window = False

    try:
        if use_window:
            import popup
            popup.run_window(manager, incoming)
        else:
            import popup
            if args.demo:
                print("DEMO MODE: requests are approved automatically. Use on one machine for testing only.")
            popup.run_console(manager, incoming, demo=args.demo)
    except KeyboardInterrupt:
        print("\nAgent stopped.")
        server.shutdown()


if __name__ == "__main__":
    main()
    