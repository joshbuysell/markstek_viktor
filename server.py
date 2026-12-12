#!/usr/bin/env python3
"""Marstek Venus local dashboard.

Polls the battery over the Marstek Local API (JSON over UDP, port 30000)
and serves a small web dashboard plus a JSON API on http://127.0.0.1:8730.

    python3 server.py                     # find the device by broadcast
    python3 server.py --ip 192.168.50.251 # or point at it directly
    python3 server.py --host 0.0.0.0      # open the page from a phone on the LAN
"""
import argparse
import collections
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
STATIC = ROOT / "static"
DATA = ROOT / "data"
HIST_FILE = DATA / "history.jsonl"

HISTORY_SEC = 24 * 3600        # kept in memory and served to the page
FILE_KEEP_SEC = 7 * 24 * 3600  # kept on disk between restarts
CALL_GAP = 1.0                 # the device drops requests sent back to back

POLL_METHODS = ["ES.GetStatus", "Bat.GetStatus", "PV.GetStatus", "ES.GetMode", "EM.GetStatus"]
SLOW_METHODS = ["Wifi.GetStatus", "BLE.GetStatus"]  # every few cycles only


class Device:
    def __init__(self, ip, port):
        self.ip = ip
        self.port = port
        self.info = None
        self.rid = 1000
        self.lock = threading.Lock()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        # Replies go back to the sender's port; some firmware only answers port 30000.
        s.bind(("", port))
        s.settimeout(0.4)
        self.sock = s

    def _recv_until(self, deadline, match):
        while time.time() < deadline:
            try:
                data, addr = self.sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                time.sleep(0.2)
                continue
            try:
                msg = json.loads(data)
            except ValueError:
                continue
            if "method" in msg:  # our own broadcast echoed back
                continue
            if match(msg, addr):
                return msg, addr
        return None, None

    def discover(self, timeout=4.0):
        with self.lock:
            self.rid += 1
            rid = self.rid
            req = {"id": rid, "method": "Marstek.GetDevice", "params": {"ble_mac": "0"}}
            for target in ("255.255.255.255",):
                try:
                    self.sock.sendto(json.dumps(req).encode(), (target, self.port))
                except OSError:
                    pass
            msg, addr = self._recv_until(
                time.time() + timeout,
                lambda m, a: m.get("id") == rid and isinstance(m.get("result"), dict),
            )
        if msg:
            self.info = msg["result"]
            self.info["src"] = msg.get("src")
            self.ip = msg["result"].get("ip") or addr[0]
            return True
        return False

    def call(self, method, params=None, timeout=3.0, retries=2):
        if not self.ip:
            return None
        params = {"id": 0} if params is None else params
        with self.lock:
            for _ in range(retries + 1):
                self.rid += 1
                rid = self.rid
                req = {"id": rid, "method": method, "params": params}
                try:
                    self.sock.sendto(json.dumps(req).encode(), (self.ip, self.port))
                except OSError:
                    time.sleep(CALL_GAP)
                    continue
                msg, _ = self._recv_until(
                    time.time() + timeout,
                    lambda m, a: a[0] == self.ip and m.get("id") == rid,
                )
                if msg is None:
                    time.sleep(CALL_GAP)
                    continue
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result") or {}
        return None


class State:
    def __init__(self, interval):
        self.lock = threading.Lock()
        self.interval = interval
        self.raw = {}
        self.updated = {}
        self.last_ok = None
        self.last_error = None
        self.history = collections.deque()

    def load_history(self):
        if not HIST_FILE.exists():
            return
        now = time.time()
        keep = []
        for line in HIST_FILE.read_text().splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("t", 0) >= now - FILE_KEEP_SEC:
                keep.append(row)
        HIST_FILE.write_text("".join(json.dumps(r) + "\n" for r in keep))
        for r in keep:
            if r["t"] >= now - HISTORY_SEC:
                self.history.append(r)

    def add_sample(self, row):
        self.history.append(row)
        cutoff = time.time() - HISTORY_SEC
        while self.history and self.history[0]["t"] < cutoff:
            self.history.popleft()
        DATA.mkdir(exist_ok=True)
        with HIST_FILE.open("a") as f:
            f.write(json.dumps(row) + "\n")


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def make_sample(t, res):
    es = res.get("ES.GetStatus") or {}
    bat = res.get("Bat.GetStatus") or {}
    pv = res.get("PV.GetStatus") or {}
    soc = num(es.get("bat_soc"))
    if soc is None:
        soc = num(bat.get("soc"))
    pv_sum = None
    pv_parts = [num(pv.get(f"pv{i}_power")) for i in range(1, 5)]
    if any(p is not None for p in pv_parts):
        pv_sum = sum(p or 0 for p in pv_parts)
    if pv_sum is None:
        pv_sum = num(es.get("pv_power"))
    row = {
        "t": int(t),
        "soc": soc,
        "ac": num(es.get("ongrid_power")),
        "off": num(es.get("offgrid_power")),
        "pv": pv_sum,
        "temp": num(bat.get("bat_temp")),
    }
    if row["soc"] is None and row["ac"] is None:
        return None
    return row


def poll_loop(dev, state):
    cycle = 0
    while True:
        t0 = time.time()
        if not dev.ip:
            if not dev.discover():
                with state.lock:
                    state.last_error = "Пристрій не знайдено в мережі"
                time.sleep(max(5, state.interval))
                continue
        if dev.info is None and cycle % 30 == 0:
            # Marstek.GetDevice only answers a broadcast, so ask that way for the model and firmware.
            known_ip = dev.ip
            if dev.discover() and known_ip and dev.ip != known_ip:
                dev.ip = known_ip  # another Marstek answered first; stay on the one we were given
                dev.info = None
            time.sleep(CALL_GAP)

        methods = list(POLL_METHODS)
        if cycle % 6 == 0:
            methods += SLOW_METHODS
        results, error = {}, None
        for m in methods:
            try:
                r = dev.call(m)
            except RuntimeError as e:
                r, error = None, str(e)
            if r is not None:
                results[m] = r
            time.sleep(CALL_GAP)

        now = time.time()
        with state.lock:
            for m, r in results.items():
                state.raw[m] = r
                state.updated[m] = int(now)
            if results:
                state.last_ok = now
                state.last_error = error
            else:
                state.last_error = error or "Пристрій не відповідає"
            row = make_sample(now, results)
            if row:
                state.add_sample(row)
        cycle += 1
        time.sleep(max(0.0, state.interval - (time.time() - t0)))


def make_handler(dev, state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj):
            self._send(200, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            elif url.path == "/api/state":
                with state.lock:
                    online = state.last_ok is not None and time.time() - state.last_ok < state.interval * 3 + 10
                    self._json({
                        "now": int(time.time()),
                        "ip": dev.ip,
                        "port": dev.port,
                        "device": dev.info,
                        "online": online,
                        "last_ok": int(state.last_ok) if state.last_ok else None,
                        "error": state.last_error,
                        "interval": state.interval,
                        "raw": state.raw,
                        "updated": state.updated,
                    })
            elif url.path == "/api/history":
                q = parse_qs(url.query)
                since = float(q.get("since", ["0"])[0] or 0)
                with state.lock:
                    rows = [r for r in state.history if r["t"] > since]
                self._json({"interval": state.interval, "rows": rows})
            else:
                self._send(404, b"not found", "text/plain")

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ip", help="IP батареї; без нього шукаємо широкомовним запитом")
    ap.add_argument("--udp-port", type=int, default=30000, help="порт Local API з застосунку Marstek")
    ap.add_argument("--host", default="127.0.0.1", help="адреса веб-сервера (0.0.0.0 — для доступу з мережі)")
    ap.add_argument("--port", type=int, default=8730, help="порт веб-сервера")
    ap.add_argument("--interval", type=float, default=10.0, help="як часто опитувати батарею, с")
    args = ap.parse_args()

    dev = Device(args.ip, args.udp_port)
    state = State(args.interval)
    state.load_history()
    threading.Thread(target=poll_loop, args=(dev, state), daemon=True).start()

    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(dev, state))
    print(f"Marstek dashboard: http://{args.host}:{args.port}  (UDP {args.ip or 'broadcast'}:{args.udp_port})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
