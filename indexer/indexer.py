#!/usr/bin/env python3
"""AuditGuard indexer — stdlib-only event indexer + JSON API for Arbitrum Stylus contracts.

Polls eth_getLogs for AuditGuard events, stores them in SQLite, and serves
a small JSON API for the frontend (default :8920).

Usage:
  python3 indexer.py --rpc https://rpc.testnet.chain.robinhood.com \
      --contract 0x... [--db auditguard.sqlite3] [--port 8920] [--once]

API endpoints:
  /api/events?limit=50&type=EscrowOpened   recent events
  /api/stats                               registry + escrow aggregates
  /api/health                              liveness + last block polled
"""
import argparse
import json
import sqlite3
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# topic0 hashes (keccak256 of event signatures, verified via cast sig-event)
EVENTS = {
    "0x6209b337533c91b51404a5bfb1ccbc3d6c261d4a7ebb5028f90e28e38700a84c": "ThreatReported",
    "0xbf83e15fff51dc20538d7fa885e337e9a4064acc527ab46567b7d3b794196ca0": "ThreatChallenged",
    "0xf2f4d05aa28095b9d7a5bc8b41afa76b77fbab3ddb32ca23d6c1fc2752a622bb": "ThreatResolved",
    "0x7a6f16e432587b71e44c588b9367d764bad6a3a3175b67689d36641451847fba": "EscrowOpened",
    "0x6244ed823ca6be0f11bc890c3fafcf3c29cb23420c14243642e930b5e07e6d0a": "EscrowReleased",
    "0xeac97bc1917fcedc984e3d0671d4e83b359890323d5d1c2de32b28d17c356ced": "EscrowRefunded",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain TEXT NOT NULL,
    block INTEGER NOT NULL,
    tx TEXT NOT NULL,
    log_index INTEGER NOT NULL,
    kind TEXT NOT NULL,
    raw TEXT NOT NULL,
    UNIQUE(chain, tx, log_index)
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY, value TEXT
);
"""

def rpc(call_id, method, params, rpc_url):
    body = json.dumps({"jsonrpc": "2.0", "id": call_id, "method": method, "params": params}).encode()
    req = urllib.request.Request(rpc_url, data=body, headers={
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    })
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())

def latest_block(rpc_url):
    return int(rpc(1, "eth_blockNumber", [], rpc_url)["result"], 16)

def fetch_logs(rpc_url, contract, from_block, to_block):
    topics = [list(EVENTS.keys())]
    res = rpc(2, "eth_getLogs", [{
        "address": contract,
        "topics": topics,
        "fromBlock": hex(from_block),
        "toBlock": hex(to_block),
    }], rpc_url)
    if "error" in res:
        raise RuntimeError(res["error"])
    return res["result"]

def store_events(db, chain, logs, end_block):
    cur = db.cursor()
    n = 0
    for log in logs:
        topic0 = log["topics"][0]
        kind = EVENTS.get(topic0, "unknown")
        block = int(log["blockNumber"], 16)
        cur.execute(
            "INSERT OR IGNORE INTO events (chain, block, tx, log_index, kind, raw) VALUES (?,?,?,?,?,?)",
            (chain, block, log["transactionHash"], int(log["logIndex"], 16), kind, json.dumps(log)),
        )
        n += cur.rowcount
    cur.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('last_block', ?)", (str(end_block),))
    db.commit()
    return n

def decode_event(kind, log):
    """Decode indexed + data fields from raw log topics/data (stdlib only)."""
    topics = log["topics"]
    data = log["data"][2:] if log["data"].startswith("0x") else log["data"]
    words = [data[i:i + 64] for i in range(0, len(data), 64)]
    addr = lambda t: "0x" + t[-40:]
    u = lambda w: int(w, 16)
    if kind == "ThreatReported":
        return {"target": addr(topics[1]), "reporter": addr(topics[2]), "level": u(words[0])}
    if kind == "ThreatChallenged":
        return {"target": addr(topics[1]), "challenger": addr(topics[2])}
    if kind == "ThreatResolved":
        return {"target": addr(topics[1]), "valid": u(words[0]) == 1, "by": addr(topics[2])}
    if kind == "EscrowOpened":
        return {"id": u(topics[1]), "buyer": addr(topics[2]), "seller": addr(topics[3]),
                "amount": u(words[0]) / 1e6, "deadline": u(words[1])}
    if kind == "EscrowReleased":
        return {"id": u(topics[1]), "seller": addr(topics[2]), "amount": u(words[0]) / 1e6}
    if kind == "EscrowRefunded":
        return {"id": u(topics[1]), "buyer": addr(topics[2]), "amount": u(words[0]) / 1e6}
    return {}

def sync(db, rpc_url, contract, chain, batch=2000):
    cur = db.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS decoded (kind TEXT, block INT, tx TEXT, data TEXT, UNIQUE(tx, kind, data))")
    row = cur.execute("SELECT value FROM meta WHERE key='last_block'").fetchone()
    tip = latest_block(rpc_url)
    start = int(row[0]) + 1 if row else max(tip - 100000, 1)
    total = 0
    while start <= tip:
        end = min(start + batch - 1, tip)
        try:
            logs = fetch_logs(rpc_url, contract, start, end)
        except RuntimeError as e:
            print(f"[warn] getLogs {start}-{end}: {e} (shrinking batch)")
            batch = max(batch // 2, 100)
            continue
        total += store_events(db, chain, logs, end)
        # decode any newly stored rows for this range
        for (_, block, tx, kind, raw) in cur.execute(
                "SELECT id, block, tx, kind, raw FROM events WHERE chain=? AND block BETWEEN ? AND ?",
                (chain, start, end)).fetchall():
            try:
                data = json.dumps(decode_event(kind, json.loads(raw)))
            except Exception:
                data = "{}"
            cur.execute("INSERT OR IGNORE INTO decoded (kind, block, tx, data) VALUES (?,?,?,?)",
                        (kind, block, tx, data))
        db.commit()
        start = end + 1
    return total, tip

def make_handler(db, db_lock, rpc_url, contract, chain):
    class Handler(BaseHTTPRequestHandler):
        DB_LOCK = db_lock
        def _json(self, obj, code=200):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            p = urlparse(self.path)
            q = parse_qs(p.query)
            with self.DB_LOCK:
                return self._route(p, q)

        def _route(self, p, q):
            if p.path == "/api/health":
                row = db.execute("SELECT value FROM meta WHERE key='last_block'").fetchone()
                return self._json({"ok": True, "chain": chain, "last_block": int(row[0]) if row else 0,
                                   "tip": latest_block(rpc_url)})
            if p.path == "/api/events":
                limit = int(q.get("limit", ["50"])[0])
                kind = q.get("type", [None])[0]
                if kind:
                    rows = db.execute(
                        "SELECT kind, block, tx, data FROM decoded WHERE kind=? ORDER BY rowid DESC LIMIT ?",
                        (kind, limit)).fetchall()
                else:
                    rows = db.execute(
                        "SELECT kind, block, tx, data FROM decoded ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
                return self._json([{"kind": k, "block": b, "tx": t, "data": json.loads(d)} for k, b, t, d in rows])
            if p.path == "/api/stats":
                flagged = db.execute("SELECT COUNT(*) FROM decoded WHERE kind='ThreatResolved' AND data LIKE '%\"valid\": true%'").fetchone()[0]
                opened = db.execute("SELECT COUNT(*), COALESCE(SUM(json_extract(data,'$.amount')),0) FROM decoded WHERE kind='EscrowOpened'").fetchone()
                released = db.execute("SELECT COUNT(*), COALESCE(SUM(json_extract(data,'$.amount')),0) FROM decoded WHERE kind='EscrowReleased'").fetchone()
                refunded = db.execute("SELECT COUNT(*), COALESCE(SUM(json_extract(data,'$.amount')),0) FROM decoded WHERE kind='EscrowRefunded'").fetchone()
                return self._json({
                    "confirmed_threats": flagged,
                    "escrows_opened": opened[0], "escrow_volume_usdg": opened[1],
                    "escrows_released": released[0], "released_volume_usdg": released[1],
                    "escrows_refunded": refunded[0], "refunded_volume_usdg": refunded[1],
                })
            if p.path == "/api/address":
                return self._api_address(q)
            if p.path == "/" or p.path == "/index.html":
                return self._serve_static("index.html")
            if p.path.startswith("/api/"):
                self._json({"error": "not found"}, 404)
                return
            return self._serve_static(p.path.lstrip("/"))

        def _serve_static(self, rel):
            import os
            base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend")
            fp = os.path.normpath(os.path.join(base, rel))
            if not fp.startswith(os.path.normpath(base)) or not os.path.isfile(fp):
                self._json({"error": "not found"}, 404)
                return
            ctype = {"html": "text/html", "js": "application/javascript", "css": "text/css",
                     "svg": "image/svg+xml", "png": "image/png", "json": "application/json",
                     "mp4": "video/mp4", "webm": "video/webm"}.get(
                         fp.rsplit(".", 1)[-1], "application/octet-stream")
            with open(fp, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _api_address(self, q):
            addr = (q.get("addr", [""])[0] or "").lower()
            if not addr.startswith("0x") or len(addr) != 42:
                return self._json({"error": "bad address"}, 400)
            rows = db.execute(
                "SELECT kind, block, tx, data FROM decoded WHERE data LIKE ? ORDER BY rowid DESC LIMIT 100",
                (f"%{addr}%",)).fetchall()
            events = [{"kind": k, "block": b, "tx": t, "data": json.loads(d)} for k, b, t, d in rows]
            # registry verdict: follow the latest relevant event for this address
            verdict = "clean"
            for e in reversed(events):  # oldest -> newest
                d = e["data"]
                tgt = d.get("target", "").lower()
                if tgt != addr:
                    continue
                if e["kind"] in ("ThreatReported", "ThreatChallenged"):
                    verdict = "flagged"
                elif e["kind"] == "ThreatResolved":
                    verdict = "flagged" if d.get("valid") else "clean"
            return self._json({"address": addr, "verdict": verdict, "events": events})

        def log_message(self, *a):
            pass

    return Handler

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--contract", required=True)
    ap.add_argument("--db", default="auditguard.sqlite3")
    ap.add_argument("--port", type=int, default=8920)
    ap.add_argument("--chain", default=None, help="display name; defaults to host from --rpc")
    ap.add_argument("--once", action="store_true", help="sync once and exit (no HTTP server)")
    args = ap.parse_args()
    chain = args.chain or urlparse(args.rpc).hostname or "unknown"

    db = sqlite3.connect(args.db, check_same_thread=False)
    db_lock = threading.Lock()
    db.executescript(SCHEMA)
    with db_lock:
        n, tip = sync(db, args.rpc, args.contract, chain)
    print(f"[indexer] synced {n} new events up to block {tip}")
    if args.once:
        return

    def sync_loop():
        while True:
            time.sleep(30)
            try:
                with db_lock:
                    n, _ = sync(db, args.rpc, args.contract, chain)
                if n:
                    print(f"[indexer] +{n} events")
            except Exception as e:
                print(f"[indexer] sync error: {e}")

    threading.Thread(target=sync_loop, daemon=True).start()
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), make_handler(db, db_lock, args.rpc, args.contract, chain))
    print(f"[indexer] API listening on :{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
