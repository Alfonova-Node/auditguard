#!/usr/bin/env python3
"""Seed a demo dataset into an AuditGuard indexer SQLite database.

Produces a plausible scenario: a drainer address gets reported, challenged,
confirmed; a second report is rejected after dispute (challenger earns the
slash); escrow flows run against both clean and rejected addresses.

Usage: python3 seed_demo.py <db.sqlite3>
"""
import json
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1])
db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
db.execute("CREATE TABLE IF NOT EXISTS decoded (kind TEXT, block INT, tx TEXT, data TEXT, UNIQUE(tx, kind, data))")

DRAINER = "0x9f8a4c1e7b2d5a3f6e8c0d1b4a7f2e9c3d5b6a8f"
SCAMMER2 = "0x4b7e2d9f1a6c3e8d5b0f2a7c9e1d4b6f8a3c5e2d"
REPORTER = "0x71c3e9a5f2b8d4a6c1e7f3b9d5a2c8e4f6b1d3a7"
CHALLENGER = "0x2e6f9c4b8a1d5f3e7c0b2a8d4f6e1c9b3a5d7f2e"
BUYER = "0x5a8d2f7c4e1b9a6d3f8c2e5b7a0d4f9e6c1b3a8f"
SELLER = "0x8c1f4a7e3b6d9c2e5a8f1d4b7e0c3a6f9d2b5e8c"
SELLER2 = "0xf3a6d9c2b5e8a1f4d7c0e3b6a9f2d5c8e1b4a7f0"

def tx(i):
    return "0x" + f"{i:064x}"

def addr_topic(a):
    return "0x" + "0" * 24 + a[2:]

ev = []
block = 161_915_000
def add(kind, data):
    global block
    block += 3
    ev.append((kind, block, tx(block * 7 + len(ev)), data))

# 1. drainer reported (MALICIOUS) -> challenged -> confirmed
add("ThreatReported", {"target": DRAINER, "reporter": REPORTER, "level": 2})
add("ThreatChallenged", {"target": DRAINER, "challenger": CHALLENGER})
add("ThreatResolved", {"target": DRAINER, "valid": True, "by": REPORTER})

# 2. second address reported -> challenged -> rejected (challenger earns 50% slash)
add("ThreatReported", {"target": SCAMMER2, "reporter": REPORTER, "level": 1})
add("ThreatChallenged", {"target": SCAMMER2, "challenger": CHALLENGER})
add("ThreatResolved", {"target": SCAMMER2, "valid": False, "by": CHALLENGER})

# 3. escrows toward the flagged drainer would revert; flows below are clean sellers
add("EscrowOpened", {"id": 0, "buyer": BUYER, "seller": SELLER, "amount": 250000000, "deadline": 1765150000})
add("EscrowReleased", {"id": 0, "buyer": BUYER, "seller": SELLER, "amount": 250000000})
add("EscrowOpened", {"id": 1, "buyer": BUYER, "seller": SELLER2, "amount": 1200000000, "deadline": 1765400000})
add("EscrowReleased", {"id": 1, "buyer": BUYER, "seller": SELLER2, "amount": 1200000000})
add("EscrowOpened", {"id": 2, "buyer": REPORTER, "seller": SELLER, "amount": 75500000, "deadline": 1765600000})
add("EscrowRefunded", {"id": 2, "buyer": REPORTER, "seller": SELLER, "amount": 75500000})
add("EscrowOpened", {"id": 3, "buyer": BUYER, "seller": SELLER2, "amount": 3400000000, "deadline": 1765800000})

for kind, b, t, data in ev:
    db.execute("INSERT OR IGNORE INTO decoded (kind, block, tx, data) VALUES (?,?,?,?)",
               (kind, b, t, json.dumps(data)))
db.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('last_block', ?)", (str(block),))
db.commit()
print(f"seeded {len(ev)} demo events, last_block={block}")
