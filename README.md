# AuditGuard

Onchain security registry + USDG safe-escrow for Arbitrum — built in Rust with Stylus.

## What it does

**AuditGuard** is a gas-efficient smart contract (Stylus/Rust) that adds a
decentralized threat registry and a safe-payment escrow to any dApp:

1. **ThreatRegistry** — community members report malicious addresses
   (drainers, honeypots, scam contracts) with a **5 USDG stake**.
   - Every report enters a **72-hour dispute window**; anyone can challenge
     it with an equal stake.
   - Unchallenged reports auto-confirm (`finalize_threat`, permissionless).
   - False reports are slashed: **50% of the stake to the challenger,
     50% to the treasury** (anti-spam game theory).
   - Valid reports persist onchain as a shared "known bad" list.
2. **SafeEscrow** — buyers lock USDG in escrow toward a seller.
   - `open_escrow` reverts if the recipient is flagged in the registry —
     *funds can never be escrowed toward a known drainer*.
   - Deadline-based refunds, buyer-triggered release.

## Events

`ThreatReported`, `ThreatChallenged`, `ThreatResolved`,
`EscrowOpened`, `EscrowReleased`, `EscrowRefunded` — all indexed topics
(decoded by the indexer below).

## USDG integration

All stakes and escrow balances use **USDG (Paxos)**, verified on-chain:

| Network | Chain ID | USDG address | symbol / decimals |
|---|---|---|---|
| Arbitrum Sepolia | 421614 | `0xFFC95faa3d63Cde504a05B567C600B78C0b41892` | USDG / 6 |
| Robinhood Chain testnet | 46630 | `0x7E955252E15c84f5768B83c41a71F9eba181802F` | USDG / 6 |

`initialize(usdg)` points the contract at the deployed token address.

## Indexer

Stdlib-only Python service (`indexer/indexer.py`) — polls `eth_getLogs`,
stores raw + decoded events in SQLite, serves a JSON API:

```bash
python3 indexer/indexer.py \
    --rpc https://rpc.testnet.chain.robinhood.com \
    --contract 0x... \
    --db auditguard.sqlite3 --port 8920
```

Endpoints:
- `GET /api/health` — liveness + last synced block
- `GET /api/events?limit=50&type=EscrowOpened` — decoded event feed
- `GET /api/stats` — confirmed threats, escrow volume / release / refund aggregates

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo build --release
cargo stylus check
cargo stylus deploy --network arbitrum-sepolia
```

Post-deploy e2e test suite: `scripts/test_e2e.sh` (cast-based, 9 cases).

## License

MIT
