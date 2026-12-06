# AuditGuard

Onchain security registry + USDG safe-escrow for Arbitrum — built in Rust with Stylus.

## What it does

**AuditGuard** is a gas-efficient smart contract (Stylus/Rust) that adds a
decentralized threat registry and a safe-payment escrow to any dApp:

1. **ThreatRegistry** — community members report malicious addresses
   (drainers, honeypots, scam contracts) with a **USDG stake**.
   - False reports are slashed by the resolver (anti-spam game theory).
   - Valid reports persist onchain as a shared "known bad" list.
2. **SafeEscrow** — buyers lock USDG in escrow toward a seller.
   - `open_escrow` reverts if the recipient is flagged in the registry —
     *funds can never be escrowed toward a known drainer*.
   - Deadline-based refunds, buyer-triggered release.

## Why Stylus

- Rust: full type-safety, no Solidity footguns in the escrow math.
- Arbitrum Stylus executes WASM at ~10x cheaper than EVM — cheap enough
  to run per-transaction registry checks.

## USDG integration

All stakes and escrow balances use **USDG (Paxos)** on Arbitrum.
`initialize(usdg)` points the contract at the deployed token address.

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo build --release
cargo stylus check
cargo stylus deploy --network arbitrum-sepolia
```

## License

MIT
