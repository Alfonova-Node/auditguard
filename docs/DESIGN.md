# AuditGuard — Design & Contract Specification

**Version:** 0.2.0 (D2 spec) · **Status:** implementation-ready
**Target:** Arbitrum Stylus (Rust/WASM) on Arbitrum Sepolia + Robinhood Chain testnet
**Stablecoin:** USDG (Paxos Global Dollar) — extra consideration track

---

## 1. Problem

Every wallet flow — payments, airdrop claims, DeFi onboarding — is one interaction away from
a drainer contract, a honeypot token, or a flagged mule address. Today that intelligence lives
in off-chain databases (scam Sniffer, Chainabuse): slow, mutable, and not composable by smart
contracts. A payment contract cannot ask a website "is this address safe?".

**AuditGuard makes risk a first-class onchain primitive**: a staked threat registry that smart
contracts can query synchronously, and a USDG escrow that *refuses to lock funds toward a
flagged counterparty*. Protection happens at the moment of transfer, not after.

## 2. Product

Two modules, one contract (single deploy, shared registry):

1. **ThreatRegistry** — community members report malicious addresses (drainer, honeypot,
   mule) with a 5 USDG stake. A maintainer resolves reports: valid reports keep the flag
   (stake is kept as insurance-fund revenue); false reports are cleared and slash the
   reporter's stake. Staking makes spam economically irrational and gives the registry a
   skin-in-the-game signal, not an anonymous blacklist.
2. **SafeEscrow** — buyer locks USDG against a seller. Opening reverts if the seller is
   flagged (`risk_level > 0`). Buyer releases on delivery; refund after deadline. The escrow
   is a *consumer* of the registry — the canonical demo of composability.

**Why USDG:** regulated, yield-backed global dollar from Paxos. Escrow in USDG = payments
that neither lose purchasing power nor touch an unregulated token; reporting stakes in USDG
= enforcement economics in a real unit of account.

## 3. Architecture

```
┌──────────────┐   report + stake    ┌─────────────────────────┐
│  Reporter    │ ──────────────────▶ │      AuditGuard          │
└──────────────┘                     │  (Stylus Rust/WASM)      │
                                     │  ├ ThreatRegistry        │
┌──────────────┐   resolve           │  └ SafeEscrow            │
│ Maintainer   │ ──────────────────▶ └───────┬─────────┬───────┘
└──────────────┘                             │         │
                                     risk_of(addr)    transferFrom/transfer
                                     (sync, free)             │
┌──────────────┐   open/release      ┌──────────────┐   ┌────────────┐
│ Buyer/Seller │ ◀─────────────────▶ │   Escrows    │   │ USDG token │
└──────────────┘                     └──────────────┘   └────────────┘
```

- Registry checks are **synchronous internal calls** — no oracle, no off-chain indexer needed
  for the core safety property. Indexers (D4) exist only for UI analytics.
- Single-contract design avoids cross-contract trust assumptions in v1.

## 4. Contract Specification

### 4.1 Roles
| Role | Power |
|---|---|
| Reporter (any) | `report_threat` — stake 5 USDG, set level SUSPECT/MALICIOUS |
| Maintainer (owner) | `resolve_threat` — validate or reject a report |
| Buyer | `open_escrow`, `release`, `refund` (own escrow, post-deadline) |

### 4.2 State
| Field | Type | Purpose |
|---|---|---|
| `owner` | address | maintainer |
| `usdg` | address | USDG token (immutable after init) |
| `risk_level` | map addr→u8 | 0 clean · 1 suspect · 2 malicious |
| `reporter` / `stake` / `reported_at` | maps | report provenance + stake |
| `escrow_buyer/seller/amount/deadline/settled` | maps | escrow bookkeeping |
| `next_id` | u256 | escrow id counter |
| `total_escrowed` | u256 | protocol TVL metric |

### 4.3 Interface (v0.1 implemented)
```
initialize(usdg)                    once; sets owner + token
report_threat(target, level)        pulls 5 USDG stake from reporter
resolve_threat(target, is_valid)    owner-only; invalid ⇒ flag cleared, stake retained
is_risky(target) → bool             view
risk_of(target) → u8                view
open_escrow(seller, amount, deadline) → id   reverts if seller flagged
release(id)                         buyer → seller payout
refund(id)                          buyer, only after deadline
escrow_info(id), total_escrowed()   views
```

### 4.4 Invariants
1. `total_escrowed == Σ unsettled escrow_amount` — enforced at open/release/refund.
2. A flagged address can never be an escrow counterparty after flagging (open reverts).
3. Every escrow locks real USDG: `open` pulls tokens before state writes complete.
4. Stake is either (a) held by contract as treasury, or (b) zero — never double-counted.
5. `initialize` callable exactly once (owner-zero check).

### 4.5 Threat model
| Attack | Mitigation |
|---|---|
| Spam reports to grief sellers | 5 USDG stake; false report ⇒ stake forfeited to treasury |
| Reporter/funder collusion | v2: dispute window + second staker can challenge (§7) |
| Front-running flag to trap escrowed funds | Funds already escrowed are unaffected by later flags; only new opens revert |
| Owner censorship | Single maintainer in v1; v2 multisig + onchain appeal |
| Reentrancy via ERC20 | transfers made after state updates; USDG (non-reentrant standard ERC20) |
| Registry poisoning by stake-then-withdraw | No withdraw path in v1 by design |

## 5. Events (v0.2 — added in D3)

`ThreatReported(target, reporter, level)` · `ThreatResolved(target, valid, by)`
`EscrowOpened(id, buyer, seller, amount, deadline)` · `EscrowReleased(id)`
`EscrowRefunded(id)` — indexed for the D4 indexer + frontend.

## 6. Test plan (D3 gate)
- unit: init-once, bad level, already-flagged, stake transfer emitted, resolve both branches
- e2e (cast, on-chain): open toward flagged ⇒ revert; open→release→balance check; refund
  before deadline ⇒ revert, after deadline ⇒ OK
- property: `total_escrowed` tracked across 20 random open/release/refund sequences

## 7. Roadmap
- **v1.0 (this buildathon):** registry + escrow + events + frontend + indexer (D2–D7)
- **v1.1:** dispute window (report → 72h challengeable → auto-finalize), reporter slash
  split (50% challenger / 50% treasury), owner → 2/3 multisig
- **v1.2:** SDK/iframe "Pay with USDG, risk-checked" widget; per-transaction insurance fee
  funded by treasury stakes; Robinhood Chain mainnet when public

## 8. Judging mapping
- **Contract quality:** 0.10.10 idiomatic Stylus, storage-typed maps, invariant-driven tests
- **PMF:** payment protection is the #1 retail ask in stablecoin payments (drainer epidemic)
- **Innovation:** risk as a synchronous onchain primitive other contracts can call
- **Real problem:** registry seeded with real drainer/honeypot addresses from public reports
- **USDG integration:** stakes + escrow + fee accounting all in USDG
