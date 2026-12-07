#!/usr/bin/env python3
"""AuditGuard HackQuest project fields — dry-run submission payload (D7).

Usage: python3 hq_payload.py          -> prints the payload JSON
Auth token is injected by the caller (browser page context); never stored here.
"""
import json

PROJECT = {
    "name": "AuditGuard",
    "description": (
        "AuditGuard is an onchain security registry + USDG safe-escrow built in Rust "
        "with Arbitrum Stylus. Community members stake 5 USDG to report malicious "
        "addresses; every report faces a 72-hour dispute window where anyone can "
        "challenge it with an equal stake. Unchallenged reports auto-confirm "
        "(permissionless finalize). False reports are slashed 50/50 between the "
        "challenger and treasury — spam becomes unprofitable. The SafeEscrow module "
        "locks USDG for a seller and refuses to open if the recipient is flagged in "
        "the registry, so funds can never be escrowed toward a known drainer. "
        "Ships with a stdlib-only event indexer (getLogs -> SQLite -> JSON API) and "
        "a live dashboard at https://auditguard.alfonodes.cc.cd."
    ),
    "demoVideo": "https://auditguard.alfonodes.cc.cd/demo.mp4",
    "deployEcosystem": "Arbitrum",
    "repoUrl": "https://github.com/Alfonova-Node/auditguard",
    "contractAddress": None,  # filled after Stylus activation resumes + deploy
}

SUBMIT_FIELDS = {
    "projectName": "AuditGuard",
    "oneLiner": "Staked threat registry + USDG safe-escrow that refuses flagged counterparties",
    "problem": (
        "Billions flow through smart contracts, yet there is no shared, onchain "
        '"known bad" list. Drainer addresses simply move to the next victim, and '
        "payment flows have no way to check who they are paying."
    ),
    "solution": (
        "AuditGuard makes threat reporting a staked, disputable, onchain game: "
        "reporters post 5 USDG, reports face a 72h dispute window, false reports "
        "are slashed 50/50, and escrows reading the registry revert toward flagged "
        "recipients. Protection-first: the flag is live during the dispute window."
    ),
    "usdgIntegration": (
        "USDG is the settlement asset for every stake and escrow: report stakes, "
        "challenge stakes, slash payouts (50% challenger / 50% treasury), escrow "
        "locks, releases and refunds all use Paxos USDG (verified on-chain: 6 "
        "decimals on Arbitrum Sepolia and Robinhood Chain)."
    ),
    "techStack": (
        "Rust + Arbitrum Stylus (stylus-sdk 0.10.10), six indexed SolEvent topics, "
        "sol_interface! IErc20 integration, cast-based e2e test suite (9 cases), "
        "stdlib-only Python indexer, single-file dark dashboard."
    ),
    "whyArbitrum": (
        "Stylus lets the whole registry + escrow logic run in Rust at a fraction "
        "of EVM gas cost, which is what makes per-report staking and 72h windows "
        "economical. Deploying on Robinhood Chain (Arbitrum orbit stack) brings "
        "the protection to a retail fintech audience."
    ),
}

if __name__ == "__main__":
    print(json.dumps({"project": PROJECT, "submitFields": SUBMIT_FIELDS}, indent=2))
