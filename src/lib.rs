//! AuditGuard — onchain security registry + USDG safe-escrow for Arbitrum (Stylus).
//!
//! Design v0.1.0:
//! 1. ThreatRegistry — community reports malicious addresses (drainers, honeypots)
//!    backed by a USDG stake; false reports get slashed.
//! 2. SafeEscrow — USDG payments held in escrow; funds locked until the counterparty
//!    passes the registry check, with deadline refunds.
//!
//! Built against stylus-sdk 0.10.10.

extern crate alloc;

use stylus_sdk::alloy_primitives::{Address, U256, U64, U8};
use stylus_sdk::prelude::*;

sol_interface! {
    interface IErc20 {
        function transfer(address to, uint256 amount) external returns (bool);
        function transferFrom(address from, address to, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
    }
}

pub const LEVEL_CLEAN: u8 = 0;
pub const LEVEL_SUSPECT: u8 = 1;
pub const LEVEL_MALICIOUS: u8 = 2;

/// Minimum report stake: 5 USDG (6 decimals).
pub const REPORT_STAKE: U256 = U256::from_limbs([5_000_000u64, 0, 0, 0]);

sol_storage! {
    #[entrypoint]
    pub struct AuditGuard {
        /// owner / admin
        address owner;
        /// USDG token address
        address usdg;
        /// address -> risk level (0 clean, 1 suspect, 2 malicious)
        mapping(address => uint8) risk_level;
        /// address -> reporter who staked
        mapping(address => address) reporter;
        /// address -> stake amount held
        mapping(address => uint256) stake;
        /// address -> report timestamp
        mapping(address => uint64) reported_at;
        /// escrow id -> buyer
        mapping(uint256 => address) escrow_buyer;
        /// escrow id -> seller/recipient
        mapping(uint256 => address) escrow_seller;
        /// escrow id -> amount
        mapping(uint256 => uint256) escrow_amount;
        /// escrow id -> deadline (unix secs)
        mapping(uint256 => uint64) escrow_deadline;
        /// escrow id -> settled flag
        mapping(uint256 => bool) escrow_settled;
        /// next escrow id
        uint256 next_id;
        /// total value currently in escrow
        uint256 total_escrowed;
    }
}

#[public]
impl AuditGuard {
    /// One-time init at deployment.
    pub fn initialize(&mut self, usdg: Address) -> Result<(), Vec<u8>> {
        if !self.owner.get().is_zero() {
            return Err(b"already initialized".to_vec());
        }
        self.owner.set(self.vm().msg_sender());
        self.usdg.set(usdg);
        Ok(())
    }

    /// Report an address as malicious/suspect, staking USDG.
    pub fn report_threat(&mut self, target: Address, level: u8) -> Result<(), Vec<u8>> {
        if level == LEVEL_CLEAN || level > LEVEL_MALICIOUS {
            return Err(b"bad level".to_vec());
        }
        if self.risk_level.get(target) == U8::from(LEVEL_MALICIOUS) {
            return Err(b"already flagged".to_vec());
        }
        // pull the stake from the reporter
        let usdg = self.usdg.get();
        let token = IErc20::new(usdg);
        let reporter = self.vm().msg_sender();
        token.transfer_from(self.vm(), ZeroCtx, reporter, self.vm().contract_address(), REPORT_STAKE)?;

        self.risk_level.insert(target, U8::from(level));
        self.reporter.insert(target, reporter);
        self.stake.insert(target, REPORT_STAKE);
        self.reported_at.insert(target, U64::from(self.vm().block_timestamp()));
        Ok(())
    }

    /// Admin resolves a report. Valid -> keep flag; invalid -> slash reporter's
    /// stake to the contract (anti-spam) and clear the flag.
    pub fn resolve_threat(&mut self, target: Address, is_valid: bool) -> Result<(), Vec<u8>> {
        if self.vm().msg_sender() != self.owner.get() {
            return Err(b"only owner".to_vec());
        }
        if is_valid {
            // stake stays in the contract treasury (insurance fund)
            self.stake.insert(target, U256::ZERO);
        } else {
            self.risk_level.insert(target, U8::from(LEVEL_CLEAN));
            self.reporter.insert(target, Address::ZERO);
            self.stake.insert(target, U256::ZERO);
            self.reported_at.insert(target, U64::from(0u64));
        }
        Ok(())
    }

    /// Registry lookup.
    pub fn is_risky(&self, target: Address) -> bool {
        self.risk_level.get(target) != U8::from(LEVEL_CLEAN)
    }

    pub fn risk_of(&self, target: Address) -> u8 {
        self.risk_level.get(target).as_limbs()[0] as u8
    }

    /// Open a USDG escrow toward `seller`. Reverts if the recipient is flagged.
    pub fn open_escrow(&mut self, seller: Address, amount: U256, deadline_secs: u64) -> Result<U256, Vec<u8>> {
        if amount.is_zero() {
            return Err(b"zero amount".to_vec());
        }
        if self.is_risky(seller) {
            return Err(b"recipient flagged by registry".to_vec());
        }
        let usdg = self.usdg.get();
        let token = IErc20::new(usdg);
        let buyer = self.vm().msg_sender();
        token.transfer_from(self.vm(), ZeroCtx, buyer, self.vm().contract_address(), amount)?;

        let id = self.next_id.get();
        self.escrow_buyer.insert(id, buyer);
        self.escrow_seller.insert(id, seller);
        self.escrow_amount.insert(id, amount);
        self.escrow_deadline.insert(id, U64::from(self.vm().block_timestamp() + deadline_secs));
        self.escrow_settled.insert(id, false);
        self.next_id.set(id + U256::from(1u8));
        self.total_escrowed.set(self.total_escrowed.get() + amount);
        Ok(id)
    }

    /// Buyer releases funds to the seller.
    pub fn release(&mut self, id: U256) -> Result<(), Vec<u8>> {
        let buyer = self.escrow_buyer.get(id);
        if self.vm().msg_sender() != buyer {
            return Err(b"not buyer".to_vec());
        }
        if self.escrow_settled.get(id) {
            return Err(b"already settled".to_vec());
        }
        let seller = self.escrow_seller.get(id);
        let amount = self.escrow_amount.get(id);
        self.escrow_settled.insert(id, true);
        self.total_escrowed.set(self.total_escrowed.get() - amount);
        let token = IErc20::new(self.usdg.get());
        token.transfer(self.vm(), ZeroCtx, seller, amount)?;
        Ok(())
    }

    /// Refund to buyer after deadline.
    pub fn refund(&mut self, id: U256) -> Result<(), Vec<u8>> {
        let buyer = self.escrow_buyer.get(id);
        if self.escrow_settled.get(id) {
            return Err(b"already settled".to_vec());
        }
        if self.vm().block_timestamp() < self.escrow_deadline.get(id).as_limbs()[0] {
            return Err(b"not expired".to_vec());
        }
        let amount = self.escrow_amount.get(id);
        self.escrow_settled.insert(id, true);
        self.total_escrowed.set(self.total_escrowed.get() - amount);
        let token = IErc20::new(self.usdg.get());
        token.transfer(self.vm(), ZeroCtx, buyer, amount)?;
        Ok(())
    }

    // ---- views ----
    pub fn owner(&self) -> Address { self.owner.get() }
    pub fn usdg(&self) -> Address { self.usdg.get() }
    pub fn escrow_info(&self, id: U256) -> (Address, Address, U256, u64, bool) {
        (
            self.escrow_buyer.get(id),
            self.escrow_seller.get(id),
            self.escrow_amount.get(id),
            self.escrow_deadline.get(id).as_limbs()[0],
            self.escrow_settled.get(id),
        )
    }
    pub fn total_escrowed(&self) -> U256 { self.total_escrowed.get() }
}

// ---- call context impls (required by sol_interface callers in SDK 0.10) ----
struct ZeroCtx;

impl stylus_sdk::stylus_core::calls::CallContext for ZeroCtx {
    fn gas(&self) -> u64 { 0 }
}
unsafe impl stylus_sdk::stylus_core::calls::MutatingCallContext for ZeroCtx {
    fn value(&self) -> U256 { U256::ZERO }
}
impl stylus_sdk::stylus_core::calls::NonPayableCallContext for ZeroCtx {}

impl stylus_sdk::stylus_core::calls::CallContext for &AuditGuard {
    fn gas(&self) -> u64 { 0 }
}
impl stylus_sdk::stylus_core::calls::StaticCallContext for &AuditGuard {}
