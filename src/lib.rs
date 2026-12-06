//! AuditGuard — onchain security registry + USDG safe-escrow for Arbitrum (Stylus).
//!
//! Design v0.2.0 (D3):
//! 1. ThreatRegistry — staked threat reports with a 72h dispute window.
//!    A false report costs the reporter: 50% of the stake goes to the challenger,
//!    50% to the treasury. Unchallenged reports auto-confirm after the window.
//! 2. SafeEscrow — USDG payments held in escrow; funds locked until the counterparty
//!    passes the registry check, with deadline refunds.
//!
//! Built against stylus-sdk 0.10.10.

extern crate alloc;

use stylus_sdk::alloy_primitives::{Address, U256, U64, U8};
use stylus_sdk::alloy_sol_types::sol;
use stylus_sdk::prelude::*;

sol! {
    event ThreatReported(address indexed target, address indexed reporter, uint8 level);
    event ThreatChallenged(address indexed target, address indexed challenger);
    event ThreatResolved(address indexed target, bool valid, address indexed by);
    event EscrowOpened(uint256 indexed id, address indexed buyer, address indexed seller, uint256 amount, uint64 deadline);
    event EscrowReleased(uint256 indexed id, address indexed seller, uint256 amount);
    event EscrowRefunded(uint256 indexed id, address indexed buyer, uint256 amount);
}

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

/// Minimum report/challenge stake: 5 USDG (6 decimals).
pub const REPORT_STAKE: U256 = U256::from_limbs([5_000_000u64, 0, 0, 0]);
/// Dispute window: 72 hours.
pub const DISPUTE_WINDOW: u64 = 259_200;

sol_storage! {
    #[entrypoint]
    pub struct AuditGuard {
        /// owner / maintainer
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
        /// address -> dispute window end (0 = not pending)
        mapping(address => uint64) window_end;
        /// address -> challenger who staked against the report
        mapping(address => address) challenger;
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
    /// The flag applies immediately; it is challengeable for 72h.
    pub fn report_threat(&mut self, target: Address, level: u8) -> Result<(), Vec<u8>> {
        if level == LEVEL_CLEAN || level > LEVEL_MALICIOUS {
            return Err(b"bad level".to_vec());
        }
        if target.is_zero() {
            return Err(b"zero target".to_vec());
        }
        if self.risk_level.get(target) == U8::from(LEVEL_MALICIOUS)
            && self.window_end.get(target) == U64::from(0u64)
        {
            return Err(b"already flagged".to_vec());
        }
        if self.window_end.get(target) > U64::from(0u64)
            && self.window_end.get(target) >= U64::from(self.vm().block_timestamp())
        {
            return Err(b"report pending".to_vec());
        }
        let usdg = self.usdg.get();
        let token = IErc20::new(usdg);
        let reporter = self.vm().msg_sender();
        token.transfer_from(self.vm(), ZeroCtx, reporter, self.vm().contract_address(), REPORT_STAKE)?;

        self.risk_level.insert(target, U8::from(level));
        self.reporter.insert(target, reporter);
        self.stake.insert(target, REPORT_STAKE);
        self.reported_at.insert(target, U64::from(self.vm().block_timestamp()));
        self.window_end.insert(target, U64::from(self.vm().block_timestamp() + DISPUTE_WINDOW));
        self.challenger.insert(target, Address::ZERO);

        self.vm().log(ThreatReported {
            target,
            reporter,
            level,
        });
        Ok(())
    }

    /// Challenge a pending report, staking equal USDG. Only during the window.
    pub fn challenge_threat(&mut self, target: Address) -> Result<(), Vec<u8>> {
        let end = self.window_end.get(target);
        if end == U64::from(0u64) {
            return Err(b"no pending report".to_vec());
        }
        if U64::from(self.vm().block_timestamp()) >= end {
            return Err(b"dispute window closed".to_vec());
        }
        if !self.challenger.get(target).is_zero() {
            return Err(b"already challenged".to_vec());
        }
        if self.vm().msg_sender() == self.reporter.get(target) {
            return Err(b"reporter cannot challenge".to_vec());
        }
        let token = IErc20::new(self.usdg.get());
        let challenger = self.vm().msg_sender();
        token.transfer_from(self.vm(), ZeroCtx, challenger, self.vm().contract_address(), REPORT_STAKE)?;
        self.challenger.insert(target, challenger);

        self.vm().log(ThreatChallenged { target, challenger });
        Ok(())
    }

    /// Auto-confirm an unchallenged report after its dispute window. Anyone may call.
    pub fn finalize_threat(&mut self, target: Address) -> Result<(), Vec<u8>> {
        let end = self.window_end.get(target);
        if end == U64::from(0u64) {
            return Err(b"no pending report".to_vec());
        }
        if !self.challenger.get(target).is_zero() {
            return Err(b"challenged: needs owner resolution".to_vec());
        }
        if U64::from(self.vm().block_timestamp()) < end {
            return Err(b"dispute window still open".to_vec());
        }
        // report confirmed: stake stays as treasury insurance fund
        self.stake.insert(target, U256::ZERO);
        self.window_end.insert(target, U64::from(0u64));
        self.vm().log(ThreatResolved {
            target,
            valid: true,
            by: self.vm().msg_sender(),
        });
        Ok(())
    }

    /// Owner resolves a (possibly challenged) report at any time.
    /// invalid report: flag cleared, reporter stake 50% to challenger / 50% treasury.
    /// valid report: flag stays, challenger stake (if any) forfeits to treasury.
    pub fn resolve_threat(&mut self, target: Address, is_valid: bool) -> Result<(), Vec<u8>> {
        if self.vm().msg_sender() != self.owner.get() {
            return Err(b"only owner".to_vec());
        }
        if self.window_end.get(target) == U64::from(0u64) {
            return Err(b"no pending report".to_vec());
        }
        let stake = self.stake.get(target);
        let challenger = self.challenger.get(target);
        let token = IErc20::new(self.usdg.get());

        if is_valid {
            // both stakes (reporter's + challenger's) stay in the treasury
            self.stake.insert(target, U256::ZERO);
        } else {
            // flag cleared; slash the reporter: half to challenger (if any), half treasury
            self.risk_level.insert(target, U8::from(LEVEL_CLEAN));
            self.reporter.insert(target, Address::ZERO);
            self.stake.insert(target, U256::ZERO);
            self.reported_at.insert(target, U64::from(0u64));
            if !challenger.is_zero() {
                let to_challenger = stake / U256::from(2u8);
                token.transfer(self.vm(), ZeroCtx, challenger, to_challenger)?;
                // the other half remains in the treasury
            }
        }
        self.window_end.insert(target, U64::from(0u64));
        self.challenger.insert(target, Address::ZERO);

        self.vm().log(ThreatResolved {
            target,
            valid: is_valid,
            by: self.vm().msg_sender(),
        });
        Ok(())
    }

    /// Registry lookup.
    pub fn is_risky(&self, target: Address) -> bool {
        self.risk_level.get(target) != U8::from(LEVEL_CLEAN)
    }

    pub fn risk_of(&self, target: Address) -> u8 {
        self.risk_level.get(target).as_limbs()[0] as u8
    }

    /// Report status view: (pending, window_end, challenger)
    pub fn report_status(&self, target: Address) -> (bool, u64, Address) {
        (
            self.window_end.get(target) > U64::from(0u64),
            self.window_end.get(target).as_limbs()[0],
            self.challenger.get(target),
        )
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
        let deadline = self.vm().block_timestamp() + deadline_secs;
        self.escrow_buyer.insert(id, buyer);
        self.escrow_seller.insert(id, seller);
        self.escrow_amount.insert(id, amount);
        self.escrow_deadline.insert(id, U64::from(deadline));
        self.escrow_settled.insert(id, false);
        self.next_id.set(id + U256::from(1u8));
        self.total_escrowed.set(self.total_escrowed.get() + amount);

        self.vm().log(EscrowOpened {
            id,
            buyer,
            seller,
            amount,
            deadline,
        });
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

        self.vm().log(EscrowReleased { id, seller, amount });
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

        self.vm().log(EscrowRefunded { id, buyer, amount });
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
