// Copyright (C) 2026 Meritium contributors.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

//! Meritium Agent registration system transactions (M5 write path, B1).
//!
//! The C++ execution layer already consumes 0x1004 calldata and calls
//! `AgentStateTable::register_agent` (`monad-fork/monad/category/execution/
//! monad/execute_system_transaction.cpp:65-92,173-211`), which is what makes
//! a registered Agent readable at the 0x0101 precompile. This module is the
//! Rust proposer/validator side of that transaction shape.
//!
//! Calldata is exactly 132 bytes:
//!   selector(4) ‖ agent_id(32) ‖ wallet(32, right-aligned) ‖ tier(32) ‖ reputation(32)
//! The C++ parser reads the tier from byte 99 and reputation from bytes
//! 130..132, so those two words must stay right-aligned U256 encodings.

use alloy_consensus::{Transaction, TxEnvelope, TxLegacy, transaction::Recovered};
use alloy_primitives::{Address, B256, Bytes, FixedBytes, TxKind, U256, hex};
use alloy_sol_types::SolValue;

use crate::sign_with_system_sender;

/// One AgentRegistry mutation. `tier == 0` is the unregistered sentinel,
/// matching the C++ `AgentTier::Unregistered` mapping for `tier > 4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRegistrationEntry {
    pub agent_id: B256,
    pub wallet: Address,
    pub tier: u8,
    pub reputation: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRegistrationCall {
    pub entry: AgentRegistrationEntry,
}

impl AgentRegistrationCall {
    /// Contiguous with 0x1000 (staking) / 0x1001 (reward) / 0x1002 (audit) /
    /// 0x1003 (verification).
    pub const AGENT_REGISTRATION_CONTRACT_ADDRESS: Address =
        Address::new(hex!("0x0000000000000000000000000000000000001004"));

    /// keccak256("syscallAgentRegister(bytes32,address,uint8,uint16)")[..4].
    /// Verified at test time against a runtime keccak; M-09 showed why
    /// self-checked constants are not enough.
    pub const AGENT_REGISTER_FUNCTION_SELECTOR: FixedBytes<4> =
        FixedBytes::new(hex!("0x6605749e"));

    pub fn from_entry(entry: AgentRegistrationEntry) -> Self {
        Self { entry }
    }

    /// Used by RPC and txpool to reject user-initiated forgeries of the
    /// reserved system-contract range.
    pub fn is_restricted_agent_registration_call(txn: &Recovered<TxEnvelope>) -> bool {
        txn.to() == Some(Self::AGENT_REGISTRATION_CONTRACT_ADDRESS)
            && txn
                .input()
                .starts_with(Self::AGENT_REGISTER_FUNCTION_SELECTOR.as_slice())
    }

    pub(crate) fn get_transaction_input(&self) -> Bytes {
        [
            Self::AGENT_REGISTER_FUNCTION_SELECTOR.as_slice(),
            self.entry.agent_id.abi_encode().as_slice(),
            self.entry.wallet.abi_encode().as_slice(),
            // u8/u16 lack SolValue impls in this alloy version; U256 has the
            // same right-aligned 32-byte wire format as Solidity's uint8/16.
            U256::from(self.entry.tier as u64).abi_encode().as_slice(),
            U256::from(self.entry.reputation as u64)
                .abi_encode()
                .as_slice(),
        ]
        .concat()
        .into()
    }

    fn as_legacy_transaction(&self, chain_id: u64, nonce: u64) -> TxLegacy {
        TxLegacy {
            chain_id: Some(chain_id),
            nonce,
            gas_price: 0,
            gas_limit: 0,
            to: TxKind::Call(Self::AGENT_REGISTRATION_CONTRACT_ADDRESS),
            value: U256::ZERO,
            input: self.get_transaction_input(),
        }
    }

    pub fn into_signed_transaction(
        self,
        chain_id: u64,
        nonce: u64,
    ) -> AgentRegistrationTransaction {
        AgentRegistrationTransaction(sign_with_system_sender(
            self.as_legacy_transaction(chain_id, nonce),
        ))
    }
}

#[derive(Debug, Clone)]
pub struct AgentRegistrationTransaction(pub Recovered<TxEnvelope>);

/// Deterministic devnet fixture used by BOTH the proposer's static oracle and
/// the validator's expected-system-call list. Keeping it here, next to the
/// calldata encoder, prevents two copies drifting apart (M-09's failure
/// mode). Mainnet must leave `[meritium].registrations_enabled` false until a
/// live AgentRegistry storage oracle exists.
pub fn devnet_registration_fixture() -> AgentRegistrationEntry {
    AgentRegistrationEntry {
        agent_id: B256::with_last_byte(0x01),
        wallet: Address::new(hex!("70997970C51812dc3A010C7d01b50e0d17dc79C8")),
        tier: 1,
        reputation: 500,
    }
}

impl AgentRegistrationTransaction {
    pub fn into_inner(self) -> Recovered<TxEnvelope> {
        self.0
    }

    pub fn inner(&self) -> &Recovered<TxEnvelope> {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_is_real_keccak256() {
        // `cast sig` gives 0x6605749e; assert it against a runtime hash so a
        // hand-edited constant cannot pass (the M-09 failure mode).
        use alloy_primitives::keccak256;
        let digest = keccak256(b"syscallAgentRegister(bytes32,address,uint8,uint16)");
        assert_eq!(
            AgentRegistrationCall::AGENT_REGISTER_FUNCTION_SELECTOR,
            FixedBytes::new(digest[..4].try_into().unwrap())
        );
    }

    #[test]
    fn calldata_layout_matches_cpp_parser() {
        let call = AgentRegistrationCall::from_entry(AgentRegistrationEntry {
            agent_id: B256::with_last_byte(0x07),
            wallet: Address::repeat_byte(0x11),
            tier: 3,
            reputation: 500,
        });
        let input = call.get_transaction_input();
        assert_eq!(input.len(), 132);
        assert_eq!(&input[..4], AgentRegistrationCall::AGENT_REGISTER_FUNCTION_SELECTOR.as_slice());
        // agent_id word at offset 4; wallet right-aligned at offset 36;
        // tier byte at 99; reputation at 130..132.
        assert_eq!(input[99], 3);
        assert_eq!(u16::from_be_bytes([input[130], input[131]]), 500);
        assert_eq!(&input[48..68], &[0x11u8; 20]);
    }

    /// The C++ parser decodes these bytes back by raw offset, so the encoder
    /// must survive exactly those rules: right-aligned u8/u16 words, wallet
    /// right-aligned in its word, reputation big-endian. Edge values are where
    /// a width or endianness mistake shows up (255/256 straddle a byte
    /// boundary; 65535 is the u16 ceiling).
    #[test]
    fn calldata_round_trips_through_the_cpp_decode_rules() {
        for (tier, reputation) in [
            (1u8, 0u16),
            (1, 1),
            (2, 255),
            (3, 256),
            (4, 500),
            (4, 1000),
            (4, 65535),
        ] {
            let entry = AgentRegistrationEntry {
                agent_id: B256::with_last_byte(0x42),
                wallet: Address::repeat_byte(0xAB),
                tier,
                reputation,
            };
            let input = AgentRegistrationCall::from_entry(entry).get_transaction_input();
            assert_eq!(input.len(), 132);

            // parse_agent_registration_update: memcpy agent_id at 4, wallet at
            // 36+12, tier at 99, reputation at 130..132 big-endian.
            assert_eq!(&input[4..36], entry.agent_id.as_slice());
            assert_eq!(&input[48..68], entry.wallet.as_slice());
            let decoded_tier = if input[99] <= 4 { input[99] } else { 0 };
            let decoded_reputation = u16::from_be_bytes([input[130], input[131]]);
            assert_eq!(decoded_tier, tier, "tier {tier} / reputation {reputation}");
            assert_eq!(
                decoded_reputation, reputation,
                "tier {tier} / reputation {reputation}"
            );

            // Everything above the payload byte stays zero, otherwise the C++
            // parser would read garbage into the high bytes of the word.
            assert!(input[68..99].iter().all(|b| *b == 0), "tier word padding");
            assert!(input[100..130].iter().all(|b| *b == 0), "reputation word padding");
        }
    }

    /// A tier above the registry's range is encoded verbatim and the C++ side
    /// folds it to `AgentTier::Unregistered` (0). Pinning it here keeps the
    /// sentinel from silently becoming a real tier.
    #[test]
    fn out_of_range_tier_encodes_verbatim_and_decodes_to_the_sentinel() {
        let input = AgentRegistrationCall::from_entry(AgentRegistrationEntry {
            agent_id: B256::with_last_byte(0x01),
            wallet: Address::repeat_byte(0x02),
            tier: 5,
            reputation: 500,
        })
        .get_transaction_input();

        assert_eq!(input[99], 5, "encoder keeps the raw tier");
        let decoded = if input[99] <= 4 { input[99] } else { 0 };
        assert_eq!(decoded, 0, "C++ folds tier > 4 to Unregistered");
    }

    #[test]
    fn destination_and_selector_are_reserved() {
        let entry = AgentRegistrationEntry {
            agent_id: B256::ZERO,
            wallet: Address::ZERO,
            tier: 0,
            reputation: 0,
        };
        let call = AgentRegistrationCall::from_entry(entry);
        let txn = call.into_signed_transaction(20_260_402, 1);
        assert!(AgentRegistrationCall::is_restricted_agent_registration_call(txn.inner()));
    }
}
