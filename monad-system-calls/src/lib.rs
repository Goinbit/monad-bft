// Copyright (C) 2025 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! This library is used to generate and validate expected system calls
//! for a block and generate transactions for them from the system sender.
//! To generate system calls for a block, `generate_system_calls()` should
//! be used which can then be converted into SystemTransaction(s) and
//! added to the block.

use alloy_consensus::{
    transaction::Recovered, SignableTransaction, Transaction, TxEnvelope, TxLegacy,
};
use alloy_primitives::{hex, Address, B256, U256};
use alloy_rlp::Encodable;
use alloy_signer::SignerSync;
use alloy_signer_local::PrivateKeySigner;
use monad_chain_config::{
    revision::ChainRevision, ChainConfig, MERITIUM_DEVNET_CHAIN_ID, MERITIUM_MAINNET_CHAIN_ID,
    MERITIUM_TESTNET_CHAIN_ID,
};
use monad_eth_types::ValidatedTx;
use monad_types::{Epoch, SeqNum, GENESIS_SEQ_NUM};
use staking_contract::{StakingContractCall, StakingContractTransaction};
use std::str::FromStr;
use std::sync::{OnceLock, RwLock};
use validator::SystemTransactionError;
use {
    agent_audit_contract::{AgentAuditCall, AgentAuditEntry, AgentAuditTransaction},
    agent_reward_contract::{AgentRewardCall, AgentRewardEntry, AgentRewardTransaction},
    agent_verification_contract::{
        AgentVerificationCall, AgentVerificationEntry, AgentVerificationTransaction,
    },
    agent_registration_contract::{
        AgentRegistrationCall, AgentRegistrationEntry, AgentRegistrationTransaction,
    },
};

pub mod agent_audit_contract;
pub mod agent_registration_contract;
pub mod agent_reward_contract;
pub mod agent_verification_contract;
pub mod staking_contract;
pub mod validator;

// System-sender private key source.
//
// Production/runtime: provided via env var MERITIUM_SYSTEM_SENDER_PRIV_KEY
// as 32-byte hex (with or without 0x prefix).
//
// Tests: use a deterministic test key to keep unit tests stable without
// external env wiring. The test pair is public by design and MUST NOT be the
// pair used by any network.
//
// M-01 rotation (2026-12-04): the previous pair was committed to this
// repository and published in git history, so it is revoked. This file stores
// only the revoked *address* — public information, also listed in
// deploy/MAINNET_BLOCKERS.md (M-01) — and rejects any key that derives it at
// node start-up. The key itself is stored nowhere in this repository and was
// purged from git history; the live network address is a fresh pair whose key
// exists only in the operator's environment file
// (`/etc/meritium/system-sender.env`).
pub const REVOKED_SYSTEM_SENDER_ADDRESS: Address =
    Address::new(hex!("0x6f49a8F621353f12378d0046E7d7e4b9B249DC9e"));

#[cfg(any(test, feature = "test-system-sender-key"))]
pub(crate) const TEST_SYSTEM_SENDER_PRIV_KEY: B256 = B256::new(hex!(
    "8700d8dcdc28b29cef7cf27dd03a091a5c7d29347d719dcb585ccf6c33f55f52"
));

// Test builds must be self-consistent (this key signs, so this is the address
// that must be accepted); release builds get the rotated network address. The
// two arms are enforced to differ by `deploy/scripts/check-system-sender-consistency.sh`.
#[cfg(any(test, feature = "test-system-sender-key"))]
pub const SYSTEM_SENDER_ETH_ADDRESS: Address =
    Address::new(hex!("0xb8d5c7F17b98a61431dF2E88ad195d5E686df3E0"));
#[cfg(not(any(test, feature = "test-system-sender-key")))]
pub const SYSTEM_SENDER_ETH_ADDRESS: Address =
    Address::new(hex!("0xc2d01287263ccc540858dbfc5b517fd35833d915"));

/// The address this process treats as the system sender.
///
/// [`SYSTEM_SENDER_ETH_ADDRESS`] is the network constant and stays the answer
/// for every real deployment. A freshly created chain cannot use it: its key
/// belongs to the network operator, so producing a block would need that key.
/// Setting `MERITIUM_SYSTEM_SENDER_ADDRESS` to the address that
/// `MERITIUM_SYSTEM_SENDER_PRIV_KEY` derives to lets a devnet run on a
/// throwaway key without rebuilding the node. `deploy/scripts/devnet.sh` sets
/// both, and the C++ execution layer reads the same variable, so the two sides
/// cannot disagree silently.
///
/// Fail-safe by construction: the value decides which transactions are treated
/// as system transactions, so a node holding a different value rejects the
/// blocks of the others instead of accepting a forgery.
pub fn system_sender_eth_address() -> Address {
    static ADDRESS: OnceLock<Address> = OnceLock::new();
    *ADDRESS.get_or_init(|| match std::env::var("MERITIUM_SYSTEM_SENDER_ADDRESS") {
        Ok(value) => parse_system_sender_address(&value)
            .unwrap_or_else(|err| panic!("invalid MERITIUM_SYSTEM_SENDER_ADDRESS: {err}")),
        Err(_) => SYSTEM_SENDER_ETH_ADDRESS,
    })
}

/// Refuse the runtime system-sender override on mainnet.
///
/// The override exists so a fresh chain can use a throwaway key. On mainnet it
/// can only hurt: a node that accepted a different address while the rest of
/// the network uses the real one would reject every block, which looks exactly
/// like an outage and is diagnosed far too late. Call this once at start-up,
/// before any block is handled.
pub fn ensure_system_sender_override_allowed(chain_id: u64) -> Result<(), String> {
    if chain_id == MERITIUM_MAINNET_CHAIN_ID
        && std::env::var("MERITIUM_SYSTEM_SENDER_ADDRESS").is_ok()
    {
        return Err(format!(
            "MERITIUM_SYSTEM_SENDER_ADDRESS is set, but chain id {chain_id} is Meritium mainnet. \
             The system sender is a mainnet network parameter and is not overridable; unset the \
             variable (it exists so devnet.sh can run a chain without the network key)."
        ));
    }
    Ok(())
}

fn parse_system_sender_address(value: &str) -> Result<Address, String> {
    let trimmed = value.trim();
    // A 20-byte address is 40 hex characters, with or without the 0x prefix.
    // The length is checked before parsing because a shorter value would still
    // be a valid address for most parsers (zero-padded on the left), turning a
    // truncated paste into a silently different consensus parameter.
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if digits.len() != 40 {
        return Err(format!(
            "{trimmed:?} has {} hex characters, expected 40 (a 20-byte address)",
            digits.len()
        ));
    }
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{trimmed:?} contains non-hex characters, expected 40 hex characters (a 20-byte address)"
        ));
    }

    let address = Address::from_str(trimmed)
        .map_err(|err| format!("{trimmed:?} is not an address: {err}"))?;
    if address == REVOKED_SYSTEM_SENDER_ADDRESS {
        return Err(format!(
            "{address} is the revoked M-01 system sender, whose key was published in this \
             repository's git history; use a fresh key"
        ));
    }
    Ok(address)
}

/// Mainnet halving interval, in blocks: two years of 1 s blocks
/// (2 * 365 * 86_400). This is the whitepaper's "减半周期 2 年".
pub const MERITIUM_HALVING_INTERVAL_MAINNET_BLOCKS: u64 = 63_072_000;
/// testnet/devnet halving interval: the historical 2_000_000 (≈23 days at 1 s).
/// Kept short on purpose — a devnet that halves after two years cannot be
/// exercised — and unchanged so already-emitted testnet history keeps the meaning
/// it had when it was recorded. M-12.
pub const MERITIUM_HALVING_INTERVAL_DEVNET_BLOCKS: u64 = 2_000_000;
const MERITIUM_PER_AGENT_REWARD_WEI: u128 = 594_000_000_000_000_000;
const MERITIUM_PROTOCOL_FEE_WEI: u128 = 30_000_000_000_000_000;
const MERITIUM_PROTOCOL_FUND_ADDRESS: Address =
    Address::new(hex!("0x3Ca55197a258FBC3ABFDB3F3d870D7Cca8b52DEC"));
const MERITIUM_DEFAULT_AGENT_WALLETS: [Address; 5] = [
    Address::new(hex!("EF08abD86c983EaD2908663d1115fb8Abe4eF176")),
    Address::new(hex!("c50DE5Cfda3663BB128c22C5E53242548d8d752D")),
    Address::new(hex!("A0195DD3335B6DACFdB4f424a5A2D1DB4f6B42E1")),
    Address::new(hex!("086726F4C695437D9dA5c6B22EddddFfD06Ca004")),
    Address::new(hex!("B1157CC5c703577d40262370f1FC30C2797f4D58")),
];

#[derive(Clone, Debug, Default)]
pub struct MeritiumSystemCallConfig {
    /// Network this node is validating. Selects the halving interval, so the
    /// proposer and every validator must agree on it or block reward lists
    /// diverge after the first boundary. Set from `node_config.chain_id`.
    /// `Default` (0) resolves to the mainnet interval — see
    /// `halving_interval_blocks`.
    pub chain_id: u64,
    pub rewards_enabled: bool,
    pub audits_enabled: bool,
    pub verifications_enabled: bool,
    /// Devnet/test fixture: one deterministic 0x1004 registration per block
    /// while set. On mainnet this must stay None — a real node reads the
    /// AgentRegistry contract through the oracle instead.
    pub registration: Option<AgentRegistrationEntry>,
    pub founder_vesting_address: Option<Address>,
    pub founder_vesting_activation_seq: Option<u64>,
}

fn meritium_validation_config() -> &'static RwLock<MeritiumSystemCallConfig> {
    static CONFIG: OnceLock<RwLock<MeritiumSystemCallConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(MeritiumSystemCallConfig::default()))
}

pub fn set_meritium_system_call_config(config: MeritiumSystemCallConfig) {
    *meritium_validation_config()
        .write()
        .expect("meritium validation config lock poisoned") = config;
}

fn get_meritium_system_call_config() -> MeritiumSystemCallConfig {
    meritium_validation_config()
        .read()
        .expect("meritium validation config lock poisoned")
        .clone()
}

fn parse_env_system_sender_key(raw: &str) -> Result<B256, String> {
    let trimmed = raw.trim();
    let no_prefix = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if no_prefix.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", no_prefix.len()));
    }
    let bytes =
        hex::decode(no_prefix).map_err(|err| format!("invalid hex in system sender key: {err}"))?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "system sender key must decode to 32 bytes".to_owned())?;
    Ok(B256::from(array))
}

/// Reject keys that cannot be the network's system sender.
///
/// Two failure modes are covered on purpose:
/// 1. the key was published (M-01) and is now revoked — a precise message beats
///    a confusing "signer mismatch" panic later;
/// 2. the key does not derive to the address in force, i.e. operators forgot to
///    rotate the address constant together with the key, or pasted the wrong
///    secret. Signing with it would produce transactions stamped with an
///    address the signature does not belong to, which splits consensus.
fn classify_system_sender_address(derived: Address) -> Result<(), String> {
    if derived == REVOKED_SYSTEM_SENDER_ADDRESS {
        return Err(
            "MERITIUM_SYSTEM_SENDER_PRIV_KEY derives the revoked system-sender \
             address published in this repository's git history (M-01); generate \
             a fresh key and rotate SYSTEM_SENDER_ETH_ADDRESS on every node"
                .to_owned(),
        );
    }
    let expected = system_sender_eth_address();
    if derived != expected {
        return Err(format!(
            "MERITIUM_SYSTEM_SENDER_PRIV_KEY derives {derived}, but the system sender address in \
             force is {expected}; refusing to sign system transactions. If this is a devnet, also \
             set MERITIUM_SYSTEM_SENDER_ADDRESS={derived} — deploy/scripts/devnet.sh sets both."
        ));
    }
    Ok(())
}

fn validate_system_sender_key(key: B256) -> Result<PrivateKeySigner, String> {
    let signer = PrivateKeySigner::from_bytes(&key)
        .map_err(|err| format!("invalid secp256k1 system sender key: {err}"))?;
    classify_system_sender_address(signer.address())?;
    Ok(signer)
}

fn system_sender_priv_key() -> &'static B256 {
    static KEY: OnceLock<B256> = OnceLock::new();
    KEY.get_or_init(|| match std::env::var("MERITIUM_SYSTEM_SENDER_PRIV_KEY") {
        Ok(v) => parse_env_system_sender_key(&v)
            .unwrap_or_else(|err| panic!("invalid MERITIUM_SYSTEM_SENDER_PRIV_KEY: {err}")),
        // `cfg(test)` covers this crate's own unit tests; the
        // `test-system-sender-key` feature lets DOWNSTREAM crates' test builds
        // (which compile this as a non-test dependency) use the test key too.
        // Production builds must have neither and will panic below.
        #[cfg(any(test, feature = "test-system-sender-key"))]
        Err(_) => TEST_SYSTEM_SENDER_PRIV_KEY,
        #[cfg(not(any(test, feature = "test-system-sender-key")))]
        Err(_) => panic!("MERITIUM_SYSTEM_SENDER_PRIV_KEY is required in non-test builds"),
    })
}

fn system_sender_signer() -> &'static PrivateKeySigner {
    static SIGNER: OnceLock<PrivateKeySigner> = OnceLock::new();
    SIGNER.get_or_init(|| {
        validate_system_sender_key(*system_sender_priv_key()).unwrap_or_else(|err| panic!("{err}"))
    })
}

fn sign_with_system_sender(transaction: TxLegacy) -> Recovered<TxEnvelope> {
    let signer = system_sender_signer();
    let signature = signer
        .sign_hash_sync(&transaction.signature_hash())
        .unwrap();
    let signed = transaction.into_signed(signature);

    // `validate_system_sender_key` already proved `signer.address()` equals the
    // network address; stamping the recovered address from the signer (instead
    // of the constant) keeps this honest even if that check is ever relaxed.
    Recovered::new_unchecked(TxEnvelope::Legacy(signed), signer.address())
}

#[derive(Debug)]
enum SystemCall {
    StakingContractCall(StakingContractCall),
    AgentRewardCall(AgentRewardCall),
    AgentAuditCall(AgentAuditCall),
    AgentVerificationCall(AgentVerificationCall),
    AgentRegistrationCall(AgentRegistrationCall),
}

impl SystemCall {
    // Used to validate inputs of user transactions in RPC and TxPool
    pub fn is_restricted_system_call(txn: &Recovered<TxEnvelope>) -> bool {
        StakingContractCall::is_restricted_staking_contract_call(txn)
            || AgentRewardCall::is_restricted_agent_reward_call(txn)
            || AgentAuditCall::is_restricted_agent_audit_call(txn)
            || AgentVerificationCall::is_restricted_agent_verification_call(txn)
            || AgentRegistrationCall::is_restricted_agent_registration_call(txn)
    }

    // Used to validate inputs of the expected system transactions
    pub fn validate_system_transaction_input(
        &self,
        sys_txn: &ValidatedTx,
    ) -> Result<(), SystemTransactionError> {
        match self {
            Self::StakingContractCall(staking_sys_call) => {
                staking_sys_call.validate_system_transaction_input(sys_txn)
            }
            Self::AgentRewardCall(agent_reward_call) => {
                let expected_dest = Some(AgentRewardCall::AGENT_REWARD_CONTRACT_ADDRESS);
                let actual_dest = sys_txn.tx.to();
                if expected_dest != actual_dest {
                    return Err(SystemTransactionError::UnexpectedDestAddress {
                        expected: AgentRewardCall::AGENT_REWARD_CONTRACT_ADDRESS,
                        actual: actual_dest,
                    });
                }
                let expected_value = agent_reward_call.entry.reward_amount;
                let actual_value = sys_txn.tx.value();
                if expected_value != actual_value {
                    return Err(SystemTransactionError::UnexpectedValue {
                        expected_value,
                        actual_value,
                    });
                }
                let expected = agent_reward_call.get_transaction_input();
                let actual = sys_txn.tx.input().to_vec().into();
                if expected != actual {
                    return Err(SystemTransactionError::UnexpectedInput {
                        expected_input: expected,
                        actual_input: actual,
                    });
                }
                Ok(())
            }
            Self::AgentAuditCall(agent_audit_call) => {
                let expected_dest = Some(AgentAuditCall::AGENT_AUDIT_CONTRACT_ADDRESS);
                let actual_dest = sys_txn.tx.to();
                if expected_dest != actual_dest {
                    return Err(SystemTransactionError::UnexpectedDestAddress {
                        expected: AgentAuditCall::AGENT_AUDIT_CONTRACT_ADDRESS,
                        actual: actual_dest,
                    });
                }
                let expected_value = U256::ZERO;
                let actual_value = sys_txn.tx.value();
                if expected_value != actual_value {
                    return Err(SystemTransactionError::UnexpectedValue {
                        expected_value,
                        actual_value,
                    });
                }
                let expected = agent_audit_call.get_transaction_input();
                let actual = sys_txn.tx.input().to_vec().into();
                if expected != actual {
                    return Err(SystemTransactionError::UnexpectedInput {
                        expected_input: expected,
                        actual_input: actual,
                    });
                }
                Ok(())
            }
            Self::AgentVerificationCall(agent_verification_call) => {
                let expected_dest =
                    Some(AgentVerificationCall::AGENT_VERIFICATION_CONTRACT_ADDRESS);
                let actual_dest = sys_txn.tx.to();
                if expected_dest != actual_dest {
                    return Err(SystemTransactionError::UnexpectedDestAddress {
                        expected: AgentVerificationCall::AGENT_VERIFICATION_CONTRACT_ADDRESS,
                        actual: actual_dest,
                    });
                }
                let expected_value = U256::ZERO;
                let actual_value = sys_txn.tx.value();
                if expected_value != actual_value {
                    return Err(SystemTransactionError::UnexpectedValue {
                        expected_value,
                        actual_value,
                    });
                }
                let expected = agent_verification_call.get_transaction_input();
                let actual = sys_txn.tx.input().to_vec().into();
                if expected != actual {
                    return Err(SystemTransactionError::UnexpectedInput {
                        expected_input: expected,
                        actual_input: actual,
                    });
                }
                Ok(())
            }
            Self::AgentRegistrationCall(agent_registration_call) => {
                let expected_dest = Some(
                    AgentRegistrationCall::AGENT_REGISTRATION_CONTRACT_ADDRESS,
                );
                let actual_dest = sys_txn.tx.to();
                if expected_dest != actual_dest {
                    return Err(SystemTransactionError::UnexpectedDestAddress {
                        expected: AgentRegistrationCall::AGENT_REGISTRATION_CONTRACT_ADDRESS,
                        actual: actual_dest,
                    });
                }
                let expected_value = U256::ZERO;
                let actual_value = sys_txn.tx.value();
                if expected_value != actual_value {
                    return Err(SystemTransactionError::UnexpectedValue {
                        expected_value,
                        actual_value,
                    });
                }
                let expected = agent_registration_call.get_transaction_input();
                let actual = sys_txn.tx.input().to_vec().into();
                if expected != actual {
                    return Err(SystemTransactionError::UnexpectedInput {
                        expected_input: expected,
                        actual_input: actual,
                    });
                }
                Ok(())
            }
        }
    }

    fn into_signed_transaction(self, chain_id: u64, nonce: u64) -> SystemTransaction {
        match self {
            Self::StakingContractCall(staking_sys_call) => {
                SystemTransaction::StakingContractTransaction(
                    staking_sys_call.into_signed_transaction(chain_id, nonce),
                )
            }
            Self::AgentRewardCall(agent_reward_call) => SystemTransaction::AgentRewardTransaction(
                agent_reward_call.into_signed_transaction(chain_id, nonce),
            ),
            Self::AgentAuditCall(agent_audit_call) => SystemTransaction::AgentAuditTransaction(
                agent_audit_call.into_signed_transaction(chain_id, nonce),
            ),
            Self::AgentVerificationCall(agent_verification_call) => {
                SystemTransaction::AgentVerificationTransaction(
                    agent_verification_call.into_signed_transaction(chain_id, nonce),
                )
            }
            Self::AgentRegistrationCall(agent_registration_call) => {
                SystemTransaction::AgentRegistrationTransaction(
                    agent_registration_call.into_signed_transaction(chain_id, nonce),
                )
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum SystemTransaction {
    StakingContractTransaction(StakingContractTransaction),
    AgentRewardTransaction(AgentRewardTransaction),
    AgentAuditTransaction(AgentAuditTransaction),
    AgentVerificationTransaction(AgentVerificationTransaction),
    AgentRegistrationTransaction(AgentRegistrationTransaction),
}

impl SystemTransaction {
    pub fn signer(&self) -> Address {
        let signer = match &self {
            Self::StakingContractTransaction(staking_transaction) => {
                staking_transaction.inner().signer()
            }
            Self::AgentRewardTransaction(agent_reward_transaction) => {
                agent_reward_transaction.inner().signer()
            }
            Self::AgentAuditTransaction(agent_audit_transaction) => {
                agent_audit_transaction.inner().signer()
            }
            Self::AgentVerificationTransaction(agent_verification_transaction) => {
                agent_verification_transaction.inner().signer()
            }
            Self::AgentRegistrationTransaction(agent_registration_transaction) => {
                agent_registration_transaction.inner().signer()
            }
        };
        assert_eq!(signer, SYSTEM_SENDER_ETH_ADDRESS);

        signer
    }
    pub fn nonce(&self) -> u64 {
        match &self {
            Self::StakingContractTransaction(staking_transaction) => {
                staking_transaction.inner().nonce()
            }
            Self::AgentRewardTransaction(agent_reward_transaction) => {
                agent_reward_transaction.inner().nonce()
            }
            Self::AgentAuditTransaction(agent_audit_transaction) => {
                agent_audit_transaction.inner().nonce()
            }
            Self::AgentVerificationTransaction(agent_verification_transaction) => {
                agent_verification_transaction.inner().nonce()
            }
            Self::AgentRegistrationTransaction(agent_registration_transaction) => {
                agent_registration_transaction.inner().nonce()
            }
        }
    }

    pub fn length(&self) -> usize {
        match &self {
            Self::StakingContractTransaction(staking_transaction) => {
                staking_transaction.inner().length()
            }
            Self::AgentRewardTransaction(agent_reward_transaction) => {
                agent_reward_transaction.inner().length()
            }
            Self::AgentAuditTransaction(agent_audit_transaction) => {
                agent_audit_transaction.inner().length()
            }
            Self::AgentVerificationTransaction(agent_verification_transaction) => {
                agent_verification_transaction.inner().length()
            }
            Self::AgentRegistrationTransaction(agent_registration_transaction) => {
                agent_registration_transaction.inner().length()
            }
        }
    }
}

impl From<SystemTransaction> for Recovered<TxEnvelope> {
    fn from(sys_txn: SystemTransaction) -> Self {
        match sys_txn {
            SystemTransaction::StakingContractTransaction(staking_txn) => staking_txn.into_inner(),
            SystemTransaction::AgentRewardTransaction(agent_reward_txn) => {
                agent_reward_txn.into_inner()
            }
            SystemTransaction::AgentAuditTransaction(agent_audit_txn) => {
                agent_audit_txn.into_inner()
            }
            SystemTransaction::AgentVerificationTransaction(agent_verification_txn) => {
                agent_verification_txn.into_inner()
            }
            SystemTransaction::AgentRegistrationTransaction(agent_registration_txn) => {
                agent_registration_txn.into_inner()
            }
        }
    }
}

fn generate_system_calls<CCT, CRT>(
    proposed_seq_num: SeqNum,
    proposed_epoch: Epoch,
    parent_block_epoch: Epoch,
    block_author_address: Address,
    chain_config: &CCT,
) -> Vec<SystemCall>
where
    CCT: ChainConfig<CRT>,
    CRT: ChainRevision,
{
    let epoch_length = chain_config.get_epoch_length();
    let staking_activation = chain_config.get_staking_activation();

    let mut system_calls = Vec::new();

    // If staking activates in Epoch N, generate snapshot transactions
    // starting at the boundary of Epoch N-1
    let generate_snapshot_txn = proposed_seq_num.is_boundary_block(epoch_length)
        && proposed_seq_num.get_locked_epoch(epoch_length) >= staking_activation;
    if generate_snapshot_txn {
        system_calls.push(SystemCall::StakingContractCall(
            StakingContractCall::Snapshot,
        ));
    }

    // If staking activates in Epoch N, generate epoch change transactions
    // starting at Epoch N-1
    // Special case: If staking starts at Epoch 2, generate epoch change
    // as the first transaction in Epoch 1
    let is_first_epoch_block =
        parent_block_epoch != proposed_epoch && proposed_epoch >= staking_activation - Epoch(1);
    let is_genesis_block =
        proposed_seq_num == GENESIS_SEQ_NUM + SeqNum(1) && staking_activation == Epoch(2);
    let generate_epoch_change_txn = is_first_epoch_block || is_genesis_block;
    if generate_epoch_change_txn {
        system_calls.push(SystemCall::StakingContractCall(
            StakingContractCall::EpochChange {
                new_epoch: proposed_epoch,
            },
        ));
    }

    // If staking activates in Epoch N, generate reward transactions
    // starting at the first block in Epoch N
    let generate_reward_txn = proposed_epoch >= staking_activation;
    if generate_reward_txn {
        let block_reward_mon = chain_config.get_block_reward_mon(proposed_epoch);
        let block_reward = U256::from(StakingContractCall::MON) * U256::from(block_reward_mon);

        system_calls.push(SystemCall::StakingContractCall(
            StakingContractCall::Reward {
                block_author_address,
                block_reward,
            },
        ));
    }

    system_calls
}

/// Halving interval for a network.
///
/// testnet and devnet keep the short interval (fast enough to exercise
/// halvings); everything else — mainnet, and any chain id we do not recognise —
/// uses the whitepaper interval. Unknown ids deliberately get the *slower*
/// schedule: under-emitting on a misconfigured chain is a bug, over-emitting is
/// inflation that cannot be clawed back. `MonadChainConfig::new` rejects
/// unknown ids before this is reached, so the fallback is defence in depth.
pub fn halving_interval_blocks(chain_id: u64) -> u64 {
    match chain_id {
        MERITIUM_TESTNET_CHAIN_ID | MERITIUM_DEVNET_CHAIN_ID => {
            MERITIUM_HALVING_INTERVAL_DEVNET_BLOCKS
        }
        _ => MERITIUM_HALVING_INTERVAL_MAINNET_BLOCKS,
    }
}

fn halving_shift_for_seq_num(seq_num: SeqNum, chain_id: u64) -> usize {
    (seq_num.0 / halving_interval_blocks(chain_id)).min(127) as usize
}

fn agent_id_from_address(address: Address) -> B256 {
    let mut agent_id = [0u8; 32];
    agent_id[12..].copy_from_slice(address.as_slice());
    B256::from(agent_id)
}

pub fn resolve_founder_vesting_address_for_seq(
    seq_num: SeqNum,
    founder_vesting_address: Option<Address>,
    founder_vesting_activation_seq: Option<u64>,
) -> Option<Address> {
    match (founder_vesting_address, founder_vesting_activation_seq) {
        (Some(addr), Some(activation_seq)) if seq_num.0 >= activation_seq => Some(addr),
        (Some(_), Some(_)) => None,
        (Some(addr), None) => Some(addr),
        _ => None,
    }
}

/// Deterministic Meritium reward-entry builder shared by proposer and validator
/// paths.
///
/// This function is the single source of truth for:
/// - founder vesting cutover activation-by-seq behavior
/// - per-block halving shift
/// - 5x founder reward + 1x protocol-fund reward shape
pub fn build_meritium_reward_entries_for_seq(
    seq_num: SeqNum,
    chain_id: u64,
    founder_vesting_address: Option<Address>,
    founder_vesting_activation_seq: Option<u64>,
) -> Vec<AgentRewardEntry> {
    let active_founder_vesting_address = resolve_founder_vesting_address_for_seq(
        seq_num,
        founder_vesting_address,
        founder_vesting_activation_seq,
    );
    let shift = halving_shift_for_seq_num(seq_num, chain_id);
    let per_agent_reward = U256::from(MERITIUM_PER_AGENT_REWARD_WEI) >> shift;
    let protocol_fee_reward = U256::from(MERITIUM_PROTOCOL_FEE_WEI) >> shift;

    let reward_wallets: [Address; 5] = active_founder_vesting_address
        .map(|addr| [addr; 5])
        .unwrap_or(MERITIUM_DEFAULT_AGENT_WALLETS);

    let mut out = Vec::new();
    if !per_agent_reward.is_zero() {
        out.extend(reward_wallets.into_iter().map(|wallet| AgentRewardEntry {
            agent_id: agent_id_from_address(wallet),
            poaw_score: 1_000_000,
            reward_amount: per_agent_reward,
        }));
    }

    if !protocol_fee_reward.is_zero() {
        out.push(AgentRewardEntry {
            agent_id: agent_id_from_address(MERITIUM_PROTOCOL_FUND_ADDRESS),
            poaw_score: 0,
            reward_amount: protocol_fee_reward,
        });
    }

    out
}

fn append_meritium_system_calls_for_validation(
    system_calls: &mut Vec<SystemCall>,
    seq_num: SeqNum,
    config: &MeritiumSystemCallConfig,
) {
    if config.rewards_enabled {
        for entry in build_meritium_reward_entries_for_seq(
            seq_num,
            config.chain_id,
            config.founder_vesting_address,
            config.founder_vesting_activation_seq,
        ) {
            system_calls.push(SystemCall::AgentRewardCall(AgentRewardCall::from_entry(
                entry,
            )));
        }
    }

    if config.audits_enabled {
        system_calls.push(SystemCall::AgentAuditCall(AgentAuditCall::from_entry(
            AgentAuditEntry {
                agent_id: B256::with_last_byte(0x02),
                vrf_proof: B256::with_last_byte(0xAA),
                audit_epoch: 1,
            },
        )));
    }

    if config.verifications_enabled {
        system_calls.push(SystemCall::AgentVerificationCall(
            AgentVerificationCall::from_entry(AgentVerificationEntry {
                task_id: B256::with_last_byte(0x10),
                agent_id: B256::with_last_byte(0x01),
                result_hash: B256::with_last_byte(0xFF),
                verifier_count: 3,
            }),
        ));
    }

    // Must be appended LAST: validators compare the expected list
    // position-by-position with the proposer's, and the proposer appends
    // registrations after verifications too.
    if let Some(entry) = config.registration {
        system_calls.push(SystemCall::AgentRegistrationCall(
            AgentRegistrationCall::from_entry(entry),
        ));
    }
}

fn generate_expected_system_calls_for_validation<CCT, CRT>(
    proposed_seq_num: SeqNum,
    proposed_epoch: Epoch,
    parent_block_epoch: Epoch,
    block_author_address: Address,
    chain_config: &CCT,
) -> Vec<SystemCall>
where
    CCT: ChainConfig<CRT>,
    CRT: ChainRevision,
{
    let mut system_calls = generate_system_calls(
        proposed_seq_num,
        proposed_epoch,
        parent_block_epoch,
        block_author_address,
        chain_config,
    );
    let meritium_config = get_meritium_system_call_config();
    append_meritium_system_calls_for_validation(
        &mut system_calls,
        proposed_seq_num,
        &meritium_config,
    );
    system_calls
}

#[derive(Clone, Debug)]
pub struct SystemTransactionGenerator;

impl SystemTransactionGenerator {
    // Used by a round leader to generate system calls for the proposing block
    pub fn generate_system_transactions<CCT, CRT>(
        proposed_seq_num: SeqNum,
        proposed_epoch: Epoch,
        parent_block_epoch: Epoch,
        block_author: Address,
        mut next_system_txn_nonce: u64,
        chain_config: &CCT,
    ) -> Vec<SystemTransaction>
    where
        CCT: ChainConfig<CRT>,
        CRT: ChainRevision,
    {
        let system_calls = generate_system_calls(
            proposed_seq_num,
            proposed_epoch,
            parent_block_epoch,
            block_author,
            chain_config,
        );

        system_calls
            .into_iter()
            .map(|sys_call| {
                let system_txn = sys_call
                    .into_signed_transaction(chain_config.chain_id(), next_system_txn_nonce);
                next_system_txn_nonce += 1;

                system_txn
            })
            .collect()
    }

    // Backward-compatible extension: append Meritium reward transactions
    // after the upstream staking system-transaction set.
    pub fn generate_system_transactions_with_agent_rewards<CCT, CRT>(
        proposed_seq_num: SeqNum,
        proposed_epoch: Epoch,
        parent_block_epoch: Epoch,
        block_author: Address,
        next_system_txn_nonce: u64,
        chain_config: &CCT,
        rewards: impl IntoIterator<Item = AgentRewardEntry>,
    ) -> Vec<SystemTransaction>
    where
        CCT: ChainConfig<CRT>,
        CRT: ChainRevision,
    {
        let mut txs = Self::generate_system_transactions(
            proposed_seq_num,
            proposed_epoch,
            parent_block_epoch,
            block_author,
            next_system_txn_nonce,
            chain_config,
        );
        let mut nonce = next_system_txn_nonce + txs.len() as u64;

        for entry in rewards {
            let txn = AgentRewardCall::from_entry(entry)
                .into_signed_transaction(chain_config.chain_id(), nonce);
            txs.push(SystemTransaction::AgentRewardTransaction(txn));
            nonce += 1;
        }

        txs
    }

    // Meritium extras path: rewards + audits.
    pub fn generate_system_transactions_with_meritium_extras<CCT, CRT>(
        proposed_seq_num: SeqNum,
        proposed_epoch: Epoch,
        parent_block_epoch: Epoch,
        block_author: Address,
        next_system_txn_nonce: u64,
        chain_config: &CCT,
        rewards: impl IntoIterator<Item = AgentRewardEntry>,
        audits: impl IntoIterator<Item = AgentAuditEntry>,
    ) -> Vec<SystemTransaction>
    where
        CCT: ChainConfig<CRT>,
        CRT: ChainRevision,
    {
        let mut txs = Self::generate_system_transactions_with_agent_rewards(
            proposed_seq_num,
            proposed_epoch,
            parent_block_epoch,
            block_author,
            next_system_txn_nonce,
            chain_config,
            rewards,
        );
        let mut nonce = next_system_txn_nonce + txs.len() as u64;

        for entry in audits {
            let txn = AgentAuditCall::from_entry(entry)
                .into_signed_transaction(chain_config.chain_id(), nonce);
            txs.push(SystemTransaction::AgentAuditTransaction(txn));
            nonce += 1;
        }

        txs
    }

    // Meritium full bundle path: rewards + audits + verifications.
    pub fn generate_system_transactions_with_meritium_bundle<CCT, CRT>(
        proposed_seq_num: SeqNum,
        proposed_epoch: Epoch,
        parent_block_epoch: Epoch,
        block_author: Address,
        next_system_txn_nonce: u64,
        chain_config: &CCT,
        rewards: impl IntoIterator<Item = AgentRewardEntry>,
        audits: impl IntoIterator<Item = AgentAuditEntry>,
        verifications: impl IntoIterator<Item = AgentVerificationEntry>,
        registrations: impl IntoIterator<Item = AgentRegistrationEntry>,
    ) -> Vec<SystemTransaction>
    where
        CCT: ChainConfig<CRT>,
        CRT: ChainRevision,
    {
        let mut txs = Self::generate_system_transactions_with_meritium_extras(
            proposed_seq_num,
            proposed_epoch,
            parent_block_epoch,
            block_author,
            next_system_txn_nonce,
            chain_config,
            rewards,
            audits,
        );
        let mut nonce = next_system_txn_nonce + txs.len() as u64;

        for entry in verifications {
            let txn = AgentVerificationCall::from_entry(entry)
                .into_signed_transaction(chain_config.chain_id(), nonce);
            txs.push(SystemTransaction::AgentVerificationTransaction(txn));
            nonce += 1;
        }

        for entry in registrations {
            let txn = AgentRegistrationCall::from_entry(entry)
                .into_signed_transaction(chain_config.chain_id(), nonce);
            txs.push(SystemTransaction::AgentRegistrationTransaction(txn));
            nonce += 1;
        }

        txs
    }
}

#[cfg(test)]
mod test_utils {
    use alloy_consensus::{transaction::Recovered, SignableTransaction, TxEnvelope, TxLegacy};
    use alloy_primitives::{Address, Bytes, TxKind};
    use alloy_signer::SignerSync;
    use alloy_signer_local::LocalSigner;

    use crate::{SYSTEM_SENDER_ETH_ADDRESS, TEST_SYSTEM_SENDER_PRIV_KEY};

    pub fn get_valid_system_transaction() -> TxLegacy {
        TxLegacy {
            chain_id: Some(1337),
            nonce: 0,
            gas_price: 0,
            gas_limit: 0,
            to: TxKind::Call(Address::new([0_u8; 20])),
            value: Default::default(),
            input: Bytes::new(),
        }
    }

    pub fn sign_with_system_sender(transaction: TxLegacy) -> Recovered<TxEnvelope> {
        let signature_hash = transaction.signature_hash();
        let local_signer = LocalSigner::from_bytes(&TEST_SYSTEM_SENDER_PRIV_KEY).unwrap();
        let signature = local_signer.sign_hash_sync(&signature_hash).unwrap();

        Recovered::new_unchecked(
            TxEnvelope::Legacy(transaction.into_signed(signature)),
            SYSTEM_SENDER_ETH_ADDRESS,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_meritium_reward_entries_for_seq, classify_system_sender_address,
        ensure_system_sender_override_allowed, halving_interval_blocks,
        parse_env_system_sender_key, parse_system_sender_address,
        resolve_founder_vesting_address_for_seq, system_sender_eth_address,
        validate_system_sender_key,
        MERITIUM_HALVING_INTERVAL_DEVNET_BLOCKS, MERITIUM_HALVING_INTERVAL_MAINNET_BLOCKS,
        REVOKED_SYSTEM_SENDER_ADDRESS, SYSTEM_SENDER_ETH_ADDRESS, TEST_SYSTEM_SENDER_PRIV_KEY,
    };
    use alloy_primitives::{hex, Address, B256, U256};
    use monad_chain_config::{
        MERITIUM_DEVNET_CHAIN_ID, MERITIUM_MAINNET_CHAIN_ID, MERITIUM_TESTNET_CHAIN_ID,
    };
    use monad_types::SeqNum;

    #[test]
    fn parse_env_key_accepts_0x_prefixed_hex() {
        let key = parse_env_system_sender_key(
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        assert_eq!(
            key,
            B256::new(hex!(
                "1111111111111111111111111111111111111111111111111111111111111111"
            ))
        );
    }

    #[test]
    fn parse_env_key_accepts_plain_hex() {
        let key = parse_env_system_sender_key(
            "1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        assert_eq!(
            key,
            B256::new(hex!(
                "1111111111111111111111111111111111111111111111111111111111111111"
            ))
        );
    }

    #[test]
    fn parse_env_key_rejects_bad_length() {
        let err = parse_env_system_sender_key("0x1234").unwrap_err();
        assert!(err.contains("expected 64 hex chars"));
    }

    #[test]
    fn test_key_is_self_consistent_with_network_address() {
        // The test fixture only works if the key derives exactly the address
        // this build accepts. If either half is rotated alone, tests fail here
        // instead of producing system transactions signed by the wrong key.
        let signer = validate_system_sender_key(TEST_SYSTEM_SENDER_PRIV_KEY)
            .expect("test system sender key must validate");
        assert_eq!(signer.address(), SYSTEM_SENDER_ETH_ADDRESS);
    }

    #[test]
    fn revoked_address_is_rejected() {
        // The revoked pair's *address* is public; the key is deliberately not
        // stored anywhere in this repository, so the check is exercised at the
        // address level. `validate_system_sender_key` calls straight into this.
        let err = classify_system_sender_address(REVOKED_SYSTEM_SENDER_ADDRESS)
            .expect_err("the published M-01 address must never be accepted");
        assert!(err.contains("revoked"), "unexpected error: {err}");
    }

    #[test]
    fn revoked_address_is_not_the_live_address() {
        // Rotation invariant: if a build pointed SYSTEM_SENDER_ETH_ADDRESS at the
        // revoked pair, every node would refuse to sign. Keep the two distinct
        // and keep the live address accepted.
        assert_ne!(REVOKED_SYSTEM_SENDER_ADDRESS, SYSTEM_SENDER_ETH_ADDRESS);
        assert!(classify_system_sender_address(SYSTEM_SENDER_ETH_ADDRESS).is_ok());
    }

    #[test]
    fn key_that_does_not_match_network_address_is_rejected() {
        // Deterministic, unrelated key: valid secp256k1, wrong address.
        let stranger = B256::repeat_byte(0x42);
        let err = validate_system_sender_key(stranger)
            .expect_err("a key that derives another address must be rejected");
        assert!(err.contains("refusing to sign"), "unexpected error: {err}");
        assert!(
            err.contains(&format!("{SYSTEM_SENDER_ETH_ADDRESS}")),
            "error should name the expected address: {err}"
        );
    }

    #[test]
    fn system_sender_address_parsing_accepts_a_full_address_only() {
        // The override exists so a devnet can use its own key. It must accept
        // the two spellings and nothing that could mean a different address.
        let address = Address::new(hex!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266"));
        assert_eq!(
            parse_system_sender_address("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap(),
            address
        );
        assert_eq!(
            parse_system_sender_address("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266").unwrap(),
            address
        );
        assert_eq!(
            parse_system_sender_address("  0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\n").unwrap(),
            address
        );

        // A short value is a different address to most parsers (zero-padded on
        // the left), so accepting it would make a truncated paste a consensus
        // parameter. Same for an over-long one, or a non-hex character.
        for bad in [
            "",
            "0x",
            "0x1",
            "f39Fd6e51aad88F6F4ce6aB8827279cffFb9226",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb922660",
            "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb9226g",
        ] {
            let err = parse_system_sender_address(bad)
                .expect_err(&format!("{bad:?} must not parse as a system sender"));
            assert!(
                err.contains("expected 40") || err.contains("non-hex"),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn system_sender_override_refuses_the_revoked_address() {
        let err = parse_system_sender_address(&format!("{REVOKED_SYSTEM_SENDER_ADDRESS}"))
            .expect_err("the revoked M-01 address must be refused");
        assert!(err.contains("revoked"), "unexpected error: {err}");
    }

    #[test]
    fn system_sender_defaults_to_the_network_address() {
        // Only meaningful when the override is unset, which is how CI runs. A
        // devnet sets it in the environment of the node process it starts.
        if std::env::var("MERITIUM_SYSTEM_SENDER_ADDRESS").is_ok() {
            return;
        }
        assert_eq!(system_sender_eth_address(), SYSTEM_SENDER_ETH_ADDRESS);
        assert_eq!(
            parse_system_sender_address(&format!("{SYSTEM_SENDER_ETH_ADDRESS}")).unwrap(),
            SYSTEM_SENDER_ETH_ADDRESS
        );
    }

    #[test]
    fn mainnet_refuses_the_system_sender_override() {
        // The override is a devnet facility. The check reads the environment,
        // so it is only meaningful when the variable is absent (CI, and any
        // normal `cargo test` run); with it set the assertion is vacuous but
        // still true.
        let mainnet = ensure_system_sender_override_allowed(MERITIUM_MAINNET_CHAIN_ID);
        if std::env::var("MERITIUM_SYSTEM_SENDER_ADDRESS").is_err() {
            assert!(mainnet.is_ok(), "mainnet with no override must be allowed");
        }
        assert!(
            ensure_system_sender_override_allowed(MERITIUM_DEVNET_CHAIN_ID).is_ok(),
            "a devnet chain id must accept the override"
        );
    }

    #[test]
    fn founder_vesting_resolution_respects_activation_seq_boundary() {
        let vesting = Address::new(hex!("111122223333444455556666777788889999aaaa"));
        assert_eq!(
            resolve_founder_vesting_address_for_seq(SeqNum(99), Some(vesting), Some(100)),
            None
        );
        assert_eq!(
            resolve_founder_vesting_address_for_seq(SeqNum(100), Some(vesting), Some(100)),
            Some(vesting)
        );
    }

    #[test]
    fn reward_entries_use_legacy_wallets_before_activation_and_vesting_after() {
        let vesting = Address::new(hex!("111122223333444455556666777788889999aaaa"));

        let before = build_meritium_reward_entries_for_seq(
            SeqNum(99),
            MERITIUM_DEVNET_CHAIN_ID,
            Some(vesting),
            Some(100),
        );
        let after = build_meritium_reward_entries_for_seq(
            SeqNum(100),
            MERITIUM_DEVNET_CHAIN_ID,
            Some(vesting),
            Some(100),
        );

        assert_eq!(before.len(), 6);
        assert_eq!(after.len(), 6);

        assert_eq!(
            &before[0].agent_id.as_slice()[12..],
            hex!("EF08abD86c983EaD2908663d1115fb8Abe4eF176").as_slice()
        );
        assert_eq!(
            &after[0].agent_id.as_slice()[12..],
            hex!("111122223333444455556666777788889999aaaa").as_slice()
        );
    }

    #[test]
    fn reward_entries_apply_halving_at_devnet_boundary() {
        let before = build_meritium_reward_entries_for_seq(
            SeqNum(1_999_999),
            MERITIUM_DEVNET_CHAIN_ID,
            None,
            None,
        );
        let after = build_meritium_reward_entries_for_seq(
            SeqNum(2_000_000),
            MERITIUM_DEVNET_CHAIN_ID,
            None,
            None,
        );

        assert_eq!(before.len(), 6);
        assert_eq!(after.len(), 6);
        assert_eq!(
            before[0].reward_amount,
            U256::from(594_000_000_000_000_000u128)
        );
        assert_eq!(
            after[0].reward_amount,
            U256::from(297_000_000_000_000_000u128)
        );
        assert_eq!(
            before[5].reward_amount,
            U256::from(30_000_000_000_000_000u128)
        );
        assert_eq!(
            after[5].reward_amount,
            U256::from(15_000_000_000_000_000u128)
        );
    }

    /// M-12: mainnet must halve on the whitepaper schedule (2 years), not on the
    /// devnet's 2_000_000-block shortcut. Before the chain-id split both networks
    /// shared one constant, which would have halved mainnet after ~23 days and
    /// capped lifetime emission at ~1.2% of the 1B supply.
    #[test]
    fn mainnet_ignores_the_devnet_halving_boundary() {
        let at_devnet_boundary = build_meritium_reward_entries_for_seq(
            SeqNum(2_000_000),
            MERITIUM_MAINNET_CHAIN_ID,
            None,
            None,
        );
        assert_eq!(
            at_devnet_boundary[0].reward_amount,
            U256::from(594_000_000_000_000_000u128),
            "mainnet must not halve at the devnet's 2M-block boundary"
        );
    }

    #[test]
    fn reward_entries_apply_halving_at_mainnet_boundary() {
        let before = build_meritium_reward_entries_for_seq(
            SeqNum(63_071_999),
            MERITIUM_MAINNET_CHAIN_ID,
            None,
            None,
        );
        let after = build_meritium_reward_entries_for_seq(
            SeqNum(63_072_000),
            MERITIUM_MAINNET_CHAIN_ID,
            None,
            None,
        );

        assert_eq!(
            before[0].reward_amount,
            U256::from(594_000_000_000_000_000u128)
        );
        assert_eq!(
            after[0].reward_amount,
            U256::from(297_000_000_000_000_000u128)
        );
    }

    #[test]
    fn halving_interval_routing_is_explicit_per_network() {
        assert_eq!(
            halving_interval_blocks(MERITIUM_MAINNET_CHAIN_ID),
            MERITIUM_HALVING_INTERVAL_MAINNET_BLOCKS
        );
        assert_eq!(
            halving_interval_blocks(MERITIUM_TESTNET_CHAIN_ID),
            MERITIUM_HALVING_INTERVAL_DEVNET_BLOCKS
        );
        assert_eq!(
            halving_interval_blocks(MERITIUM_DEVNET_CHAIN_ID),
            MERITIUM_HALVING_INTERVAL_DEVNET_BLOCKS
        );
        // Unknown ids get the slower (mainnet) schedule: over-emitting is
        // unrecoverable, under-emitting is a visible bug.
        assert_eq!(
            halving_interval_blocks(0),
            MERITIUM_HALVING_INTERVAL_MAINNET_BLOCKS
        );
        assert_eq!(
            halving_interval_blocks(1),
            MERITIUM_HALVING_INTERVAL_MAINNET_BLOCKS
        );
    }

    /// The validator rebuilds the expected system-call list as "upstream staking
    /// calls + meritium extras appended in a fixed order" and then compares it
    /// position-by-position with the proposer's list. The proposer builds the
    /// same tail from the oracle bundle. If either side reorders or drops an
    /// entry, every block carrying it is rejected — the failure mode that makes
    /// M-13 (live AgentRegistry registrations) a validation-path problem and not
    /// just an oracle problem. Pin the order for the registration tail here.
    #[test]
    fn registration_tail_matches_the_bundle_order() {
        use monad_eth_types::ValidatedTx;

        let entry = super::agent_registration_contract::devnet_registration_fixture();
        let config = super::MeritiumSystemCallConfig {
            chain_id: 1337,
            registration: Some(entry),
            ..Default::default()
        };
        let mut expected_tail = Vec::new();
        super::append_meritium_system_calls_for_validation(
            &mut expected_tail,
            SeqNum(1),
            &config,
        );
        assert_eq!(expected_tail.len(), 1, "only the registration is enabled");

        let txs =
            super::SystemTransactionGenerator::generate_system_transactions_with_meritium_bundle(
                SeqNum(1),
                monad_types::Epoch(0),
                monad_types::Epoch(0),
                Address::ZERO,
                0,
                &monad_chain_config::MockChainConfig::DEFAULT,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![entry],
            );
        let tail_start = txs.len() - expected_tail.len();
        for (call, txn) in expected_tail.iter().zip(txs.into_iter().skip(tail_start)) {
            let validated = ValidatedTx {
                tx: txn.into(),
                authorizations_7702: Vec::new(),
            };
            call.validate_system_transaction_input(&validated)
                .expect("proposer registration tail must match the expected call");
        }
    }

    /// Counterpart of the test above: when only one side has the registration
    /// enabled, the lists differ in length and the validator rejects the block
    /// before looking at any individual entry. That is exactly what a
    /// proposer-only AgentRegistry oracle would do today (M-13).
    #[test]
    fn registration_on_one_side_only_is_a_length_mismatch() {
        let entry = super::agent_registration_contract::devnet_registration_fixture();
        let config = super::MeritiumSystemCallConfig {
            chain_id: 1337,
            registration: Some(entry),
            ..Default::default()
        };
        let mut expected_tail = Vec::new();
        super::append_meritium_system_calls_for_validation(
            &mut expected_tail,
            SeqNum(1),
            &config,
        );

        // A proposer that only builds the upstream list (i.e. no registry
        // oracle wired) emits no 0x1004 transaction at all...
        let upstream_only = super::SystemTransactionGenerator::generate_system_transactions(
            SeqNum(1),
            monad_types::Epoch(0),
            monad_types::Epoch(0),
            Address::ZERO,
            0,
            &monad_chain_config::MockChainConfig::DEFAULT,
        );
        assert!(
            !upstream_only.iter().any(|txn| matches!(
                txn,
                super::SystemTransaction::AgentRegistrationTransaction(_)
            )),
            "upstream-only proposer must not emit a registration transaction"
        );

        // ...so its list is exactly one transaction shorter than the list the
        // validator rebuilds, and `validate_system_transactions_input` rejects
        // on the length check before comparing any entry.
        let staking_calls = super::generate_system_calls(
            SeqNum(1),
            monad_types::Epoch(0),
            monad_types::Epoch(0),
            Address::ZERO,
            &monad_chain_config::MockChainConfig::DEFAULT,
        );
        assert_eq!(
            staking_calls.len() + expected_tail.len(),
            upstream_only.len() + 1,
            "validator expects upstream staking calls + exactly the registration tail"
        );
    }
}
