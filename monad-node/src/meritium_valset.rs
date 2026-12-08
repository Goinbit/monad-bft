// Copyright (C) 2026 Meritium contributors.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

//! C4 — source the BFT validator set from the on-chain `ValidatorRegistry`.
//!
//! Without this module `monad-node` on mainnet had no fallback at all: the
//! triedb FFI's `validator_set_at_block` is populated by the legacy Monad
//! staking contract, which Meritium does not use, so the first epoch boundary
//! returned an empty set and the epoch manager panicked with
//! `EmptyValidatorSet`. Testnet only survived because it loaded
//! `validators.toml` from disk, which is exactly what mainnet must not do.
//!
//! The chain of trust here is:
//!
//! ```text
//! BFT epoch boundary
//!   → ValsetFn (this module)
//!     → MeritiumValidatorOracle::validator_set_at_epoch
//!       → StorageReader adaptor over ValsetTriedbAccess
//!         → TriedbReader's existing TriedbHandle (no second handle!)
//!           → ValidatorRegistry storage at the finalized state root
//! ```
//!
//! Reusing the `TriedbHandle` the state backend already owns is not an
//! optimisation: `monad::async::AsyncIO` is a per-thread singleton, so opening
//! a second handle on this thread aborts the process.

use std::sync::Arc;

use alloy_primitives::{Address, B256, U256};
use meritium_node::validator_registry::{
    read_validator_set, StorageReader, ValidatorOracleError,
};
use monad_bls::BlsPubKey;
use monad_crypto::certificate_signature::PubKey as _;
use monad_secp::PubKey as SecpPubKey;
use monad_triedb_utils::{ValsetFn, ValsetTriedbAccess};
use monad_types::{SeqNum, Stake};
use tracing::{debug, info, warn};

/// `StorageReader` over a borrowed `ValsetTriedbAccess` at a fixed block.
///
/// A slot that was never written is reported as zero, which is what the EVM
/// returns for unset storage and what the registry decoder expects for an
/// empty `activeOperators` array.
struct FinalizedSlotReader<'a> {
    access: &'a dyn ValsetTriedbAccess,
    block_num: SeqNum,
}

impl StorageReader for FinalizedSlotReader<'_> {
    fn read_storage_slot(
        &self,
        address: Address,
        slot: B256,
    ) -> Result<B256, ValidatorOracleError> {
        let address_bytes: [u8; 20] = address.0.into();
        let slot_bytes: [u8; 32] = slot.0;
        Ok(B256::from(
            self.access
                .read_storage_slot_finalized(self.block_num, &address_bytes, &slot_bytes)
                .unwrap_or([0u8; 32]),
        ))
    }
}

/// Build a [`ValsetFn`] that reads `ValidatorRegistry` storage at the
/// finalized state root for the requested epoch.
///
/// Returns `None` from the closure (i.e. "no opinion, fall through") when the
/// registry is empty or unreadable, so a mis-deployed contract degrades into
/// the existing FFI/fallback path instead of silently halting consensus.
pub fn registry_valset_fn(registry_address: Address) -> ValsetFn {
    Arc::new(
        move |access, block_num, epoch| {
            let reader = FinalizedSlotReader { access, block_num };

            match read_validator_set(registry_address, &reader, epoch.0) {
                Ok(entries) => {
                    let mut set = Vec::with_capacity(entries.len());
                    for entry in entries {
                        // A slashed validator can sit between 0 and MIN_STAKE
                        // during its exit notice period. Zero stake is not a
                        // zero-weight vote — the validator set assumes positive
                        // weights (upstream asserts it), so drop it here rather
                        // than hand the consensus layer a zero-weight member.
                        if entry.stake == 0 {
                            warn!(
                                ip_port = %entry.ip_port,
                                "validator registry: zero-stake validator skipped"
                            );
                            continue;
                        }
                        let secp = match SecpPubKey::from_bytes(&entry.node_id) {
                            Ok(key) => key,
                            Err(err) => {
                                warn!(
                                    node_id = %hex::encode(&entry.node_id),
                                    %err,
                                    "validator registry: secp pubkey rejected; falling back"
                                );
                                return None;
                            }
                        };
                        let bls = match BlsPubKey::from_bytes(&entry.cert_pubkey) {
                            Ok(key) => key,
                            Err(err) => {
                                warn!(
                                    ip_port = %entry.ip_port,
                                    %err,
                                    "validator registry: BLS pubkey rejected; falling back"
                                );
                                return None;
                            }
                        };
                        set.push((secp, bls, Stake::from(U256::from(entry.stake))));
                    }

                    info!(
                        registry = %registry_address,
                        block_num = block_num.0,
                        epoch = epoch.0,
                        valset_len = set.len(),
                        "validator set sourced from on-chain ValidatorRegistry"
                    );
                    if set.is_empty() {
                        // "Some(empty)" means "authoritative: there are no
                        // validators" and suppresses the fallback. After
                        // dropping zero-stake entries this is not authoritative,
                        // so decline instead.
                        debug!("validator registry set is empty after filtering; falling through");
                        return None;
                    }
                    Some(set)
                }
                Err(ValidatorOracleError::EmptyRegistry) => {
                    debug!(
                        registry = %registry_address,
                        block_num = block_num.0,
                        epoch = epoch.0,
                        "validator registry is empty at this block; falling through"
                    );
                    None
                }
                Err(err) => {
                    warn!(
                        registry = %registry_address,
                        block_num = block_num.0,
                        epoch = epoch.0,
                        %err,
                        "validator registry read failed; falling through"
                    );
                    None
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use monad_types::Epoch;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// `ValsetTriedbAccess` backed by an in-memory slot map. Exercises the
    /// adaptor + registry decode without a real triedb (which cannot run on
    /// macOS or without the C++ library linked).
    struct MockAccess {
        data: Mutex<HashMap<([u8; 20], [u8; 32]), [u8; 32]>>,
    }

    impl MockAccess {
        fn new() -> Self {
            Self {
                data: Mutex::new(HashMap::new()),
            }
        }

        fn set(&self, address: Address, slot: B256, value: [u8; 32]) {
            let address: [u8; 20] = address.0.into();
            let slot: [u8; 32] = slot.0;
            self.data.lock().unwrap().insert((address, slot), value);
        }
    }

    impl ValsetTriedbAccess for MockAccess {
        fn read_storage_slot_finalized(
            &self,
            _block_num: SeqNum,
            address: &[u8; 20],
            slot: &[u8; 32],
        ) -> Option<[u8; 32]> {
            self.data.lock().unwrap().get(&(*address, *slot)).copied()
        }
    }

    fn registry() -> Address {
        Address::from([0xCC; 20])
    }

    #[test]
    fn empty_registry_falls_through() {
        let access = MockAccess::new();
        let f = registry_valset_fn(registry());
        assert!(f(&access, SeqNum(10), Epoch(1)).is_none());
    }

    #[test]
    fn unset_slots_read_as_zero() {
        // `FinalizedSlotReader` must map "never written" to a zero word, so
        // the registry decoder sees an empty activeOperators array rather
        // than an error.
        let access = MockAccess::new();
        let reader = FinalizedSlotReader {
            access: &access,
            block_num: SeqNum(1),
        };
        let slot = B256::from(U256::from(2u64));
        assert_eq!(reader.read_storage_slot(registry(), slot).unwrap(), B256::ZERO);
    }

    #[test]
    fn adapter_reads_configured_slot() {
        let access = MockAccess::new();
        let slot = B256::from(U256::from(7u64));
        access.set(registry(), slot, [0x42u8; 32]);

        let reader = FinalizedSlotReader {
            access: &access,
            block_num: SeqNum(1),
        };
        assert_eq!(
            reader.read_storage_slot(registry(), slot).unwrap(),
            B256::from([0x42u8; 32])
        );
    }
}
