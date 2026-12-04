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

use std::{
    collections::HashSet,
    path::Path,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
        Arc,
    },
};

use alloy_consensus::Header;
use alloy_primitives::{Address, U256};
use alloy_rlp::Decodable;
use futures::{channel::oneshot, executor::block_on, future::join_all, FutureExt};
use key::Version;
use monad_bls::{BlsPubKey, BlsSignatureCollection};
use monad_crypto::certificate_signature::PubKey;
use monad_eth_types::{EthAccount, EthHeader};
use monad_secp::SecpSignature;
use monad_state_backend::{StateBackend, StateBackendError};
use monad_triedb::TriedbHandle;
use monad_types::{BlockId, Epoch, Hash, SeqNum, Stake};
use tracing::{debug, trace, warn};

use crate::{
    decode::{rlp_decode_account, rlp_decode_storage_slot},
    key::{create_triedb_key, KeyInput},
};

pub mod decode;
pub mod key;
pub mod mock_triedb;
pub mod triedb_env;

const MAX_TRIEDB_ASYNC_POLLS: usize = 640_000;
const RODB_NODE_LRU_MAX_MEM: u64 = 50 << 20; // 50 MB

/// C4 Phase 4.1 option B: per-epoch validator-set provider.
///
/// Returns `None` to indicate "no opinion" (fall through to FFI / boot
/// fallback). Returning `Some(empty)` is treated as "valid empty result"
/// and will NOT fall through (use sparingly — typically only when an
/// authoritative source confirms there are no active validators).
///
/// **Important**: the closure receives a `&dyn ValsetTriedbAccess`
/// providing storage reads against the *existing* `TriedbHandle` (the
/// one held by `TriedbReader`). It must NOT open a fresh `TriedbHandle`
/// of its own — `monad::async::AsyncIO` is a per-thread singleton, so
/// a second handle on the same thread aborts with
/// `Assertion 'ts.instance == nullptr' failed`.
///
/// The implementation is provided by `meritium-node` (which constructs
/// a closure wrapping `MeritiumValidatorOracle` + the validators.toml
/// secp-pubkey lookup table). Keeping the type as a closure avoids
/// adding a `meritium-node` dependency to `monad-triedb-utils` and
/// dodges the otherwise-circular Cargo graph.
pub type ValsetFn = Arc<
    dyn Fn(
            &dyn ValsetTriedbAccess,
            SeqNum,
            Epoch,
        ) -> Option<Vec<(monad_secp::PubKey, BlsPubKey, Stake)>>
        + Send
        + Sync,
>;

/// C4 Phase 4.1 option B: storage-read access to the running triedb,
/// exposed for `ValsetFn` closures so they can query on-chain
/// `ValidatorRegistry.sol` storage WITHOUT opening a second
/// `TriedbHandle` (which would trip the AsyncIO per-thread assertion).
///
/// Implemented by `TriedbReader` (the StateBackend impl that already
/// owns a `TriedbHandle`). Returns `None` when the slot has never been
/// written (EVM semantics map this to a 32-byte zero word).
///
/// No `Send + Sync` bound — the trait is only ever consulted via a
/// `&dyn ValsetTriedbAccess` reference borrowed at call time, never
/// shared across threads as an owned value. `TriedbHandle`'s underlying
/// FFI pointer is not `Send`/`Sync`, so adding the bound here would
/// require `unsafe impl`.
pub trait ValsetTriedbAccess {
    /// Read the 32-byte storage value at `(address, slot)` against the
    /// finalized state at `block_num`. Equivalent to `eth_getStorageAt`
    /// on the JSON-RPC layer, but bypasses RPC entirely.
    fn read_storage_slot_finalized(
        &self,
        block_num: SeqNum,
        address: &[u8; 20],
        slot: &[u8; 32],
    ) -> Option<[u8; 32]>;
}

pub struct TriedbReader {
    handle: TriedbHandle,
    state_backend_total_lookups: Arc<AtomicU64>,
    /// C4 Phase 4.1 (Meritium testnet workaround): when the triedb FFI
    /// returns no validators for an epoch (single-validator testnet has
    /// no on-chain staking contract entries), fall back to this list
    /// loaded from validators.toml at boot. Mainnet should leave this
    /// `None` and rely entirely on the on-chain ValidatorRegistry +
    /// staking contract.
    testnet_fallback_valset: Option<Vec<(monad_secp::PubKey, BlsPubKey, Stake)>>,
    /// C4 Phase 4.1 option B: dynamic per-epoch validator-set source
    /// (e.g. on-chain ValidatorRegistry oracle). Tried first; on
    /// `None`/empty falls through to FFI then to `testnet_fallback_valset`.
    valset_fn: Option<ValsetFn>,
}

impl TriedbReader {
    /// for debug only
    #[allow(clippy::missing_safety_doc)]
    pub unsafe fn handle(&self) -> &TriedbHandle {
        &self.handle
    }

    pub fn try_new(triedb_path: &Path) -> Option<Self> {
        TriedbHandle::try_new(triedb_path, RODB_NODE_LRU_MAX_MEM).map(|handle| Self {
            handle,
            state_backend_total_lookups: Default::default(),
            testnet_fallback_valset: None,
            valset_fn: None,
        })
    }

    /// C4 Phase 4.1: open a TriedbReader with a boot-time fallback
    /// validator set. Used by Meritium single-validator testnet where
    /// the on-chain staking contract is empty (validators come from
    /// validators.toml). Mainnet should use `try_new` and rely on the
    /// staking contract / ValidatorRegistry being populated.
    pub fn try_new_with_fallback(
        triedb_path: &Path,
        fallback: Vec<(monad_secp::PubKey, BlsPubKey, Stake)>,
    ) -> Option<Self> {
        TriedbHandle::try_new(triedb_path, RODB_NODE_LRU_MAX_MEM).map(|handle| Self {
            handle,
            state_backend_total_lookups: Default::default(),
            testnet_fallback_valset: Some(fallback),
            valset_fn: None,
        })
    }

    /// C4 Phase 4.1 option B: open a TriedbReader with both a dynamic
    /// per-epoch valset source (e.g. on-chain ValidatorRegistry oracle)
    /// and a boot-time toml fallback. Read priority is
    /// `valset_fn` → triedb FFI → `fallback`.
    pub fn try_new_with_meritium(
        triedb_path: &Path,
        fallback: Vec<(monad_secp::PubKey, BlsPubKey, Stake)>,
        valset_fn: ValsetFn,
    ) -> Option<Self> {
        TriedbHandle::try_new(triedb_path, RODB_NODE_LRU_MAX_MEM).map(|handle| Self {
            handle,
            state_backend_total_lookups: Default::default(),
            testnet_fallback_valset: Some(fallback),
            valset_fn: Some(valset_fn),
        })
    }

    pub fn get_latest_voted_block(&self) -> Option<SeqNum> {
        let latest_voted = self.handle.latest_voted_block()?;
        Some(SeqNum(latest_voted))
    }

    pub fn get_latest_voted_block_id(&self) -> Option<BlockId> {
        let latest_voted = self.handle.latest_voted_block_id()?;
        Some(BlockId(Hash(latest_voted)))
    }

    pub fn get_latest_proposed_block(&self) -> Option<SeqNum> {
        let latest_proposed = self.handle.latest_proposed_block()?;
        Some(SeqNum(latest_proposed))
    }

    pub fn get_latest_proposed_block_id(&self) -> Option<BlockId> {
        let latest_proposed = self.handle.latest_proposed_block_id()?;
        Some(BlockId(Hash(latest_proposed)))
    }

    pub fn get_latest_finalized_block(&self) -> Option<SeqNum> {
        let latest_finalized = self.handle.latest_finalized_block()?;
        Some(SeqNum(latest_finalized))
    }

    pub fn get_earliest_finalized_block(&self) -> Option<SeqNum> {
        let earliest_finalized = self.handle.earliest_finalized_block()?;
        Some(SeqNum(earliest_finalized))
    }

    pub fn get_account_finalized(
        &self,
        seq_num: &SeqNum,
        eth_address: &[u8; 20],
    ) -> Option<EthAccount> {
        self.get_account(seq_num, Version::Finalized, eth_address)
    }

    pub fn get_finalized_eth_header(&self, seq_num: &SeqNum) -> Option<EthHeader> {
        if self
            .raw_read_latest_finalized_block()
            .is_some_and(|latest_finalized| seq_num <= &latest_finalized)
        {
            let (triedb_key, key_len_nibbles) =
                create_triedb_key(Version::Finalized, KeyInput::BlockHeader);
            let eth_header_bytes = self.handle.read(&triedb_key, key_len_nibbles, seq_num.0)?;
            let mut rlp_buf = eth_header_bytes.as_slice();
            let block_header = Header::decode(&mut rlp_buf).expect("invalid rlp eth header");

            Some(EthHeader(block_header))
        } else {
            None
        }
    }

    pub fn get_proposed_eth_header(
        &self,
        block_id: &BlockId,
        seq_num: &SeqNum,
    ) -> Option<EthHeader> {
        let (triedb_key, key_len_nibbles) =
            create_triedb_key(Version::Proposal(*block_id), KeyInput::BlockHeader);
        let eth_header_bytes = self.handle.read(&triedb_key, key_len_nibbles, seq_num.0)?;

        let mut rlp_buf = eth_header_bytes.as_slice();
        let block_header = Header::decode(&mut rlp_buf).expect("invalid rlp eth header");

        Some(EthHeader(block_header))
    }

    // for accessing Version::Proposed, bft_id MUST BE VERIFIED
    pub fn get_account(
        &self,
        seq_num: &SeqNum,
        version: Version,
        eth_address: &[u8; 20],
    ) -> Option<EthAccount> {
        let (triedb_key, key_len_nibbles) =
            create_triedb_key(version, KeyInput::Address(eth_address));

        let result = self.handle.read(&triedb_key, key_len_nibbles, seq_num.0);

        let Some(account_rlp) = result else {
            debug!(?seq_num, ?eth_address, "account not found");
            return None;
        };

        rlp_decode_account(account_rlp)
    }

    pub fn get_accounts_async<'a>(
        &self,
        seq_num: &SeqNum,
        version: Version,
        eth_addresses: impl Iterator<Item = &'a Address>,
    ) -> Option<Vec<Option<EthAccount>>> {
        // Counter which is updated when TrieDB processes a single async read to completion
        let completed_counter = Arc::new(AtomicUsize::new(0));
        let mut num_accounts = 0;
        let eth_account_receivers = eth_addresses.map(|eth_address| {
            num_accounts += 1;
            let (triedb_key, key_len_nibbles) =
                create_triedb_key(version, KeyInput::Address(eth_address.as_ref()));
            let (sender, receiver) = oneshot::channel();
            self.handle.read_async(
                triedb_key.as_ref(),
                key_len_nibbles,
                seq_num.0,
                completed_counter.clone(),
                sender,
                Arc::new(()),
            );
            receiver.map(|receiver_result| {
                // Receiver should not fail
                let maybe_rlp_account = receiver_result.expect("receiver can't be canceled");
                // RLP decode the received account value
                let res = maybe_rlp_account.and_then(rlp_decode_account);
                match res {
                    Some(mut eth_account) => {
                        trace!(?eth_account, block_id = ?seq_num.0, "account code_hash");
                        match eth_account.code_hash {
                            Some(code_hash) => {
                                // Request code
                                let (triedb_key, key_len_nibbles) =
                                    create_triedb_key(version, KeyInput::CodeHash(&code_hash));
                                let res = self.handle.read(&triedb_key, key_len_nibbles, seq_num.0);
                                trace!(?res, block_id = ?seq_num.0, ?eth_account, "account code_data");
                                match res {
                                    Some(data) => {
                                        if data.len() >= 3 {
                                            let delegation_code = &data[0..3];
                                            eth_account.is_delegated =
                                                delegation_code == [0xef, 0x01, 0x00];
                                            if eth_account.is_delegated {
                                                trace!(?eth_account, block_id = ?seq_num.0, "is_delegated == true");
                                            }
                                        }
                                        Some(eth_account)
                                    }
                                    None => Some(eth_account),
                                }
                            }
                            None => Some(eth_account),
                        }
                    }
                    None => None,
                }
            })
        });
        // Join all futures of receivers
        let eth_account_receivers = join_all(eth_account_receivers);
        let mut poll_count = 0;
        // Poll TrieDB until the completed_counter reaches num_accounts
        // TODO: if initiating the reads had an error, this call to triedb_poll will not terminate.
        //       wrap this loop in a timeout so consensus doesn't get stuck
        while completed_counter.load(SeqCst) < num_accounts && poll_count < MAX_TRIEDB_ASYNC_POLLS {
            // blocking = true => wait to do more work
            // max_completions = usize::MAX => process as many completions before returning
            poll_count += self.handle.triedb_poll(true, usize::MAX);
        }
        // TrieDB should have completed processing all the async callbacks at this point
        if completed_counter.load(SeqCst) != num_accounts {
            warn!(
                "TrieDB poll count went over limit for {} lookups",
                num_accounts
            );
            return None;
        }
        Some(block_on(eth_account_receivers))
    }
}

// C4 Phase 4.1 option B: expose storage reads via the existing
// `TriedbHandle` so `ValsetFn` closures can query on-chain
// `ValidatorRegistry.sol` without opening a second handle (which
// would trip the `monad::async::AsyncIO` per-thread assertion).
impl ValsetTriedbAccess for TriedbReader {
    fn read_storage_slot_finalized(
        &self,
        block_num: SeqNum,
        address: &[u8; 20],
        slot: &[u8; 32],
    ) -> Option<[u8; 32]> {
        let (key, key_len_nibbles) =
            create_triedb_key(Version::Finalized, KeyInput::Storage(address, slot));
        let raw = self.handle.read(&key, key_len_nibbles, block_num.0)?;
        // Storage values are RLP-encoded `[storage_key, storage_value]`.
        rlp_decode_storage_slot(raw)
    }
}

impl StateBackend<SecpSignature, BlsSignatureCollection<monad_secp::PubKey>> for TriedbReader {
    fn get_account_statuses<'a>(
        &self,
        block_id: &BlockId,
        seq_num: &SeqNum,
        is_finalized: bool,
        eth_addresses: impl Iterator<Item = &'a Address>,
    ) -> Result<Vec<Option<EthAccount>>, StateBackendError> {
        let statuses = if is_finalized
            && self
                .raw_read_latest_finalized_block()
                .is_some_and(|latest_finalized| seq_num <= &latest_finalized)
        {
            trace!(?seq_num, "triedb read finalized");
            // check finalized

            // block <= latest
            let Some(statuses) =
                self.get_accounts_async(seq_num, Version::Finalized, eth_addresses)
            else {
                return Err(StateBackendError::NotAvailableYet);
            };

            let earliest = self
                .raw_read_earliest_finalized_block()
                .expect("earliest must exist if latest does");
            if seq_num < &earliest {
                // block < earliest
                return Err(StateBackendError::NeverAvailable);
            }
            // block >= earliest
            statuses
        } else {
            trace!(?seq_num, ?block_id, "triedb read proposed");

            // make sure the block is committed before reading accounts
            let Some(_header) = self.get_proposed_eth_header(block_id, seq_num) else {
                return Err(StateBackendError::NotAvailableYet);
            };

            let Some(statuses) =
                self.get_accounts_async(seq_num, Version::Proposal(*block_id), eth_addresses)
            else {
                return Err(StateBackendError::NotAvailableYet);
            };
            statuses
        };

        self.state_backend_total_lookups
            .fetch_add(statuses.len() as u64, std::sync::atomic::Ordering::SeqCst);

        Ok(statuses)
    }

    fn get_execution_result(
        &self,
        block_id: &BlockId,
        seq_num: &SeqNum,
        is_finalized: bool,
    ) -> Result<EthHeader, StateBackendError> {
        if is_finalized
            && self
                .raw_read_latest_finalized_block()
                .is_some_and(|latest_finalized| seq_num <= &latest_finalized)
        {
            trace!(?seq_num, "triedb read eth header finalized");
            // check finalized

            // block <= latest
            let Some(header) = self.get_finalized_eth_header(seq_num) else {
                return Err(StateBackendError::NotAvailableYet);
            };
            Ok(header)
        } else {
            // check proposed
            trace!(?seq_num, ?block_id, "triedb read eth header proposed");

            let Some(header) = self.get_proposed_eth_header(block_id, seq_num) else {
                return Err(StateBackendError::NotAvailableYet);
            };
            Ok(header)
        }
    }

    fn raw_read_earliest_finalized_block(&self) -> Option<SeqNum> {
        self.get_earliest_finalized_block()
    }

    fn raw_read_latest_finalized_block(&self) -> Option<SeqNum> {
        self.get_latest_finalized_block()
    }

    fn read_valset_at_block(
        &self,
        block_num: SeqNum,
        requested_epoch: Epoch,
    ) -> Vec<(monad_secp::PubKey, BlsPubKey, Stake)> {
        // C4 Phase 4.1 option B: try the dynamic valset source first
        // (e.g. on-chain ValidatorRegistry oracle). On `Some(non-empty)`
        // return immediately. On `Some(empty)` also return — caller has
        // explicitly stated "this epoch has no validators" (rare but
        // valid). On `None` fall through to FFI / boot fallback below.
        if let Some(valset_fn) = &self.valset_fn {
            // Pass `self` as the `&dyn ValsetTriedbAccess` — the closure
            // re-uses the existing TriedbHandle for storage reads.
            if let Some(set) = valset_fn(self, block_num, requested_epoch) {
                tracing::info!(
                    block_num = ?block_num,
                    requested_epoch = ?requested_epoch,
                    valset_len = set.len(),
                    "valset sourced from C4 oracle (option B)"
                );
                return set;
            }
            tracing::debug!(
                block_num = ?block_num,
                requested_epoch = ?requested_epoch,
                "C4 oracle returned None; falling through to FFI"
            );
        }

        // C4 Phase 4.1 (testnet): if the FFI returns None or empty,
        // fall back to the boot-time set loaded from validators.toml.
        // This prevents the EmptyValidatorSet panic at epoch boundary
        // on Meritium single-validator testnet, where the staking
        // contract isn't populated.
        let fall_back = || -> Vec<(monad_secp::PubKey, BlsPubKey, Stake)> {
            if let Some(fallback) = &self.testnet_fallback_valset {
                tracing::warn!(
                    block_num = ?block_num,
                    requested_epoch = ?requested_epoch,
                    fallback_len = fallback.len(),
                    "triedb returned no valset; using boot-time fallback (testnet)"
                );
                return fallback.clone();
            }
            tracing::error!(
                block_num = ?block_num,
                requested_epoch = ?requested_epoch,
                "triedb returned no valset and no fallback configured — \
                 caller will likely panic with EmptyValidatorSet"
            );
            Vec::new()
        };

        let raw = match self.handle.validator_set_at_block(
            block_num
                .0
                .try_into()
                .expect("block_num doesn't fit in usize"),
            requested_epoch.0,
        ) {
            Some(r) => r,
            None => return fall_back(),
        };

        let mut validator_set = Vec::new();

        for validator_data in raw.data() {
            let secp_pubkey =
                monad_secp::PubKey::from_bytes(validator_data.secp_pubkey.as_slice()).unwrap();
            let bls_pubkey = BlsPubKey::from_bytes(validator_data.bls_pubkey.as_slice()).unwrap();
            let stake = Stake::from(U256::from_be_bytes(validator_data.stake));
            validator_set.push((secp_pubkey, bls_pubkey, stake));
        }

        if validator_set.is_empty() {
            return fall_back();
        }

        let mut unique_secp_keys = HashSet::new();
        let mut unique_bls_keys = HashSet::new();
        for (secp_key, bls_key, stake) in &validator_set {
            assert!(!unique_secp_keys.contains(secp_key));
            unique_secp_keys.insert(*secp_key);

            assert!(!unique_bls_keys.contains(bls_key));
            unique_bls_keys.insert(*bls_key);

            assert!(
                *stake > Stake::ZERO,
                "validator {:?} should have non-zero stake",
                secp_key
            );
        }

        validator_set
    }

    fn total_db_lookups(&self) -> u64 {
        self.state_backend_total_lookups
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}
