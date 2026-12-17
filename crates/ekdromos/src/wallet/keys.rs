//! [`crate::wallet::LightWallet`] methods associated with keys and address derivation.

use ekdromos_common::pq::PqKeyId;
use pepper_sync::{
    keys::{
        decode_address,
        transparent::{self, TransparentAddressId, TransparentScope},
    },
    wallet::{KeyIdInterface, TransparentCoin},
};
use unified::{ReceiverSelection, Revision, UnifiedAddressId, WalletUnifiedAddress};
use zcash_keys::address::UnifiedAddress;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade, Parameters as _};
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::NonHardenedChildIndex;
use zip32::DiversifierIndex;

use super::{LightWallet, error::KeyError};
use crate::address_signature::{AddressSigner, SignError};

/// Re-exported from `ekdromos_common::keys`.
pub mod unified {
    pub use ekdromos_common::keys::{
        DEFAULT_ADDRESS_REVISION, ReceiverSelection, Revision, UnifiedAddressId,
        UnifiedAddressSpec, UnifiedKeyStore, default_encoding, encode_unified_address,
    };
    use ekdromos_common::pq::PqKeyId;
    use zcash_keys::address::UnifiedAddress;
    use zcash_protocol::consensus::Parameters;

    /// The derivation identifier of an address in
    /// [`LightWallet::unified_addresses`](crate::wallet::LightWallet::unified_addresses).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum WalletUnifiedAddressId {
        /// An address with shielded receivers, derived at a diversifier index.
        Shielded(UnifiedAddressId),
        /// A `tu` address. Its only receiver is post-quantum, derived at a key index.
        PqTransparent(PqKeyId),
    }

    impl From<UnifiedAddressId> for WalletUnifiedAddressId {
        fn from(address_id: UnifiedAddressId) -> Self {
            Self::Shielded(address_id)
        }
    }

    /// A unified address of the wallet, with the revision of ZIP 316 that it was generated at.
    #[derive(Clone, Debug, PartialEq)]
    pub struct WalletUnifiedAddress {
        address: UnifiedAddress,
        revision: Revision,
    }

    impl WalletUnifiedAddress {
        /// `revision` must be able to encode `address`. Revision 0 cannot encode a post-quantum
        /// receiver.
        pub(crate) fn new(address: UnifiedAddress, revision: Revision) -> Self {
            Self { address, revision }
        }

        /// The receivers of the address.
        #[must_use]
        pub fn address(&self) -> &UnifiedAddress {
            &self.address
        }

        /// The revision that the address was generated at, as the wallet file keeps it.
        ///
        /// An address from a wallet file without revisions has [`Revision::R0`]. An address that
        /// sync found has [`DEFAULT_ADDRESS_REVISION`], because the chain does not show its
        /// revision.
        #[must_use]
        pub fn revision(&self) -> Revision {
            self.revision
        }

        /// Encodes the address at [`Self::revision`]. To show it at another revision, use
        /// [`encode_unified_address`].
        #[must_use]
        pub fn encode(&self, consensus_parameters: &impl Parameters) -> String {
            encode_unified_address(consensus_parameters, &self.address, self.revision)
                .expect("the revision can encode the address")
        }
    }
}

pub enum WalletAddressRef {
    PqTransparent {
        key_id: PqKeyId,
        encoded_address: String,
    },
    Unified {
        account_id: zip32::AccountId,
        address_index: Option<u32>,
        has_orchard: bool,
        has_sapling: bool,
        has_transparent: bool,
        encoded_address: String,
    },
    OrchardInternal {
        account_id: zip32::AccountId,
        diversifier_index: DiversifierIndex,
        encoded_address: String,
    },
    SaplingExternal {
        account_id: zip32::AccountId,
        diversifier_index: DiversifierIndex,
        encoded_address: String,
    },
    Transparent {
        account_id: zip32::AccountId,
        scope: TransparentScope,
        address_index: NonHardenedChildIndex,
        encoded_address: String,
    },
}

impl LightWallet {
    /// Returns a new unified address for the given `receivers` and `account_id`, adding this new unified address to
    /// the wallet. The wallet file keeps `revision` with the address.
    ///
    /// Fails for a Sapling receiver when NU8 is active at the next block, because the Sapling pool takes no new
    /// value from NU8 (ZIP 219).
    pub fn generate_unified_address(
        &mut self,
        receivers: ReceiverSelection,
        revision: Revision,
        account_id: zip32::AccountId,
    ) -> Result<(UnifiedAddressId, WalletUnifiedAddress), KeyError> {
        if receivers.sapling
            && self
                .chain_type
                .is_nu_active(NetworkUpgrade::Nu8, self.next_height())
        {
            return Err(KeyError::SaplingClosedToDeposits);
        }
        let key_store = self
            .keyring
            .unified_key_store
            .get(&account_id)
            .ok_or(KeyError::NoAccountKeys)?;
        let unused_index = self
            .keyring
            .unified_addresses
            .keys()
            .filter(|&address_id| address_id.account_id == account_id)
            .map(|&address_id| address_id.address_index)
            .max()
            .map_or(0, |address_index| address_index + 1);
        let (address_index, unified_address) =
            key_store.find_unified_address(unused_index, receivers)?;
        let unified_address = WalletUnifiedAddress::new(unified_address, revision);
        let address_id = UnifiedAddressId {
            account_id,
            address_index,
        };
        self.keyring
            .unified_addresses
            .insert(address_id, unified_address.clone());
        self.mark_dirty();

        Ok((address_id, unified_address))
    }

    /// The height of the next block. Before the first sync it is the block after the birthday.
    pub(super) fn next_height(&self) -> BlockHeight {
        self.chain
            .sync_state
            .last_known_chain_height()
            .unwrap_or(self.keyring.birthday)
            + 1
    }

    /// Generates a new transparent address of `external` scope for the given `account_id`.
    /// The new address is added to the wallet and returned.
    ///
    /// If `enforce_no_gap` is `true`, an error is returned if the latest transparent address has not received funds.
    pub fn generate_transparent_address(
        &mut self,
        account_id: zip32::AccountId,
        enforce_no_gap: bool,
    ) -> Result<(TransparentAddressId, TransparentAddress), KeyError> {
        let latest_address = self
            .keyring
            .transparent_addresses
            .iter()
            .filter(|(address_id, _)| {
                address_id.scope() == TransparentScope::External
                    && address_id.account_id() == account_id
            })
            .max_by_key(|(address_id, _)| address_id.address_index());
        if enforce_no_gap
            && let Some((_, address)) = latest_address
            && !self
                .wallet_outputs::<TransparentCoin>()
                .iter()
                .any(|&output| output.address() == address.as_str())
        {
            return Err(KeyError::GapError);
        }

        let address_index =
            latest_address.map_or(Ok(NonHardenedChildIndex::ZERO), |(address_index, _)| {
                address_index
                    .address_index()
                    .next()
                    .ok_or(KeyError::InvalidNonHardenedChildIndex)
            })?;
        let address_id =
            TransparentAddressId::new(account_id, TransparentScope::External, address_index);
        let external_address = self
            .keyring
            .unified_key_store
            .get(&account_id)
            .ok_or(KeyError::NoAccountKeys)?
            .generate_transparent_address(address_id.address_index(), address_id.scope())?;
        self.keyring.transparent_addresses.insert(
            address_id,
            transparent::encode_address(&self.chain_type, external_address),
        );
        self.mark_dirty();

        Ok((address_id, external_address))
    }

    /// Generates 'n' new transparent addresses of `refund` (ephemeral) scope for the given `account_id`.
    /// The new addresses are added to the wallet and returned.
    pub fn generate_refund_addresses(
        &mut self,
        n: usize,
        account_id: zip32::AccountId,
    ) -> Result<Vec<(TransparentAddressId, TransparentAddress)>, KeyError> {
        let first_index = self
            .keyring
            .transparent_addresses
            .keys()
            .filter(|&address_id| {
                address_id.scope() == TransparentScope::Refund
                    && address_id.account_id() == account_id
            })
            .map(|&address_id| address_id.address_index())
            .max()
            .map_or(Ok(NonHardenedChildIndex::ZERO), |address_index| {
                address_index
                    .next()
                    .ok_or(KeyError::InvalidNonHardenedChildIndex)
            })?
            .index() as usize;

        let refund_addresses = (first_index..(first_index + n))
            .map(|address_index| {
                let address_id = TransparentAddressId::new(
                    account_id,
                    TransparentScope::Refund,
                    NonHardenedChildIndex::from_index(address_index as u32)
                        .ok_or(KeyError::InvalidNonHardenedChildIndex)?,
                );
                let refund_address = self
                    .keyring
                    .unified_key_store
                    .get(&account_id)
                    .ok_or(KeyError::NoAccountKeys)?
                    .generate_transparent_address(address_id.address_index(), address_id.scope())?;

                self.keyring.transparent_addresses.insert(
                    address_id,
                    transparent::encode_address(&self.chain_type, refund_address),
                );

                Ok((address_id, refund_address))
            })
            .collect::<Result<Vec<(TransparentAddressId, TransparentAddress)>, KeyError>>()?;
        self.mark_dirty();

        Ok(refund_addresses)
    }

    /// Returns a signer for `address`, with the keys of the account that derives it in the
    /// external or the internal scope.
    pub fn address_signer(&self, address: &orchard::Address) -> Result<AddressSigner, SignError> {
        self.keyring
            .unified_key_store
            .values()
            .find_map(|keys| AddressSigner::new(self.chain_type, keys, *address).ok())
            .ok_or(SignError::AddressNotFromKeys)
    }

    /// Returns a [`crate::wallet::keys::WalletAddressRef`] if the `encoded_address` is in the wallet's address lists.
    ///
    /// Does not detect internal sapling and orchard addresses.
    pub fn is_wallet_address(
        &self,
        encoded_address: &str,
    ) -> Result<Option<WalletAddressRef>, KeyError> {
        Ok(match decode_address(&self.chain_type, encoded_address)? {
            zcash_keys::address::Address::Unified(address) => {
                let orchard = address
                    .orchard()
                    .and_then(|address| self.is_orchard_address_in_unified_addresses(address));
                let sapling = address
                    .sapling()
                    .and_then(|address| self.is_sapling_address_in_unified_addresses(address));
                let transparent = address
                    .transparent()
                    .and_then(|address| self.is_transparent_wallet_address(address))
                    .filter(|address_id| address_id.scope() == TransparentScope::External);

                if let Some((unified_address_id, _unified_address)) = orchard {
                    // a unified address index will not be assigned if the orchard and sapling receivers have different
                    // unified address ids
                    let address_index = sapling.as_ref().map_or(
                        Some(unified_address_id.address_index),
                        |(id, _address)| {
                            if *id == unified_address_id {
                                Some(unified_address_id.address_index)
                            } else {
                                None
                            }
                        },
                    );
                    Some(WalletAddressRef::Unified {
                        account_id: unified_address_id.account_id,
                        address_index,
                        has_orchard: true,
                        has_sapling: sapling.is_some(),
                        has_transparent: transparent.is_some(),
                        encoded_address: encoded_address.to_string(),
                    })
                } else if let Some((unified_address_id, _unified_address)) = sapling {
                    Some(WalletAddressRef::Unified {
                        account_id: unified_address_id.account_id,
                        address_index: Some(unified_address_id.address_index),
                        has_orchard: false,
                        has_sapling: true,
                        has_transparent: transparent.is_some(),
                        encoded_address: encoded_address.to_string(),
                    })
                } else {
                    self.pq_key_id(&address)
                        .map(|key_id| WalletAddressRef::PqTransparent {
                            key_id,
                            encoded_address: encoded_address.to_string(),
                        })
                }
            }
            zcash_keys::address::Address::Sapling(address) => {
                self.is_sapling_address_in_unified_addresses(&address).map(
                    |(unified_address_id, unified_address)| WalletAddressRef::Unified {
                        account_id: unified_address_id.account_id,
                        address_index: Some(unified_address_id.address_index),
                        has_orchard: unified_address.has_orchard(),
                        has_sapling: true,
                        has_transparent: unified_address.has_transparent(),
                        encoded_address: encoded_address.to_string(),
                    },
                )
            }
            zcash_keys::address::Address::Transparent(address) => self
                .is_transparent_wallet_address(&address)
                .map(|address_id| WalletAddressRef::Transparent {
                    account_id: address_id.account_id(),
                    scope: address_id.scope(),
                    address_index: address_id.address_index(),
                    encoded_address: encoded_address.to_string(),
                }),
            zcash_keys::address::Address::Tex(_) => None,
        })
    }

    /// Returns a [`crate::wallet::keys::WalletAddressRef`] if the `encoded_address` was derived by the wallet's keys.
    ///
    /// This method is computationally expensive.
    ///
    /// Fails to detect internal sapling addresses.
    /// <https://github.com/zcash/sapling-crypto/issues/160>
    pub fn is_address_derived_by_keys(
        &self,
        encoded_address: &str,
    ) -> Result<Option<WalletAddressRef>, KeyError> {
        Ok(match decode_address(&self.chain_type, encoded_address)? {
            zcash_keys::address::Address::Unified(address) => {
                let orchard = address
                    .orchard()
                    .and_then(|address| self.is_orchard_address_derived_from_fvks(address));
                let sapling = address
                    .sapling()
                    .and_then(|address| self.is_sapling_address_derived_from_fvks(address));
                let transparent = address
                    .transparent()
                    .and_then(|address| self.is_transparent_wallet_address(address))
                    .filter(|address_id| address_id.scope() == TransparentScope::External);

                if let Some((account_id, scope, orchard_diversifier_index)) = orchard {
                    if scope == zip32::Scope::External {
                        // a unified address index will not be assigned if it does not match the address in the wallet
                        let address_index = u32::try_from(orchard_diversifier_index).ok().and_then(
                            |address_index| {
                                self.keyring
                                    .unified_addresses
                                    .get(&UnifiedAddressId {
                                        account_id,
                                        address_index,
                                    })
                                    .and_then(|unified_address| {
                                        if *unified_address.address() == *address {
                                            Some(address_index)
                                        } else {
                                            None
                                        }
                                    })
                            },
                        );
                        Some(WalletAddressRef::Unified {
                            account_id,
                            address_index,
                            has_orchard: true,
                            has_sapling: sapling.is_some(),
                            has_transparent: transparent.is_some(),
                            encoded_address: encoded_address.to_string(),
                        })
                    } else if scope == zip32::Scope::Internal {
                        Some(WalletAddressRef::OrchardInternal {
                            account_id,
                            diversifier_index: orchard_diversifier_index,
                            encoded_address: encoded_address.to_string(),
                        })
                    } else {
                        unreachable!("Only external and internal scopes exist!");
                    }
                } else if let Some((account_id, diversifier_index)) = sapling {
                    // a unified address index will not be assigned if it does not match the address in the wallet
                    let address_index =
                        u32::try_from(diversifier_index)
                            .ok()
                            .and_then(|address_index| {
                                self.keyring
                                    .unified_addresses
                                    .get(&UnifiedAddressId {
                                        account_id,
                                        address_index,
                                    })
                                    .and_then(|unified_address| {
                                        if *unified_address.address() == *address {
                                            Some(address_index)
                                        } else {
                                            None
                                        }
                                    })
                            });

                    Some(WalletAddressRef::Unified {
                        account_id,
                        address_index,
                        has_orchard: false,
                        has_sapling: true,
                        has_transparent: transparent.is_some(),
                        encoded_address: encoded_address.to_string(),
                    })
                } else {
                    self.pq_key_id(&address)
                        .map(|key_id| WalletAddressRef::PqTransparent {
                            key_id,
                            encoded_address: encoded_address.to_string(),
                        })
                }
            }
            zcash_keys::address::Address::Sapling(address) => {
                self.is_sapling_address_derived_from_fvks(&address).map(
                    |(account_id, diversifier_index)| WalletAddressRef::SaplingExternal {
                        account_id,
                        diversifier_index,
                        encoded_address: encoded_address.to_string(),
                    },
                )
            }
            zcash_keys::address::Address::Transparent(address) => self
                .is_transparent_wallet_address(&address)
                .map(|address_id| WalletAddressRef::Transparent {
                    account_id: address_id.account_id(),
                    scope: address_id.scope(),
                    address_index: address_id.address_index(),
                    encoded_address: encoded_address.to_string(),
                }),
            zcash_keys::address::Address::Tex(_) => None,
        })
    }

    /// Returns the address identifier if the given `address` is one of the wallet's derived addresses.
    #[must_use]
    pub fn is_transparent_wallet_address(
        &self,
        address: &TransparentAddress,
    ) -> Option<TransparentAddressId> {
        let encoded_address = transparent::encode_address(&self.chain_type, *address);

        self.keyring
            .transparent_addresses
            .iter()
            .find(|(_, wallet_address)| **wallet_address == encoded_address)
            .map(|(address_id, _)| *address_id)
    }

    /// Returns the account id and diversifier index if the given `address` is derived from the wallet's sapling FVKs. External scope only.
    ///
    /// This method is computationally expensive.
    #[must_use]
    pub fn is_sapling_address_derived_from_fvks(
        &self,
        address: &sapling_crypto::PaymentAddress,
    ) -> Option<(zip32::AccountId, DiversifierIndex)> {
        for (account_id, unified_key) in &self.keyring.unified_key_store {
            if let Some((diversifier_index, _)) =
                sapling_crypto::zip32::DiversifiableFullViewingKey::try_from(unified_key)
                    .ok()
                    .and_then(|fvk| fvk.decrypt_diversifier(address))
            {
                return Some((*account_id, diversifier_index));
            }
        }

        None
    }

    /// Returns the account id, scope and diversifier index if the given `address` is derived from the wallet's orchard FVKs.
    ///
    /// This method is computationally expensive.
    #[must_use]
    pub fn is_orchard_address_derived_from_fvks(
        &self,
        address: &orchard::Address,
    ) -> Option<(zip32::AccountId, zip32::Scope, DiversifierIndex)> {
        for (account_id, unified_key) in &self.keyring.unified_key_store {
            let Ok(fvk) = orchard::keys::FullViewingKey::try_from(unified_key) else {
                continue;
            };
            for scope in [zip32::Scope::External, zip32::Scope::Internal] {
                if let Some(diversifier_index) = fvk.to_ivk(scope).diversifier_index(address) {
                    return Some((*account_id, scope, diversifier_index));
                }
            }
        }

        None
    }

    /// Returns the unified address and id if `address` matches an sapling receiver in the wallet's unified address list.
    #[must_use]
    pub fn is_sapling_address_in_unified_addresses(
        &self,
        address: &sapling_crypto::PaymentAddress,
    ) -> Option<(UnifiedAddressId, UnifiedAddress)> {
        self.keyring
            .unified_addresses
            .iter()
            .find(|(_, unified_address)| unified_address.address().sapling() == Some(address))
            .map(|(id, unified_address)| (*id, unified_address.address().clone()))
    }

    /// Returns the unified address and id if `address` matches an orchard receiver in the wallet's unified address list.
    #[must_use]
    pub fn is_orchard_address_in_unified_addresses(
        &self,
        address: &orchard::Address,
    ) -> Option<(UnifiedAddressId, UnifiedAddress)> {
        self.keyring
            .unified_addresses
            .iter()
            .find(|(_, unified_address)| unified_address.address().orchard() == Some(address))
            .map(|(id, unified_address)| (*id, unified_address.address().clone()))
    }
}

#[cfg(any(test, feature = "testutils"))]
mod test {
    use zcash_protocol::PoolType;

    use crate::wallet::LightWallet;

    use super::unified::UnifiedAddressId;

    impl LightWallet {
        /// Returns an encoded address for a given `pool`.
        ///
        /// Ekdromos test framework generates a second UA with a sapling only receiver for use when `pool` is set to sapling.
        // TODO: add asserts to verify UA receivers
        #[must_use]
        pub fn get_address(&self, pool: PoolType) -> String {
            match pool {
                PoolType::ORCHARD | PoolType::IRONWOOD => self
                    .keyring
                    .unified_addresses
                    .get(&UnifiedAddressId {
                        address_index: 0,
                        account_id: zip32::AccountId::ZERO,
                    })
                    .unwrap()
                    .address()
                    .encode(&self.chain_type),
                // The second UA sits at the first index after 0 that has a sapling address.
                PoolType::SAPLING => self
                    .keyring
                    .unified_addresses
                    .iter()
                    .find(|(address_id, _)| {
                        address_id.account_id == zip32::AccountId::ZERO
                            && address_id.address_index > 0
                    })
                    .unwrap()
                    .1
                    .address()
                    .encode(&self.chain_type),
                PoolType::Transparent => self
                    .keyring
                    .transparent_addresses
                    .values()
                    .next()
                    .unwrap()
                    .clone(),
            }
        }
    }
}
