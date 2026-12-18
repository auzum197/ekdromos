//! Wallet key material: the unified key store, the ids that name addresses derived from it,
//! and the transparent scope shared with the sync engine.

use std::{
    fmt,
    io::{self, Read, Write},
};

use bip0039::Mnemonic;
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

pub use zcash_address::unified::Revision;
use zcash_address::unified::{Container as _, Encoding as _, Fvk, Ufvk};
use zcash_encoding::CompactSize;
use zcash_keys::address::UnifiedAddress;
use zcash_keys::encoding::UnifiedEncodingError;
use zcash_keys::keys::{
    AddressGenerationError, DerivationError, Era, ReceiverRequirement, UnifiedAddressRequest,
    UnifiedFullViewingKey, UnifiedSpendingKey,
};
use zcash_protocol::consensus::{NetworkConstants, Parameters};
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope};
use zip32::{AccountId, DiversifierIndex};

use crate::chain::ChainType;
use crate::serialization::{ReadableWriteable, invalid_data};
use crate::wallet::KeyIdInterface;

/// Wallet-file tag for a key store without keys.
pub const KEY_TYPE_EMPTY: u8 = 0;
/// Wallet-file tag for a view-only key store.
pub const KEY_TYPE_VIEW: u8 = 1;
/// Wallet-file tag for a spending key store.
pub const KEY_TYPE_SPEND: u8 = 2;

/// Identifies a keyring: the keys that entered a wallet together.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyringId(u32);

impl KeyringId {
    /// The keyring that the wallet was created with.
    pub const FIRST: Self = Self(0);

    /// The ID after this one, or `None` after the last.
    #[must_use]
    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }

    /// The account `account_id` of this keyring.
    #[must_use]
    pub fn account(self, account_id: AccountId) -> KeyringAccountId {
        KeyringAccountId {
            keyring_id: self,
            account_id,
        }
    }

    /// The account of a keyring with one account.
    #[must_use]
    pub fn first_account(self) -> KeyringAccountId {
        self.account(AccountId::ZERO)
    }
}

impl From<u32> for KeyringId {
    fn from(index: u32) -> Self {
        Self(index)
    }
}

impl From<KeyringId> for u32 {
    fn from(keyring_id: KeyringId) -> Self {
        keyring_id.0
    }
}

impl fmt::Display for KeyringId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Identifies an account in a wallet. Two keyrings can have the same ZIP 32 account.
///
/// A bare [`AccountId`] converts to the account of [`KeyringId::FIRST`].
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyringAccountId {
    /// The keyring that has the account.
    pub keyring_id: KeyringId,
    /// The ZIP 32 account in the keyring.
    pub account_id: AccountId,
}

impl KeyringAccountId {
    /// ZIP 32 accounts are below 2^31, so this bit marks an account that a keyring ID follows.
    /// Files without it, from before keyrings, have only accounts of the first keyring.
    const KEYRING_FLAG: u32 = 1 << 31;

    /// Unversioned: the account, then the keyring if it is not the first.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let tagged = reader.read_u32::<LittleEndian>()?;
        let account_id = AccountId::try_from(tagged & !Self::KEYRING_FLAG)
            .map_err(|e| invalid_data(format!("failed to read account id. {e}")))?;
        let keyring_id = if tagged & Self::KEYRING_FLAG == 0 {
            KeyringId::FIRST
        } else {
            match reader.read_u32::<LittleEndian>()? {
                0 => return Err(invalid_data("the first keyring has a keyring flag")),
                index => KeyringId(index),
            }
        };
        Ok(keyring_id.account(account_id))
    }

    /// Serialize into `writer`
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        let account = u32::from(self.account_id);
        if self.keyring_id == KeyringId::FIRST {
            return writer.write_u32::<LittleEndian>(account);
        }
        writer.write_u32::<LittleEndian>(account | Self::KEYRING_FLAG)?;
        writer.write_u32::<LittleEndian>(self.keyring_id.0)
    }
}

impl From<AccountId> for KeyringAccountId {
    fn from(account_id: AccountId) -> Self {
        KeyringId::FIRST.account(account_id)
    }
}

/// The ZIP 32 account, with the keyring before it if it is not the first: `0` or `1/0`.
impl fmt::Display for KeyringAccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.keyring_id != KeyringId::FIRST {
            write!(f, "{}/", self.keyring_id)?;
        }
        u32::from(self.account_id).fmt(f)
    }
}

/// Unique ID for unified addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnifiedAddressId {
    /// Account the address was derived for.
    pub account_id: KeyringAccountId,
    /// Index of the address within the account.
    pub address_index: u32,
}

impl UnifiedAddressId {
    /// Unversioned: the account id followed by the address index.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let account_id = KeyringAccountId::read(&mut reader)?;
        let address_index = reader.read_u32::<LittleEndian>()?;
        Ok(Self {
            account_id,
            address_index,
        })
    }

    /// Serialize into `writer`
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.account_id.write(&mut writer)?;
        writer.write_u32::<LittleEndian>(self.address_index)
    }
}

/// In-memory store for wallet spending or viewing keys
#[derive(Debug)]
pub enum UnifiedKeyStore {
    /// Wallet with spend capability
    Spend(Box<UnifiedSpendingKey>),
    /// Wallet with view capability
    View(Box<UnifiedFullViewingKey>),
    /// Wallet with no keys
    Empty,
}

impl UnifiedKeyStore {
    /// Create a unified key store from raw entropy (64-byte seed).
    pub fn new_from_seed(
        chain_type: ChainType,
        seed: &[u8; 64],
        account_index: zip32::AccountId,
    ) -> Result<Self, KeyError> {
        let usk = UnifiedSpendingKey::from_seed(&chain_type, seed, account_index)
            .map_err(KeyError::KeyDerivationError)?;

        Ok(UnifiedKeyStore::Spend(Box::new(usk)))
    }

    /// Create a unified key store from a mnemonic.
    ///
    /// Refer to BIP-0039 for details on seed generation from mnemonic phrases.
    pub fn new_from_mnemonic(
        chain_type: ChainType,
        mnemonic: &Mnemonic,
        account_index: zip32::AccountId,
    ) -> Result<Self, KeyError> {
        let seed = mnemonic.to_seed("");
        Self::new_from_seed(chain_type, &seed, account_index)
    }

    /// Create a unified key store from unified spending key bytes.
    pub fn new_from_usk(usk: &[u8]) -> Result<Self, KeyError> {
        let usk = UnifiedSpendingKey::from_bytes(Era::Orchard, usk)
            .map_err(|_| KeyError::KeyDecodingError)?;

        Ok(UnifiedKeyStore::Spend(Box::new(usk)))
    }

    /// Create a unified key store from unified full viewing key encoded string.
    pub fn new_from_ufvk(chain_type: ChainType, ufvk_encoded: String) -> Result<Self, KeyError> {
        if ufvk_encoded.starts_with(chain_type.hrp_sapling_extended_full_viewing_key()) {
            return Err(KeyError::InvalidFormat);
        }
        let (network_type, _, ufvk) =
            Ufvk::decode(&ufvk_encoded).map_err(|_| KeyError::KeyDecodingError)?;
        if network_type != chain_type.network_type() {
            return Err(KeyError::NetworkMismatch);
        }
        let ufvk = UnifiedFullViewingKey::parse(&ufvk).map_err(|_| KeyError::KeyDecodingError)?;

        Ok(UnifiedKeyStore::View(Box::new(ufvk)))
    }

    /// Returns true if [`UnifiedKeyStore`] is of `Spend` variant
    #[must_use]
    pub fn is_spending_key(&self) -> bool {
        matches!(self, UnifiedKeyStore::Spend(_))
    }

    /// Returns true if [`UnifiedKeyStore`] is of `Empty` variant
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, UnifiedKeyStore::Empty)
    }

    /// Returns the default receivers for unified address generation depending on the wallet's capability.
    /// Returns `None` if the wallet does not have viewing capabilities of at least 1 shielded pool.
    #[must_use]
    pub fn default_receivers(&self) -> Option<ReceiverSelection> {
        match self {
            UnifiedKeyStore::Spend(_) => Some(ReceiverSelection::orchard_only()),
            UnifiedKeyStore::View(ufvk) => {
                if ufvk.orchard().is_some() {
                    Some(ReceiverSelection::orchard_only())
                } else if ufvk.sapling().is_some() {
                    Some(ReceiverSelection::sapling_only())
                } else {
                    None
                }
            }
            UnifiedKeyStore::Empty => None,
        }
    }

    /// Generates a unified address for the given `unified_address_index` and `receivers`.
    ///
    /// Every receiver is derived at the diversifier index `unified_address_index`.
    pub fn generate_unified_address(
        &self,
        unified_address_index: u32,
        receivers: ReceiverSelection,
    ) -> Result<UnifiedAddress, KeyError> {
        let unified_address = UnifiedFullViewingKey::try_from(self)?.address(
            DiversifierIndex::from(unified_address_index),
            receivers.try_into()?,
        )?;

        Ok(unified_address)
    }

    /// Returns the unified address with `receivers` at the lowest index, starting at `from`, that every receiver
    /// can be derived at.
    ///
    /// Roughly half of all diversifier indexes have no sapling address. Those indexes are skipped when a sapling
    /// receiver is selected.
    pub fn find_unified_address(
        &self,
        from: u32,
        receivers: ReceiverSelection,
    ) -> Result<(u32, UnifiedAddress), KeyError> {
        let (unified_address, diversifier_index) = UnifiedFullViewingKey::try_from(self)?
            .find_address(DiversifierIndex::from(from), receivers.try_into()?)?;
        let unified_address_index = u32::try_from(diversifier_index)
            .map_err(|_| AddressGenerationError::DiversifierSpaceExhausted)?;

        Ok((unified_address_index, unified_address))
    }

    /// Generates a transparent address for the given `address_index` and `scope`.
    pub fn generate_transparent_address(
        &self,
        address_index: NonHardenedChildIndex,
        scope: TransparentScope,
    ) -> Result<TransparentAddress, KeyError> {
        let account_pubkey = UnifiedFullViewingKey::try_from(self)?
            .transparent()
            .ok_or(KeyError::NoViewCapability)?
            .clone();

        let transparent_address = match scope {
            TransparentScope::External => account_pubkey
                .derive_external_ivk()?
                .derive_address(address_index)?,
            TransparentScope::Internal => account_pubkey
                .derive_internal_ivk()?
                .derive_address(address_index)?,
            TransparentScope::Refund => account_pubkey
                .derive_ephemeral_ivk()?
                .derive_ephemeral_address(address_index)?,
        };

        Ok(transparent_address)
    }
}

impl ReadableWriteable<ChainType, ChainType> for UnifiedKeyStore {
    const VERSION: u8 = 0;

    fn read<R: Read>(mut reader: R, input: ChainType) -> io::Result<Self> {
        let _version = Self::get_version(&mut reader)?;
        let key_type = reader.read_u8()?;
        Ok(match key_type {
            KEY_TYPE_SPEND => UnifiedKeyStore::Spend(Box::new(read_usk(reader)?)),
            KEY_TYPE_VIEW => {
                UnifiedKeyStore::View(Box::new(UnifiedFullViewingKey::read(reader, input)?))
            }
            KEY_TYPE_EMPTY => UnifiedKeyStore::Empty,
            x => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unknown key type: {x}"),
                ));
            }
        })
    }

    fn write<W: Write>(&self, mut writer: W, input: ChainType) -> io::Result<()> {
        writer.write_u8(Self::VERSION)?;
        match self {
            UnifiedKeyStore::Spend(usk) => {
                writer.write_u8(KEY_TYPE_SPEND)?;
                write_usk(usk, &mut writer)
            }
            UnifiedKeyStore::View(ufvk) => {
                writer.write_u8(KEY_TYPE_VIEW)?;
                ufvk.write(&mut writer, input)
            }
            UnifiedKeyStore::Empty => writer.write_u8(KEY_TYPE_EMPTY),
        }
    }
}
/// Reads a `CompactSize`-prefixed byte string. `take` grows the buffer only as bytes arrive, so a
/// corrupt length allocates no more than the input actually holds.
fn read_compact_bytes<R: Read>(mut reader: R, name: &str) -> io::Result<Vec<u8>> {
    let len = CompactSize::read(&mut reader)?;
    let mut bytes = Vec::new();
    reader.take(len).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{name} length {len} runs past the end of the input"),
        ));
    }
    Ok(bytes)
}

/// Unified encoding typecode of a Sapling item.
const SAPLING_TYPECODE: u64 = 2;
/// Where `ask` sits in a Sapling extended spending key: after the depth, parent key tag, child
/// index and chain code.
const SAPLING_ASK: std::ops::Range<usize> = 41..73;

/// sapling-crypto parses `ask` through `CtOption::and_then`, which runs its closure even for a
/// non-canonical scalar, and that closure panics on one. So the Sapling item of the key is found
/// and its `ask` checked before `UnifiedSpendingKey::from_bytes` sees it. Anything else malformed
/// is left for `from_bytes` to reject.
fn check_sapling_ask(usk: &[u8]) -> io::Result<()> {
    let mut items = usk.get(4..).unwrap_or_default();
    loop {
        let (Ok(typecode), Ok(len)) = (
            CompactSize::read(&mut items),
            CompactSize::read_t::<_, usize>(&mut items),
        ) else {
            return Ok(());
        };
        let Some((item, rest)) = items.split_at_checked(len) else {
            return Ok(());
        };
        if typecode == SAPLING_TYPECODE {
            let ask = item
                .get(SAPLING_ASK)
                .and_then(|ask| <[u8; 32]>::try_from(ask).ok());
            return match ask {
                Some(ask)
                    if ask == [0; 32] || bool::from(jubjub::Fr::from_bytes(&ask).is_none()) =>
                {
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "sapling spend authorizing key is zero or not a canonical scalar",
                    ))
                }
                _ => Ok(()),
            };
        }
        items = rest;
    }
}

/// sapling-crypto parses `ak` through `CtOption::and_then`, which runs its closure even for bytes
/// that are not a curve point, and that closure panics on them. So the Sapling item of the key is
/// found and its `ak` checked before `UnifiedFullViewingKey::decode` sees it. Anything else
/// malformed is left for `decode` to reject.
fn check_sapling_ak(ufvk_encoded: &str) -> io::Result<()> {
    let Ok((_, _, ufvk)) = Ufvk::decode(ufvk_encoded) else {
        return Ok(());
    };
    let not_a_point = ufvk.items().iter().any(|item| match item {
        Fvk::Sapling(fvk) => <[u8; 32]>::try_from(&fvk[..32])
            .is_ok_and(|ak| bool::from(jubjub::AffinePoint::from_bytes(ak).is_none())),
        _ => false,
    });
    if not_a_point {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sapling spend validating key is not a curve point",
        ))
    } else {
        Ok(())
    }
}

fn read_usk<R: Read>(reader: R) -> io::Result<UnifiedSpendingKey> {
    let usk = read_compact_bytes(reader, "unified spending key")?;
    check_sapling_ask(&usk)?;

    UnifiedSpendingKey::from_bytes(Era::Orchard, &usk)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "USK bytes are invalid"))
}

fn write_usk<W: Write>(usk: &UnifiedSpendingKey, mut writer: W) -> io::Result<()> {
    let usk_bytes = usk.to_bytes(Era::Orchard);
    CompactSize::write(&mut writer, usk_bytes.len())?;
    writer.write_all(&usk_bytes)
}

impl ReadableWriteable<ChainType, ChainType> for UnifiedFullViewingKey {
    const VERSION: u8 = 0;

    fn read<R: Read>(reader: R, input: ChainType) -> io::Result<Self> {
        let ufvk = read_compact_bytes(reader, "unified full viewing key")?;
        let ufvk_encoded = std::str::from_utf8(&ufvk)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        check_sapling_ak(ufvk_encoded)?;

        UnifiedFullViewingKey::decode(&input, ufvk_encoded).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("UFVK decoding error: {e}"),
            )
        })
    }

    fn write<W: Write>(&self, mut writer: W, input: ChainType) -> io::Result<()> {
        let ufvk_bytes = self
            .encode(&input)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
            .into_bytes();
        CompactSize::write(&mut writer, ufvk_bytes.len())?;
        writer.write_all(&ufvk_bytes)?;
        Ok(())
    }
}

impl TryFrom<&UnifiedKeyStore> for UnifiedSpendingKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        match unified_key_store {
            UnifiedKeyStore::Spend(usk) => Ok(*usk.clone()),
            _ => Err(KeyError::NoSpendCapability),
        }
    }
}
impl TryFrom<&UnifiedKeyStore> for orchard::keys::SpendingKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        let usk = UnifiedSpendingKey::try_from(unified_key_store)?;
        Ok(*usk.orchard())
    }
}
impl TryFrom<&UnifiedKeyStore> for sapling_crypto::zip32::ExtendedSpendingKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        let usk = UnifiedSpendingKey::try_from(unified_key_store)?;
        Ok(usk.sapling().clone())
    }
}
impl TryFrom<&UnifiedKeyStore> for zcash_transparent::keys::AccountPrivKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        let usk = UnifiedSpendingKey::try_from(unified_key_store)?;
        Ok(usk.transparent().clone())
    }
}

impl TryFrom<&UnifiedKeyStore> for UnifiedFullViewingKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        match unified_key_store {
            UnifiedKeyStore::Spend(usk) => Ok(usk.to_unified_full_viewing_key()),
            UnifiedKeyStore::View(ufvk) => Ok(*ufvk.clone()),
            UnifiedKeyStore::Empty => Err(KeyError::NoViewCapability),
        }
    }
}
impl TryFrom<&UnifiedKeyStore> for orchard::keys::FullViewingKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        let ufvk = UnifiedFullViewingKey::try_from(unified_key_store)?;
        ufvk.orchard().ok_or(KeyError::NoViewCapability).cloned()
    }
}
impl TryFrom<&UnifiedKeyStore> for sapling_crypto::zip32::DiversifiableFullViewingKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        let ufvk = UnifiedFullViewingKey::try_from(unified_key_store)?;
        ufvk.sapling().ok_or(KeyError::NoViewCapability).cloned()
    }
}
impl TryFrom<&UnifiedKeyStore> for zcash_transparent::keys::AccountPubKey {
    type Error = KeyError;
    fn try_from(unified_key_store: &UnifiedKeyStore) -> Result<Self, Self::Error> {
        let ufvk = UnifiedFullViewingKey::try_from(unified_key_store)?;
        ufvk.transparent()
            .ok_or(KeyError::NoViewCapability)
            .cloned()
    }
}

/// Selects the receivers for the creation of a new unified address.
#[derive(Debug, Clone, Copy, PartialEq, Default, serde::Deserialize, serde::Serialize)]
pub struct ReceiverSelection {
    /// Orchard
    pub orchard: bool,
    /// Sapling
    pub sapling: bool,
}

impl ReceiverSelection {
    /// All shielded receivers.
    #[must_use]
    pub fn all_shielded() -> Self {
        Self {
            orchard: true,
            sapling: true,
        }
    }

    /// Only orchard receiver.
    #[must_use]
    pub fn orchard_only() -> Self {
        Self {
            orchard: true,
            sapling: false,
        }
    }

    /// Only sapling receiver.
    #[must_use]
    pub fn sapling_only() -> Self {
        Self {
            orchard: false,
            sapling: true,
        }
    }
}

impl TryFrom<ReceiverSelection> for UnifiedAddressRequest {
    type Error = KeyError;
    fn try_from(receivers: ReceiverSelection) -> Result<Self, Self::Error> {
        let requirement = |selected| {
            if selected {
                ReceiverRequirement::Require
            } else {
                ReceiverRequirement::Omit
            }
        };

        UnifiedAddressRequest::custom(
            requirement(receivers.orchard),
            requirement(receivers.sapling),
            ReceiverRequirement::Omit,
        )
        .map_err(|_| KeyError::UnifiedAddressError)
    }
}

impl ReadableWriteable for ReceiverSelection {
    const VERSION: u8 = 2;

    fn read<R: Read>(mut reader: R, _input: ()) -> io::Result<Self> {
        let version = Self::get_version(&mut reader)?;
        if version < Self::VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("receiver selection version {version} is no longer readable"),
            ));
        }
        let receivers = reader.read_u8()?;
        if receivers & !0b11 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown receiver selection bits {receivers:#b}"),
            ));
        }
        Ok(Self {
            orchard: receivers & 0b1 != 0,
            sapling: receivers & 0b10 != 0,
        })
    }

    fn write<W: Write>(&self, mut writer: W, _input: ()) -> io::Result<()> {
        writer.write_u8(Self::VERSION)?;
        let mut receivers = 0;
        if self.orchard {
            receivers |= 0b1;
        }
        if self.sapling {
            receivers |= 0b10;
        }
        writer.write_u8(receivers)?;
        Ok(())
    }
}

/// What a wallet file keeps of a unified address. The address itself is derived again on load.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UnifiedAddressSpec {
    /// The receivers of the address.
    pub receivers: ReceiverSelection,
    /// The revision of ZIP 316 that the address was generated at.
    pub revision: Revision,
}

impl UnifiedAddressSpec {
    /// Reads the receivers, then the revision number as one byte.
    pub fn read<R: Read>(mut reader: R) -> io::Result<Self> {
        let receivers = ReceiverSelection::read(&mut reader, ())?;
        let revision = match reader.read_u8()? {
            0 => Revision::R0,
            2 => Revision::R2,
            number => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown unified address revision {number}"),
                ));
            }
        };
        Ok(Self {
            receivers,
            revision,
        })
    }

    /// The inverse of [`Self::read`].
    pub fn write<W: Write>(&self, mut writer: W) -> io::Result<()> {
        self.receivers.write(&mut writer, ())?;
        writer.write_u8(match self.revision {
            Revision::R0 => 0,
            Revision::R2 => 2,
        })
    }
}

#[test]
fn unified_address_spec_keeps_its_revision() {
    for revision in [Revision::R0, Revision::R2] {
        let spec = UnifiedAddressSpec {
            receivers: ReceiverSelection::all_shielded(),
            revision,
        };
        let mut written = Vec::new();
        spec.write(&mut written).unwrap();
        assert_eq!(UnifiedAddressSpec::read(written.as_slice()).unwrap(), spec);
    }
    // ZIP 316 withdrew Revision 1.
    assert!(UnifiedAddressSpec::read([2, 0b11, 1].as_slice()).is_err());
}

#[test]
fn read_write_receiver_selections() {
    for (i, receivers_selected) in (0..4)
        .map(|n| ReceiverSelection::read([2, n].as_slice(), ()).unwrap())
        .enumerate()
    {
        let mut receivers_selected_bytes = [0; 2];
        receivers_selected
            .write(receivers_selected_bytes.as_mut_slice(), ())
            .unwrap();
        assert_eq!(i as u8, receivers_selected_bytes[1]);
    }
}

#[test]
fn receiver_selection_rejects_unknown_bits_and_old_versions() {
    assert!(ReceiverSelection::read([2, 0b100].as_slice(), ()).is_err());
    assert!(ReceiverSelection::read([1, 0b01].as_slice(), ()).is_err());
}

#[test]
fn key_store_length_past_the_input_is_an_error_not_an_allocation() {
    let huge_length = [254, 0, 0, 0, 2];
    for key_type in [KEY_TYPE_SPEND, KEY_TYPE_VIEW] {
        let bytes = [&[0, key_type][..], &huge_length, b"short"].concat();
        assert!(UnifiedKeyStore::read(bytes.as_slice(), ChainType::Mainnet).is_err());
    }
}

#[cfg(test)]
fn test_usk() -> UnifiedSpendingKey {
    UnifiedSpendingKey::from_seed(&ChainType::Mainnet, &[7; 32], AccountId::ZERO).unwrap()
}

#[cfg(test)]
fn key_store_bytes(key_type: u8, key: &[u8]) -> Vec<u8> {
    let mut out = vec![0, key_type];
    CompactSize::write(&mut out, key.len()).unwrap();
    out.extend_from_slice(key);
    out
}

#[test]
fn spending_key_store_round_trips() {
    let bytes = key_store_bytes(KEY_TYPE_SPEND, &test_usk().to_bytes(Era::Orchard));
    let read = UnifiedKeyStore::read(bytes.as_slice(), ChainType::Mainnet).unwrap();
    let mut written = Vec::new();
    read.write(&mut written, ChainType::Mainnet).unwrap();
    assert_eq!(written, bytes);
}

#[test]
fn malformed_sapling_ask_is_an_error_not_a_panic() {
    let usk = test_usk();
    let valid = usk.to_bytes(Era::Orchard);
    let sapling = usk.sapling().to_bytes();
    let sapling_at = valid
        .windows(sapling.len())
        .position(|window| window == sapling)
        .unwrap();
    let ask_at = sapling_at + SAPLING_ASK.start;
    for ask in [[0xff; 32], [0; 32]] {
        let mut malformed = valid.clone();
        malformed[ask_at..ask_at + 32].copy_from_slice(&ask);
        let bytes = key_store_bytes(KEY_TYPE_SPEND, &malformed);
        assert!(UnifiedKeyStore::read(bytes.as_slice(), ChainType::Mainnet).is_err());
    }
}

#[test]
fn sapling_ak_off_the_curve_is_an_error_not_a_panic() {
    let valid = test_usk()
        .to_unified_full_viewing_key()
        .encode(&ChainType::Mainnet)
        .unwrap();
    let bytes = key_store_bytes(KEY_TYPE_VIEW, valid.as_bytes());
    assert!(UnifiedKeyStore::read(bytes.as_slice(), ChainType::Mainnet).is_ok());

    let (network, revision, ufvk) = Ufvk::decode(&valid).unwrap();
    let items = ufvk
        .items()
        .into_iter()
        .map(|item| match item {
            Fvk::Sapling(mut fvk) => {
                fvk[..32].copy_from_slice(&[0xff; 32]);
                Fvk::Sapling(fvk)
            }
            other => other,
        })
        .map(zcash_address::unified::Uitem::Data)
        .collect();
    let malformed = Ufvk::try_from_items(revision, items)
        .unwrap()
        .encode(&network);
    let bytes = key_store_bytes(KEY_TYPE_VIEW, malformed.as_bytes());
    assert!(UnifiedKeyStore::read(bytes.as_slice(), ChainType::Mainnet).is_err());
}

#[test]
fn revisions_encode_the_same_address() {
    let key_store = UnifiedKeyStore::Spend(Box::new(test_usk()));
    for receivers in [
        ReceiverSelection::orchard_only(),
        ReceiverSelection::sapling_only(),
    ] {
        let (_, address) = key_store.find_unified_address(0, receivers).unwrap();
        assert_eq!(
            default_encoding(&ChainType::Mainnet, &address),
            encode_unified_address(&ChainType::Mainnet, &address, Revision::R2).unwrap()
        );
        for (chain_type, revision, prefix) in [
            (ChainType::Mainnet, Revision::R0, "u1"),
            (ChainType::Mainnet, Revision::R2, "zu1"),
            (ChainType::Testnet, Revision::R0, "utest1"),
            (ChainType::Testnet, Revision::R2, "zutest1"),
        ] {
            let encoded = encode_unified_address(&chain_type, &address, revision).unwrap();
            assert!(encoded.starts_with(prefix), "{encoded}");
            assert_eq!(
                decode_unified_address(&chain_type, &encoded).unwrap(),
                address
            );
        }
    }
}

#[test]
fn transparent_receiver_gives_the_tu_prefix() {
    let key_store = UnifiedKeyStore::Spend(Box::new(test_usk()));
    let (_, shielded) = key_store
        .find_unified_address(0, ReceiverSelection::orchard_only())
        .unwrap();
    let transparent = Some(TransparentAddress::PublicKeyHash([1; 20]));
    let encode = |address: &UnifiedAddress, revision| {
        encode_unified_address(&ChainType::Mainnet, address, revision)
    };

    let mixed =
        UnifiedAddress::from_receivers(shielded.orchard().copied(), None, transparent, None, None)
            .unwrap();
    for (revision, prefix) in [(Revision::R0, "u1"), (Revision::R2, "tu1")] {
        let encoded = encode(&mixed, revision).unwrap();
        assert!(encoded.starts_with(prefix), "{encoded}");
        assert_eq!(
            decode_unified_address(&ChainType::Mainnet, &encoded).unwrap(),
            mixed
        );
    }

    let transparent_only =
        UnifiedAddress::from_receivers(None, None, transparent, None, None).unwrap();
    assert!(encode(&transparent_only, Revision::R0).is_err());
    let encoded = encode(&transparent_only, Revision::R2).unwrap();
    assert!(encoded.starts_with("tu1"), "{encoded}");
    assert_eq!(
        decode_unified_address(&ChainType::Mainnet, &encoded).unwrap(),
        transparent_only
    );
}

#[test]
fn post_quantum_address_needs_revision_2() {
    let address = crate::pq::PqReceiver {
        parameters: zcash_transparent::pq::ParameterSet::Bonsai,
        commitment: [1; 32],
    }
    .address();
    assert!(encode_unified_address(&ChainType::Mainnet, &address, Revision::R0).is_err());
    let encoded = default_encoding(&ChainType::Mainnet, &address);
    assert!(encoded.starts_with("tu1"), "{encoded}");
}

/// Child index for the `change` path level in the BIP44 hierarchy (a.k.a. scope/chain).
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransparentScope {
    /// External scope
    External,
    /// Internal scope (a.k.a. change)
    Internal,
    /// Refund scope (a.k.a. ephemeral)
    Refund,
}

impl std::fmt::Display for TransparentScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                TransparentScope::External => "external",
                TransparentScope::Internal => "internal",
                TransparentScope::Refund => "refund",
            }
        )
    }
}

impl From<TransparentScope> for TransparentKeyScope {
    fn from(value: TransparentScope) -> Self {
        match value {
            TransparentScope::External => TransparentKeyScope::EXTERNAL,
            TransparentScope::Internal => TransparentKeyScope::INTERNAL,
            TransparentScope::Refund => TransparentKeyScope::EPHEMERAL,
        }
    }
}

impl TryFrom<u8> for TransparentScope {
    type Error = std::io::Error;

    fn try_from(value: u8) -> std::io::Result<Self> {
        match value {
            0 => Ok(TransparentScope::External),
            1 => Ok(TransparentScope::Internal),
            2 => Ok(TransparentScope::Refund),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid scope value",
            )),
        }
    }
}

/// Errors associated with key and address derivation
// TODO: make error private as contains external crate types. have public API safe higher level error type i.e. WalletError.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Error associated with standard IO
    #[error("{0}")]
    IoError(#[from] std::io::Error),
    /// Invalid account ID
    #[error("Account ID should be at most 31 bits")]
    InvalidAccountId(#[from] zip32::TryFromIntError),
    /// No keys for the account ID
    #[error("No keys found for the given account id. Try adding the account.")]
    NoAccountKeys,
    /// Key derivation failed
    #[error("Key derivation failed")]
    KeyDerivationError(#[from] DerivationError),
    /// Key decoding failed
    #[error("Key decoding failed")]
    KeyDecodingError,
    /// Key parsing failed
    #[error("Key parsing failed. {0}")]
    KeyParseError(#[from] zcash_address::unified::ParseError),
    /// No spend capability
    #[error("No spend capability")]
    NoSpendCapability,
    /// No view capability
    #[error("No view capability")]
    NoViewCapability,
    /// Invalid non-hardened child indexes
    #[error("Outside range of non-hardened child indexes")]
    InvalidNonHardenedChildIndex,
    /// Network mismatch
    #[error("Decoded unified full viewing key does not match current network")]
    NetworkMismatch,
    /// Invalid format
    #[error("Viewing keys must be imported in the unified format")]
    InvalidFormat,
    /// Unified address missing shielded receiver
    #[error("Unified address must contain a shielded receiver")]
    UnifiedAddressError,
    /// The Sapling pool takes no new value from NU8 (ZIP 219).
    #[error(
        "A new address has no Sapling receiver from NU8, when the Sapling pool closes to deposits"
    )]
    SaplingClosedToDeposits,
    /// Unified address generation failed.
    #[error("Unified address generation failed. {0}")]
    AddressGenerationError(#[from] AddressGenerationError),
    /// Transparent address generation failed. Latest transparent address has not received funds.
    #[error(
        "Transparent address generation failed. Latest transparent address has not received funds."
    )]
    GapError,
    /// Invalid mnemonic phrase.
    #[error("Invalid mnemonic phrase: {0}")]
    InvalidMnemonicPhrase(#[from] bip0039::Error),
}

impl From<bip32::Error> for KeyError {
    fn from(value: bip32::Error) -> Self {
        Self::KeyDerivationError(DerivationError::Transparent(value))
    }
}

/// Child index for the `address_index` path level in the BIP44 hierarchy.
pub type AddressIndex = u32;

/// Unique ID for shielded keys.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct KeyId {
    /// Account ID
    pub account_id: KeyringAccountId,
    /// Scope
    pub scope: zip32::Scope,
}

impl KeyIdInterface for KeyId {
    fn account_id(&self) -> KeyringAccountId {
        self.account_id
    }
}

impl memuse::DynamicUsage for KeyId {
    fn dynamic_usage(&self) -> usize {
        self.scope.dynamic_usage()
    }

    fn dynamic_usage_bounds(&self) -> (usize, Option<usize>) {
        self.scope.dynamic_usage_bounds()
    }
}

/// The revision of ZIP 316 for an address if the user selected none. It can encode every address.
///
/// A sender without support for Revision 2 cannot read a `zu` or `tu` address. Such a sender needs
/// the address at [`Revision::R0`].
pub const DEFAULT_ADDRESS_REVISION: Revision = Revision::R2;

/// Encodes `address` at `revision` of ZIP 316.
///
/// Revision 0 gives the prefix `u`. Revision 2 gives `zu`, or `tu` if the address has a transparent
/// receiver. The receivers are the same in each revision.
///
/// Fails if Revision 0 cannot hold the address: it has an expiry or a post-quantum receiver, or
/// its only receiver is transparent.
pub fn encode_unified_address(
    consensus_parameters: &impl Parameters,
    address: &UnifiedAddress,
    revision: Revision,
) -> Result<String, UnifiedEncodingError> {
    address.encode_revision(consensus_parameters, revision)
}

/// Encodes `address` at [`DEFAULT_ADDRESS_REVISION`].
pub fn default_encoding(
    consensus_parameters: &impl Parameters,
    address: &UnifiedAddress,
) -> String {
    encode_unified_address(consensus_parameters, address, DEFAULT_ADDRESS_REVISION)
        .expect("Revision 2 can encode every unified address")
}

/// Decode string to unified address.
pub fn decode_unified_address(
    consensus_parameters: &impl Parameters,
    encoded_address: &str,
) -> std::io::Result<UnifiedAddress> {
    if let zcash_keys::address::Address::Unified(unified_address) =
        decode_address(consensus_parameters, encoded_address)?
    {
        Ok(*unified_address)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "failed to decode unified address. incorrect address type.".to_string(),
        ))
    }
}

/// Decode string to [`zcash_keys::address::Address`] enum.
pub fn decode_address(
    consensus_parameters: &impl Parameters,
    encoded_address: &str,
) -> std::io::Result<zcash_keys::address::Address> {
    zcash_address::ZcashAddress::try_from_encoded(encoded_address)
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("failed to decode address. {e}"),
            )
        })?
        .convert_if_network::<zcash_keys::address::Address>(consensus_parameters.network_type())
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("failed to decode address. {e}"),
            )
        })
}

/// Unique ID for transparent addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransparentAddressId {
    account_id: KeyringAccountId,
    scope: TransparentScope,
    address_index: NonHardenedChildIndex,
}

impl TransparentAddressId {
    /// Construct from parts
    #[must_use]
    pub fn new(
        account_id: KeyringAccountId,
        scope: TransparentScope,
        address_index: NonHardenedChildIndex,
    ) -> Self {
        Self {
            account_id,
            scope,
            address_index,
        }
    }

    /// Gets address index
    #[must_use]
    pub fn address_index(&self) -> NonHardenedChildIndex {
        self.address_index
    }

    /// Gets address scope
    #[must_use]
    pub fn scope(&self) -> TransparentScope {
        self.scope
    }
}

impl KeyIdInterface for TransparentAddressId {
    fn account_id(&self) -> KeyringAccountId {
        self.account_id
    }
}

#[cfg(test)]
mod keyring_tests {
    use super::*;

    #[test]
    fn only_an_account_of_a_later_keyring_has_the_flag() {
        let account_id = AccountId::try_from(5).unwrap();
        let later = KeyringId::from(3).account(account_id);
        for (id, bytes, name) in [
            (account_id.into(), "05000000", "5"),
            (later, "0500008003000000", "3/5"),
        ] {
            let mut written = vec![];
            id.write(&mut written).unwrap();
            assert_eq!(hex::encode(&written), bytes);
            assert_eq!(KeyringAccountId::read(&written[..]).unwrap(), id);
            assert_eq!(id.to_string(), name);
        }
        let first_with_flag = hex::decode("0500008000000000").unwrap();
        assert!(KeyringAccountId::read(&first_with_flag[..]).is_err());
    }
}
