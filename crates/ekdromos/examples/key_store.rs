//! Use the library as a key store, without a network: make wallets from a seed, a viewing key and
//! addresses, store them encrypted, and read them back.
//!
//! ```sh
//! cargo run -p ekdromos --example key_store
//! ```

use std::num::NonZeroU32;

use ekdromos::config::ChainType;
use ekdromos::wallet::LightWallet;
use ekdromos::wallet::encryption::EncryptionConfig;
use ekdromos::wallet::light_wallet::{deserialize_wallets, serialize_wallets};
use zcash_protocol::consensus::BlockHeight;

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
     abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
     abandon abandon abandon art";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let chain_type = ChainType::Mainnet;
    let birthday = BlockHeight::from_u32(2_000_000);

    let mut seed = LightWallet::from_mnemonic(chain_type, PHRASE, NonZeroU32::MIN, birthday)?;
    seed.set_name("Savings".into());

    // A viewing key and a transparent address, here those of the seed, are wallets of their own.
    let ufvk = seed.viewing_key(zip32::AccountId::ZERO)?;
    let address = seed.transparent_addresses().next().ok_or("no address")?;
    let mut watched = LightWallet::from_transparent_address(chain_type, address, birthday)?;
    let viewing = LightWallet::from_ufvk(chain_type, ufvk, birthday)?;

    // A seed derives more accounts and addresses. A wallet without keys watches more addresses.
    let second = seed.add_account()?;
    watched.watch_transparent_address(&seed.derive_transparent_address(second, 1)?)?;

    let passphrase = "a strong passphrase".to_string();
    let wallets = [seed, viewing, watched];
    let encryption = EncryptionConfig::new(passphrase.clone());
    let bytes = serialize_wallets(&wallets, Some(encryption))?;

    for wallet in deserialize_wallets(&bytes, chain_type, Some(passphrase))? {
        println!(
            "{:?}: {} accounts, can spend: {}, addresses: {}",
            wallet.name(),
            wallet.accounts().count(),
            wallet.has_spending_keys(),
            wallet.transparent_addresses().collect::<Vec<_>>().join(" ")
        );
    }
    Ok(())
}
