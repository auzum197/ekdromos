//! Encrypt the wallets of a client at rest with a passphrase, save them, and load them back.
//!
//! Run with:
//!
//! ```sh
//! cargo run -p ekdromos --example encrypted_wallet
//! ```
//!
//! Everything here is offline: the client has no chain source, and its store keeps the encrypted
//! bytes in memory, so no wallet file is written to disk.

use std::num::NonZeroU32;
use std::sync::Arc;

use ekdromos::config::{Birthday, ChainType, WalletConfig};
use ekdromos::lightclient::store::{MemoryStore, WalletStore};
use ekdromos::lightclient::{Encryption, LightClient, Unlock};
use ekdromos::wallet::WalletSettings;
use ekdromos::wallet::encryption::{self, EncryptionConfig};

/// A store that the example can read after the client took it.
#[derive(Clone, Default)]
struct SharedStore(Arc<MemoryStore>);

impl WalletStore for SharedStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.0.load()
    }

    fn write(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.write(bytes)
    }

    fn delete(&self) -> std::io::Result<()> {
        self.0.delete()
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let network = ChainType::Mainnet;
    let store = SharedStore::default();

    // The passphrase is a plain String; callers don't depend on the `secrecy` crate.
    let passphrase = "a strong passphrase".to_string();

    // Argon2id runs once here, and the derived key is cached so each later save only pays for the
    // fast symmetric step. To use less memory on a constrained device, swap `EncryptionConfig::new`
    // for `EncryptionConfig::with_params(passphrase, Argon2Params::with_memory_mib(32))`.
    let client = LightClient::builder(network)
        .create(
            store.clone(),
            WalletConfig::NewSeed {
                no_of_accounts: NonZeroU32::MIN,
                birthday: Birthday::Height(419_200),
                wallet_settings: WalletSettings::default(),
            },
            Encryption::Passphrase(EncryptionConfig::new(passphrase.clone())),
        )
        .await?;
    let seed_phrase = client
        .mnemonic_phrase()
        .ok_or("a fresh wallet should have a seed")?;
    let seed_entropy =
        bip0039::Mnemonic::<bip0039::English>::from_phrase(&seed_phrase)?.into_entropy();
    client.close().await?;

    // The store has an encrypted envelope.
    let encrypted = store.load()?.ok_or("the client saves a new wallet")?;
    assert!(encryption::is_encrypted(&encrypted));
    assert!(
        !bytes_contain(&encrypted, &seed_entropy),
        "the seed must not appear in the encrypted bytes"
    );

    // A wrong passphrase is rejected rather than returning a corrupt wallet.
    let wrong = Unlock::Passphrase("not the passphrase".to_string());
    let refused = LightClient::builder(network).open(store.clone(), wrong);
    assert!(refused.await.is_err());

    // Open the stored bytes with the same passphrase and confirm the seed round-trips.
    let reopened = LightClient::builder(network)
        .open(store, Unlock::Passphrase(passphrase))
        .await?;
    assert_eq!(reopened.mnemonic_phrase(), Some(seed_phrase));
    assert!(reopened.is_encrypted());

    println!(
        "encrypted wallet is {} bytes; seed recovered after reload, wrong passphrase rejected",
        encrypted.len()
    );
    Ok(())
}

/// True if `needle` occurs as a contiguous run within `haystack`.
fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}
