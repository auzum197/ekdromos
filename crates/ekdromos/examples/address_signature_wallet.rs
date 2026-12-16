//! Sign a message for an Orchard address with a wallet, with both authorities, and verify.
//!
//! ```sh
//! cargo run --release -p ekdromos --example address_signature_wallet
//! ```

use std::num::NonZeroU32;

use ekdromos::address_signature::{verify_receive_authority, verify_spend_authority};
use ekdromos::config::{Birthday, ChainType, WalletConfig};
use ekdromos::wallet::{LightWallet, WalletSettings};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let chain_type = ChainType::Mainnet;
    let wallet = LightWallet::new(
        chain_type,
        WalletConfig::NewSeed {
            no_of_accounts: NonZeroU32::MIN,
            birthday: Birthday::Height(419_200),
            wallet_settings: WalletSettings::default(),
        },
        None,
    )?;
    let unified_addresses = wallet.unified_addresses();
    let unified = unified_addresses.values().next().ok_or("no address")?;
    let address = unified.address().orchard().ok_or("no Orchard receiver")?;
    let message = b"I control this address";

    let signer = wallet.address_signer(address)?;

    let spend = signer.sign_spend_authority(message, rand::rng())?;
    verify_spend_authority(chain_type, address, message, &spend)?;
    println!("{spend}");

    let receive = signer.sign_receive_authority(message, rand::rng())?;
    verify_receive_authority(chain_type, address, message, &receive)?;
    println!("{receive}");

    Ok(())
}
