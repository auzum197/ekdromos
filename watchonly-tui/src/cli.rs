use std::path::PathBuf;

use clap::Parser;

/// Environment variable read for the wallet passphrase in unattended launches.
pub const PASSPHRASE_ENV: &str = "WATCHONLY_TUI_PASSPHRASE";

/// Watch-only terminal wallet for Zcash.
///
/// Opens the wallet file if one exists, otherwise walks through creating one from a unified
/// full viewing key. Pass --ufvk and --birthday to skip the first-run screen.
#[derive(Parser, Debug, Clone)]
#[command(name = "watchonly-tui", version, about)]
pub struct Cli {
    /// Network of the wallet to open: mainnet, testnet, or regtest. Defaults to mainnet. When
    /// creating a wallet the key's prefix decides, and this only has to agree with it.
    #[arg(long, short = 'c', value_parser = ["mainnet", "testnet", "regtest"])]
    pub chain: Option<String>,

    /// Indexer URL. Defaults to the network's default lightwalletd server.
    #[arg(long)]
    pub server: Option<String>,

    /// Directory that holds the wallet file. Defaults to the platform Zcash data directory.
    #[arg(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Wallet file name inside the data directory.
    #[arg(long, default_value = "watchonly-tui.dat", value_name = "NAME")]
    pub wallet_name: String,

    /// Create the wallet from this unified full viewing key. Fails if a wallet file exists.
    #[arg(long, value_name = "UFVK", requires = "birthday")]
    pub ufvk: Option<String>,

    /// Block height the viewing key was created at. Required with --ufvk.
    #[arg(long, value_name = "HEIGHT")]
    pub birthday: Option<u32>,

    /// Argon2id memory cost in MiB when encrypting a new wallet.
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u32).range(1..=256))]
    pub kdf_memory_mib: u32,

    /// Draw QR codes with '#' characters instead of Unicode blocks.
    #[arg(long)]
    pub ascii_qr: bool,

    /// Log file. Defaults to watchonly-tui.log in the data directory. Level comes from RUST_LOG.
    #[arg(long, value_name = "FILE")]
    pub log_file: Option<PathBuf>,

    /// Colour theme for this session, overriding the saved preference.
    #[arg(
        long,
        value_name = "THEME",
        value_parser = clap::builder::PossibleValuesParser::new(crate::theme::ids())
    )]
    pub theme: Option<String>,

    /// Colour depth. `auto` detects truecolor support and falls back to 256 colours.
    #[arg(long, default_value = "auto", value_parser = ["auto", "24bit", "256"])]
    pub color_depth: String,
}
