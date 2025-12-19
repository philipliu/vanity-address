use clap::{Parser, ValueEnum};
use vanity_address::{VanityError, VanitySearchOptions, find_vanity_contract_address};

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum Network {
    Public,
    Testnet,
    Futurenet,
}

impl Network {
    fn passphrase(self) -> &'static str {
        match self {
            Network::Public => vanity_address::PUBLIC_NETWORK_PASSPHRASE,
            Network::Testnet => vanity_address::TESTNET_NETWORK_PASSPHRASE,
            Network::Futurenet => vanity_address::FUTURENET_NETWORK_PASSPHRASE,
        }
    }
}

/// Search for Soroban contract IDs with a desired suffix.
#[derive(Debug, Parser)]
#[command(name = "vanity-address", version, about)]
struct Cli {
    /// Deployer account (G...) or contract (C...) address
    deployer: String,
    /// Desired suffix (case-insensitive)
    suffix: String,
    /// Maximum attempts before giving up
    #[arg(short = 'm', long = "max-attempts")]
    max_attempts: Option<u64>,
    /// Network to use (public, testnet, futurenet)
    #[arg(short = 'n', long = "network", value_enum, default_value_t = Network::Testnet)]
    network: Network,
    /// Log progress every N attempts
    #[arg(short = 'l', long = "log-every", default_value_t = 10_000)]
    log_every: u64,
}

fn main() {
    let cli = Cli::parse();

    let options = VanitySearchOptions {
        network_passphrase: cli.network.passphrase().to_string(),
        max_attempts: cli
            .max_attempts
            .unwrap_or_else(|| VanitySearchOptions::default().max_attempts),
        starting_salt: None,
        log_every: Some(cli.log_every),
    };

    match find_vanity_contract_address(&cli.deployer, &cli.suffix, options) {
        Ok(result) => {
            println!(
                "Found {} using salt 0x{} after {} attempts",
                result.contract_id, result.salt_hex, result.attempts
            );
        }
        Err(VanityError::NotFound { suffix, attempts }) => {
            eprintln!("Failed to find suffix \"{suffix}\" after {attempts} attempts");
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
