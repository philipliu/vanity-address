use std::io::Cursor;

use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use stellar_strkey::{Contract as StrContract, DecodeError as StrkeyDecodeError, Strkey, ed25519};
use stellar_xdr::curr::{
    AccountId, ContractId, ContractIdPreimage, ContractIdPreimageFromAddress, Hash, HashIdPreimage,
    HashIdPreimageContractId, Limited, Limits, PublicKey, ScAddress, Uint256, WriteXdr,
};
use thiserror::Error;

pub const PUBLIC_NETWORK_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
pub const TESTNET_NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";
pub const FUTURENET_NETWORK_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

#[derive(Debug, Error)]
pub enum VanityError {
    #[error("invalid deployer address")]
    InvalidDeployer(#[source] StrkeyDecodeError),
    #[error("deployer must be a public key or contract address")]
    UnsupportedDeployerType,
    #[error("salt must be 32 bytes, got {0}")]
    InvalidSaltLength(usize),
    #[error("max attempts must be greater than zero")]
    InvalidMaxAttempts,
    #[error("failed to find suffix \"{suffix}\" after {attempts} attempts")]
    NotFound { suffix: String, attempts: u64 },
    #[error("xdr serialization failed: {0}")]
    Xdr(#[from] stellar_xdr::curr::Error),
}

#[derive(Clone, Debug)]
pub struct VanitySearchOptions {
    pub network_passphrase: String,
    pub max_attempts: u64,
    pub starting_salt: Option<[u8; 32]>,
    pub log_every: Option<u64>,
}

impl Default for VanitySearchOptions {
    fn default() -> Self {
        Self {
            network_passphrase: default_network_passphrase(),
            max_attempts: 1_000_000,
            starting_salt: None,
            log_every: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VanitySearchResult {
    pub contract_id: String,
    pub salt_hex: String,
    pub attempts: u64,
}

pub fn default_network_passphrase() -> String {
    match std::env::var("NETWORK") {
        Ok(value) => match value.as_str() {
            "PUBLIC" => PUBLIC_NETWORK_PASSPHRASE.to_string(),
            "FUTURENET" => FUTURENET_NETWORK_PASSPHRASE.to_string(),
            "TESTNET" => TESTNET_NETWORK_PASSPHRASE.to_string(),
            _ => TESTNET_NETWORK_PASSPHRASE.to_string(),
        },
        Err(_) => TESTNET_NETWORK_PASSPHRASE.to_string(),
    }
}

pub fn derive_contract_address(
    deployer: &str,
    salt: &[u8],
    network_passphrase: &str,
) -> Result<String, VanityError> {
    if salt.len() != 32 {
        return Err(VanityError::InvalidSaltLength(salt.len()));
    }
    let mut salt_bytes = [0u8; 32];
    salt_bytes.copy_from_slice(salt);

    let sc_address = parse_sc_address(deployer)?;
    let network_id: [u8; 32] = Sha256::digest(network_passphrase.as_bytes()).into();

    let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(network_id),
        contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
            address: sc_address,
            salt: Uint256(salt_bytes),
        }),
    });

    let preimage_bytes = preimage.to_xdr(Limits::none())?;
    let contract_id_hash: [u8; 32] = Sha256::digest(preimage_bytes).into();

    let contract = StrContract(contract_id_hash);
    Ok(Strkey::Contract(contract).to_string())
}

pub fn find_vanity_contract_address(
    deployer: &str,
    suffix: &str,
    options: VanitySearchOptions,
) -> Result<VanitySearchResult, VanityError> {
    if options.max_attempts == 0 {
        return Err(VanityError::InvalidMaxAttempts);
    }

    let suffix_upper = suffix.to_ascii_uppercase();
    let sc_address = parse_sc_address(deployer)?;
    let network_id: [u8; 32] = Sha256::digest(options.network_passphrase.as_bytes()).into();
    let mut preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
        network_id: Hash(network_id),
        contract_id_preimage: ContractIdPreimage::Address(ContractIdPreimageFromAddress {
            address: sc_address,
            salt: Uint256([0u8; 32]),
        }),
    });

    let mut hasher = Sha256::new();
    let mut preimage_buf = [0u8; 128];
    let incremental = options.starting_salt.is_some();
    let mut salt = options.starting_salt.unwrap_or_else(random_salt);

    for attempt in 1..=options.max_attempts {
        if let HashIdPreimage::ContractId(ref mut cid) = preimage {
            if let ContractIdPreimage::Address(ref mut addr) = cid.contract_id_preimage {
                addr.salt.0.copy_from_slice(&salt);
            }
        }

        let mut cursor = Cursor::new(&mut preimage_buf[..]);
        {
            let mut limited = Limited::new(&mut cursor, Limits::none());
            preimage.write_xdr(&mut limited)?;
        }
        let written = cursor.position() as usize;

        hasher.update(&preimage_buf[..written]);
        let contract_id_hash: [u8; 32] = hasher.finalize_reset().into();
        let contract_id = Strkey::Contract(StrContract(contract_id_hash)).to_string();

        if contract_id.to_ascii_uppercase().ends_with(&suffix_upper) {
            return Ok(VanitySearchResult {
                contract_id,
                salt_hex: hex::encode(salt),
                attempts: attempt,
            });
        }

        if incremental {
            increment_salt(&mut salt);
        } else {
            salt = random_salt();
        }

        if let Some(log_every) = options.log_every {
            if attempt % log_every == 0 {
                let tail = &contract_id[contract_id.len().saturating_sub(8)..];
                println!("Searched {} salts... latest contract {}", attempt, tail);
            }
        }
    }

    Err(VanityError::NotFound {
        suffix: suffix.to_string(),
        attempts: options.max_attempts,
    })
}

fn random_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    salt
}

fn increment_salt(salt: &mut [u8; 32]) {
    for i in (0..salt.len()).rev() {
        if salt[i] != u8::MAX {
            salt[i] = salt[i].wrapping_add(1);
            salt[(i + 1)..].fill(0);
            return;
        }
    }
    salt.fill(0);
}

fn parse_sc_address(deployer: &str) -> Result<ScAddress, VanityError> {
    let parsed = Strkey::from_string(deployer).map_err(VanityError::InvalidDeployer)?;
    match parsed {
        Strkey::PublicKeyEd25519(ed25519::PublicKey(raw)) => {
            let xdr_pk = PublicKey::PublicKeyTypeEd25519(Uint256(raw));
            Ok(ScAddress::Account(AccountId(xdr_pk)))
        }
        Strkey::Contract(StrContract(raw)) => {
            let hash = Hash(raw);
            Ok(ScAddress::Contract(ContractId(hash)))
        }
        _ => Err(VanityError::UnsupportedDeployerType),
    }
}
