//! Signing keys: recovery phrases, wallet files and the public test accounts of a local chain.
//!
//! Every key is an ML-DSA-65 key pair. Addresses are derived from the public key.

use std::path::Path;

use bombyx_crypto::{Address, Keypair, NetClass};
use bombyx_wallet::hd::{self, MasterSeed};
use zeroize::Zeroizing;

use crate::{Error, Network, Result};

/// A new random key and the 24-word recovery phrase it was derived from.
pub struct NewKey {
    /// The key at index 0 of the phrase.
    pub keypair: Keypair,
    /// The recovery phrase. Store it securely; anyone holding it controls the funds.
    pub phrase: Zeroizing<String>,
}

/// Creates a key for `network` from a new random 24-word recovery phrase.
pub fn generate(network: Network) -> Result<NewKey> {
    let entropy = hd::new_entropy()?;
    let phrase = hd::mnemonic_of(&entropy);
    let keypair = MasterSeed::from_entropy(&entropy, "").keypair(network.address_class(), 0, 0);
    Ok(NewKey { keypair, phrase })
}

/// Derives the key at `index` for `network` from a 24-word recovery phrase, as the Bombyx wallets do.
pub fn from_phrase(phrase: &str, network: Network, index: u32) -> Result<Keypair> {
    let entropy = hd::parse_mnemonic(phrase)?;
    Ok(MasterSeed::from_entropy(&entropy, "").keypair(network.address_class(), 0, index))
}

/// Loads a key from a file written by `bombyx-wallet` or `bombyxd keygen`.
///
/// For an encrypted wallet file, `index` selects the address and `password` unlocks the file.
/// A raw key file has a single key, so `index` must be 0 and `password` is ignored.
pub fn load(path: impl AsRef<Path>, index: u32, password: &str) -> Result<Keypair> {
    let path = path.as_ref();
    let s = std::fs::read_to_string(path).map_err(|e| Error::Invalid(format!("read {}: {e}", path.display())))?;
    if bombyx_wallet::keystore::looks_like_keystore(&s) {
        let ks = bombyx_wallet::keystore::Keystore::from_json(&s)?;
        return Ok(ks.unlock(password)?.seed.keypair(ks.net, 0, index));
    }
    if index != 0 {
        return Err(Error::Invalid(format!("{} holds a single key; use index 0", path.display())));
    }
    bombyx_wallet::account::load_key_with(path, |_| Ok(Zeroizing::new(String::new()))).map_err(Error::Invalid)
}

/// Returns public test account `index` (0 to 9) of a local chain started by `reel node`.
///
/// These keys are published and only usable on a local development chain.
pub fn dev(index: u32) -> Result<Keypair> {
    if index >= hd::DEV_ACCOUNTS {
        return Err(Error::Invalid(format!("test accounts are numbered 0 to {}", hd::DEV_ACCOUNTS - 1)));
    }
    Ok(MasterSeed::dev().keypair(NetClass::Dev, 0, index))
}

/// The address that receives payments for `key`.
pub fn address(key: &Keypair) -> Address {
    bombyx_wallet::address_of(key)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn dev_accounts_match_reel() {
        assert_eq!(address(&dev(0).unwrap()).to_text(NetClass::Dev), "dbx1q4lnc2vkyuma0u3vdwjgkh8ymc8pmfkv2xkm3xueqmacn3sjf7q4q307yd8");
        assert_eq!(address(&dev(1).unwrap()).to_text(NetClass::Dev), "dbx1qtcuvdksj503g7wgcntl5av22kf2al45ru4wedara66muk2rxp4dsl33gc7");
        assert!(dev(10).is_err());
    }

    #[test]
    fn phrase_round_trip() {
        let k = generate(Network::Devnet).unwrap();
        assert_eq!(k.phrase.split(' ').count(), 24);
        assert_eq!(address(&from_phrase(&k.phrase, Network::Devnet, 0).unwrap()), address(&k.keypair));
        assert_ne!(address(&from_phrase(&k.phrase, Network::Devnet, 1).unwrap()), address(&k.keypair));
        assert!(from_phrase("abandon abandon", Network::Devnet, 0).is_err());
    }
}
