// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

//! SLH-DSA (FIPS 205) support, built on `openssl::slh_dsa`.
//!
//! OpenSSL 3.5+ and BoringSSL implement SLH-DSA-SHA2-128s. AWS-LC and
//! LibreSSL do not.
//!
//! Keys are held as `PKey`s so that they go through the same
//! PKCS#8/SubjectPublicKeyInfo code as every other key type, and are wrapped
//! in an `SlhDsa` for each operation.

use openssl::pkey::{PKey, PKeyRef, Private, Public};
use openssl::slh_dsa::{ParameterSet, SlhDsa};

use crate::OpenSSLResult;

/// An SLH-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaVariant {
    Sha2_128s,
}

impl SlhDsaVariant {
    fn parameter_set(self) -> ParameterSet {
        match self {
            SlhDsaVariant::Sha2_128s => ParameterSet::SHA2_128S,
        }
    }

    /// The length, in bytes, of a raw public key (`PK.seed || PK.root`).
    pub fn public_key_bytes(self) -> usize {
        self.parameter_set().public_key_len()
    }

    /// The length, in bytes, of a raw private key
    /// (`SK.seed || SK.prf || PK.seed || PK.root`).
    pub fn private_key_bytes(self) -> usize {
        self.parameter_set().private_key_len()
    }

    /// Returns the parameter set of an SLH-DSA key. Panics if `pkey` is not
    /// an SLH-DSA key; check with [`is_slhdsa_pkey`] first.
    pub fn from_pkey<T>(pkey: &PKeyRef<T>) -> SlhDsaVariant {
        match ParameterSet::from_pkey(pkey) {
            Some(p) if p == ParameterSet::SHA2_128S => SlhDsaVariant::Sha2_128s,
            _ => panic!("Unsupported SLH-DSA variant"),
        }
    }
}

/// Check whether a PKey is an SLH-DSA key of a supported parameter set.
pub fn is_slhdsa_pkey<T>(pkey: &PKeyRef<T>) -> bool {
    ParameterSet::from_pkey(pkey).is_some()
}

/// Generate a new SLH-DSA private key.
pub fn generate(variant: SlhDsaVariant) -> OpenSSLResult<PKey<Private>> {
    Ok(SlhDsa::generate(variant.parameter_set())?.into_pkey())
}

/// Construct an SLH-DSA private key from its raw FIPS 205 encoding
/// (`SK.seed || SK.prf || PK.seed || PK.root`).
///
/// This does not check that `PK.root` is consistent with the rest of the key;
/// use [`check_private_key`] for that.
pub fn new_raw_private_key(variant: SlhDsaVariant, data: &[u8]) -> OpenSSLResult<PKey<Private>> {
    Ok(SlhDsa::private_key_from_raw_bytes(variant.parameter_set(), data)?.into_pkey())
}

/// Construct an SLH-DSA public key from its raw FIPS 205 encoding
/// (`PK.seed || PK.root`).
pub fn new_raw_public_key(variant: SlhDsaVariant, data: &[u8]) -> OpenSSLResult<PKey<Public>> {
    Ok(SlhDsa::public_key_from_raw_bytes(variant.parameter_set(), data)?.into_pkey())
}

/// Check that an SLH-DSA private key is internally consistent: that its
/// `PK.root` is the root of the hypertree derived from `SK.seed` and
/// `PK.seed`. A raw private key carries its own public key, so without this
/// check a corrupted key would produce signatures that fail to verify under
/// its own public key.
///
/// This costs about as much as generating a key.
pub fn check_private_key(pkey: &PKeyRef<Private>) -> OpenSSLResult<bool> {
    SlhDsa::from_pkey(pkey.to_owned())?.check_key()
}

pub fn sign(pkey: &PKeyRef<Private>, data: &[u8], context: &[u8]) -> OpenSSLResult<Vec<u8>> {
    SlhDsa::from_pkey(pkey.to_owned())?.sign(data, context)
}

pub fn verify(
    pkey: &PKeyRef<Public>,
    signature: &[u8],
    data: &[u8],
    context: &[u8],
) -> OpenSSLResult<bool> {
    SlhDsa::from_pkey(pkey.to_owned())?.verify(data, context, signature)
}

#[cfg(test)]
mod tests {
    use super::SlhDsaVariant;

    #[test]
    #[should_panic(expected = "Unsupported SLH-DSA variant")]
    fn test_from_pkey_wrong_type() {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        assert!(!super::is_slhdsa_pkey(&key));
        SlhDsaVariant::from_pkey(&key);
    }

    #[test]
    fn test_sizes() {
        let v = SlhDsaVariant::Sha2_128s;
        assert_eq!(v.public_key_bytes(), 32);
        assert_eq!(v.private_key_bytes(), 64);
    }
}
