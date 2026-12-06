// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

//! SLH-DSA (FIPS 205) support.
//!
//! OpenSSL 3.5+ implements SLH-DSA in its default provider, and BoringSSL
//! implements SLH-DSA-SHA2-128s through its EVP API. AWS-LC and LibreSSL do
//! not implement it.
//!
//! Keys are always held as `PKey`s so that they go through the same
//! PKCS#8/SubjectPublicKeyInfo code as every other key type. On OpenSSL this
//! uses `openssl::slh_dsa`, converting to and from `PKey`. On BoringSSL,
//! `openssl::slh_dsa::SlhDsa` holds raw key bytes and cannot be converted to
//! a `PKey`, so this uses BoringSSL's SLH-DSA EVP_PKEY API directly.

#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
use foreign_types_shared::{ForeignType, ForeignTypeRef};
#[cfg(CRYPTOGRAPHY_OPENSSL_350_OR_GREATER)]
use openssl::slh_dsa::SlhDsa;
#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
use openssl_sys as ffi;

use openssl::slh_dsa::ParameterSet;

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

    #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
    fn evp_pkey_alg(self) -> *const ffi::EVP_PKEY_ALG {
        // SAFETY: This returns a static, non-null pointer to the
        // EVP_PKEY_ALG for the parameter set.
        unsafe {
            match self {
                SlhDsaVariant::Sha2_128s => ffi::EVP_pkey_slh_dsa_sha2_128s(),
            }
        }
    }

    /// Returns the parameter set of an SLH-DSA key. Panics if `pkey` is not
    /// an SLH-DSA key; check with [`is_slhdsa_pkey`] first.
    pub fn from_pkey<T>(pkey: &openssl::pkey::PKeyRef<T>) -> SlhDsaVariant {
        cfg_if::cfg_if! {
            if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
                match pkey.id().as_raw() {
                    ffi::NID_SLH_DSA_SHA2_128s => SlhDsaVariant::Sha2_128s,
                    _ => panic!("Unsupported SLH-DSA variant"),
                }
            } else {
                // Provider-based keys in OpenSSL 3.x return -1 from
                // EVP_PKEY_get_id(), so we must use name-based lookup.
                if pkey.is_a(ParameterSet::SHA2_128S.key_type()) {
                    SlhDsaVariant::Sha2_128s
                } else {
                    panic!("Unsupported SLH-DSA variant")
                }
            }
        }
    }
}

/// Check whether a PKey is an SLH-DSA key of a supported parameter set.
pub fn is_slhdsa_pkey<T>(pkey: &openssl::pkey::PKeyRef<T>) -> bool {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            pkey.id().as_raw() == ffi::NID_SLH_DSA_SHA2_128s
        } else {
            pkey.is_a(ParameterSet::SHA2_128S.key_type())
        }
    }
}

/// Generate a new SLH-DSA private key.
pub fn generate(
    variant: SlhDsaVariant,
) -> OpenSSLResult<openssl::pkey::PKey<openssl::pkey::Private>> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            // SAFETY: EVP_PKEY_generate_from_alg returns a new EVP_PKEY, or
            // NULL on error. evp_pkey_alg returns a valid algorithm pointer.
            unsafe {
                let pkey = crate::cvt_p(ffi::EVP_PKEY_generate_from_alg(variant.evp_pkey_alg()))?;
                Ok(openssl::pkey::PKey::from_ptr(pkey))
            }
        } else {
            Ok(SlhDsa::generate(variant.parameter_set())?.into_pkey())
        }
    }
}

/// Construct an SLH-DSA private key from its raw FIPS 205 encoding
/// (`SK.seed || SK.prf || PK.seed || PK.root`).
///
/// This does not check that `PK.root` is consistent with the rest of the key;
/// use [`check_private_key`] for that.
pub fn new_raw_private_key(
    variant: SlhDsaVariant,
    data: &[u8],
) -> OpenSSLResult<openssl::pkey::PKey<openssl::pkey::Private>> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            // SAFETY: EVP_PKEY_from_raw_private_key copies `data` into a new
            // EVP_PKEY, or returns NULL on error (including a wrong length).
            unsafe {
                let pkey = crate::cvt_p(ffi::EVP_PKEY_from_raw_private_key(
                    variant.evp_pkey_alg(),
                    data.as_ptr(),
                    data.len(),
                ))?;
                Ok(openssl::pkey::PKey::from_ptr(pkey))
            }
        } else {
            Ok(SlhDsa::private_key_from_raw_bytes(variant.parameter_set(), data)?.into_pkey())
        }
    }
}

/// Construct an SLH-DSA public key from its raw FIPS 205 encoding
/// (`PK.seed || PK.root`).
pub fn new_raw_public_key(
    variant: SlhDsaVariant,
    data: &[u8],
) -> OpenSSLResult<openssl::pkey::PKey<openssl::pkey::Public>> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            // SAFETY: EVP_PKEY_from_raw_public_key copies `data` into a new
            // EVP_PKEY, or returns NULL on error (including a wrong length).
            unsafe {
                let pkey = crate::cvt_p(ffi::EVP_PKEY_from_raw_public_key(
                    variant.evp_pkey_alg(),
                    data.as_ptr(),
                    data.len(),
                ))?;
                Ok(openssl::pkey::PKey::from_ptr(pkey))
            }
        } else {
            Ok(SlhDsa::public_key_from_raw_bytes(variant.parameter_set(), data)?.into_pkey())
        }
    }
}

/// Check that an SLH-DSA private key is internally consistent: that its
/// `PK.root` is the root of the hypertree derived from `SK.seed` and
/// `PK.seed`. A raw private key carries its own public key, so without this
/// check a corrupted key would produce signatures that fail to verify under
/// its own public key.
///
/// This recomputes the top layer of the hypertree, which costs about as much
/// as generating a key.
pub fn check_private_key(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
) -> OpenSSLResult<bool> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            match SlhDsaVariant::from_pkey(pkey) {
                SlhDsaVariant::Sha2_128s => {
                    let raw = pkey.raw_private_key()?;
                    assert_eq!(raw.len(), ffi::SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES as usize);
                    let mut public_key = [0u8; ffi::SLHDSA_SHA2_128S_PUBLIC_KEY_BYTES as usize];
                    let mut private_key = [0u8; ffi::SLHDSA_SHA2_128S_PRIVATE_KEY_BYTES as usize];
                    // SAFETY: The output buffers are the sizes the function
                    // requires. The first SLHDSA_SHA2_128S_SEED_BYTES of a
                    // private key are the seed (SK.seed || SK.prf || PK.seed)
                    // that the function reads, and `raw` is longer than that.
                    unsafe {
                        ffi::SLHDSA_SHA2_128S_generate_key_from_seed(
                            public_key.as_mut_ptr(),
                            private_key.as_mut_ptr(),
                            raw.as_ptr(),
                        );
                    }
                    Ok(private_key[..] == raw[..])
                }
            }
        } else {
            let mut ctx = openssl::pkey_ctx::PkeyCtx::new(pkey)?;
            shim::check(&mut ctx)
        }
    }
}

pub fn sign(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
    data: &[u8],
    context: &[u8],
) -> OpenSSLResult<Vec<u8>> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            let mut md_ctx = openssl::md_ctx::MdCtx::new()?;
            let pkey_ctx = md_ctx.digest_sign_init(None, pkey)?;
            if !context.is_empty() {
                boringssl_set_context_string(pkey_ctx, context)?;
            }
            let mut sig = vec![];
            md_ctx.digest_sign_to_vec(data, &mut sig)?;
            Ok(sig)
        } else {
            SlhDsa::from_pkey(pkey.to_owned())?.sign(data, context)
        }
    }
}

pub fn verify(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
    signature: &[u8],
    data: &[u8],
    context: &[u8],
) -> OpenSSLResult<bool> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            let mut md_ctx = openssl::md_ctx::MdCtx::new()?;
            let pkey_ctx = md_ctx.digest_verify_init(None, pkey)?;
            if !context.is_empty() {
                boringssl_set_context_string(pkey_ctx, context)?;
            }
            Ok(md_ctx.digest_verify(data, signature).unwrap_or(false))
        } else {
            SlhDsa::from_pkey(pkey.to_owned())?.verify(data, context, signature)
        }
    }
}

#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
fn boringssl_set_context_string<T>(
    pkey_ctx: &mut openssl::pkey_ctx::PkeyCtxRef<T>,
    context: &[u8],
) -> OpenSSLResult<()> {
    // SAFETY: pkey_ctx is a valid EVP_PKEY_CTX, and the context is copied by
    // the call.
    let res = unsafe {
        ffi::EVP_PKEY_CTX_set1_signature_context_string(
            pkey_ctx.as_ptr(),
            context.as_ptr(),
            context.len(),
        )
    };
    crate::cvt(res)?;
    Ok(())
}

/// A stand-in for a key-consistency check that rust-openssl does not have
/// yet: `check(&mut ctx)` -> `ctx.check()`, a proposed
/// `openssl::pkey_ctx::PkeyCtxRef::check` wrapping `EVP_PKEY_check`.
#[cfg(CRYPTOGRAPHY_OPENSSL_350_OR_GREATER)]
mod shim {
    use foreign_types_shared::ForeignTypeRef;
    use openssl_sys as ffi;

    use crate::OpenSSLResult;

    /// Returns whether the key in `ctx` passes `EVP_PKEY_check`, which for
    /// SLH-DSA recomputes `PK.root` from the private key.
    pub(super) fn check<T>(ctx: &mut openssl::pkey_ctx::PkeyCtxRef<T>) -> OpenSSLResult<bool> {
        // SAFETY: ctx is a valid EVP_PKEY_CTX.
        let valid = unsafe { ffi::EVP_PKEY_check(ctx.as_ptr()) } == 1;
        if !valid {
            // A failed check leaves errors on the queue; discard them.
            openssl::error::ErrorStack::get();
        }
        Ok(valid)
    }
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
