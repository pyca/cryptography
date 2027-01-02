// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

//! SLH-DSA (FIPS 205) support.
//!
//! OpenSSL 3.5+ implements SLH-DSA in its default provider, and BoringSSL
//! implements SLH-DSA-SHA2-128s through its EVP API. AWS-LC and LibreSSL do
//! not implement it.
//!
//! rust-openssl has no SLH-DSA support, so this calls the EVP functions
//! directly where rust-openssl lacks a wrapper.

use foreign_types_shared::{ForeignType, ForeignTypeRef};
use openssl_sys as ffi;

#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
use crate::cvt;
use crate::{cvt_p, OpenSSLResult};

/// An SLH-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaVariant {
    Sha2_128s,
}

impl SlhDsaVariant {
    /// The length, in bytes, of a raw public key (`PK.seed || PK.root`).
    pub fn public_key_bytes(self) -> usize {
        match self {
            SlhDsaVariant::Sha2_128s => 32,
        }
    }

    /// The length, in bytes, of a raw private key
    /// (`SK.seed || SK.prf || PK.seed || PK.root`).
    pub fn private_key_bytes(self) -> usize {
        match self {
            SlhDsaVariant::Sha2_128s => 64,
        }
    }

    /// The OpenSSL provider algorithm name of the parameter set.
    #[cfg(CRYPTOGRAPHY_OPENSSL_350_OR_GREATER)]
    fn name(self) -> &'static std::ffi::CStr {
        match self {
            SlhDsaVariant::Sha2_128s => c"SLH-DSA-SHA2-128s",
        }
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

    /// Returns the parameter set of `pkey`, or `None` if it is not an SLH-DSA
    /// key of a supported parameter set.
    fn try_from_pkey<T>(pkey: &openssl::pkey::PKeyRef<T>) -> Option<SlhDsaVariant> {
        cfg_if::cfg_if! {
            if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
                match pkey.id().as_raw() {
                    ffi::NID_SLH_DSA_SHA2_128s => Some(SlhDsaVariant::Sha2_128s),
                    _ => None,
                }
            } else {
                // Provider-based keys in OpenSSL 3.x return -1 from
                // EVP_PKEY_get_id(), so match on the algorithm name instead.
                let v = SlhDsaVariant::Sha2_128s;
                // SAFETY: pkey is a valid EVP_PKEY and the name is a
                // NUL-terminated string.
                let is_a = unsafe { ffi::EVP_PKEY_is_a(pkey.as_ptr(), v.name().as_ptr()) };
                (is_a == 1).then_some(v)
            }
        }
    }

    /// Returns the parameter set of an SLH-DSA key. Panics if `pkey` is not
    /// an SLH-DSA key; check with [`is_slhdsa_pkey`] first.
    pub fn from_pkey<T>(pkey: &openssl::pkey::PKeyRef<T>) -> SlhDsaVariant {
        SlhDsaVariant::try_from_pkey(pkey).expect("Unsupported SLH-DSA variant")
    }
}

/// Check whether a PKey is an SLH-DSA key of a supported parameter set.
pub fn is_slhdsa_pkey<T>(pkey: &openssl::pkey::PKeyRef<T>) -> bool {
    SlhDsaVariant::try_from_pkey(pkey).is_some()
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
                let pkey = cvt_p(ffi::EVP_PKEY_generate_from_alg(variant.evp_pkey_alg()))?;
                Ok(openssl::pkey::PKey::from_ptr(pkey))
            }
        } else {
            // SAFETY: EVP_PKEY_CTX_new_from_name returns a new EVP_PKEY_CTX,
            // or NULL on error. Ownership passes to the returned PkeyCtx,
            // which frees it.
            let mut ctx = unsafe {
                let ctx = cvt_p(ffi::EVP_PKEY_CTX_new_from_name(
                    std::ptr::null_mut(),
                    variant.name().as_ptr(),
                    std::ptr::null(),
                ))?;
                openssl::pkey_ctx::PkeyCtx::<()>::from_ptr(ctx)
            };
            ctx.keygen_init()?;
            ctx.keygen()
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
    // SAFETY: Both functions copy `data` into a new EVP_PKEY, or return NULL
    // on error (including a wrong length).
    unsafe {
        cfg_if::cfg_if! {
            if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
                let pkey = ffi::EVP_PKEY_from_raw_private_key(
                    variant.evp_pkey_alg(),
                    data.as_ptr(),
                    data.len(),
                );
            } else {
                let pkey = ffi::EVP_PKEY_new_raw_private_key_ex(
                    std::ptr::null_mut(),
                    variant.name().as_ptr(),
                    std::ptr::null(),
                    data.as_ptr(),
                    data.len(),
                );
            }
        }
        Ok(openssl::pkey::PKey::from_ptr(cvt_p(pkey)?))
    }
}

/// Construct an SLH-DSA public key from its raw FIPS 205 encoding
/// (`PK.seed || PK.root`).
pub fn new_raw_public_key(
    variant: SlhDsaVariant,
    data: &[u8],
) -> OpenSSLResult<openssl::pkey::PKey<openssl::pkey::Public>> {
    // SAFETY: Both functions copy `data` into a new EVP_PKEY, or return NULL
    // on error (including a wrong length).
    unsafe {
        cfg_if::cfg_if! {
            if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
                let pkey = ffi::EVP_PKEY_from_raw_public_key(
                    variant.evp_pkey_alg(),
                    data.as_ptr(),
                    data.len(),
                );
            } else {
                let pkey = ffi::EVP_PKEY_new_raw_public_key_ex(
                    std::ptr::null_mut(),
                    variant.name().as_ptr(),
                    std::ptr::null(),
                    data.as_ptr(),
                    data.len(),
                );
            }
        }
        Ok(openssl::pkey::PKey::from_ptr(cvt_p(pkey)?))
    }
}

/// Check that an SLH-DSA private key is internally consistent: that its
/// `PK.root` is the root of the hypertree derived from `SK.seed` and
/// `PK.seed`. A raw private key carries its own public key, so without this
/// check a corrupted key would produce signatures that fail to verify under
/// its own public key. Neither OpenSSL nor BoringSSL checks this on import.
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
                    let mut raw = pkey.raw_private_key()?;
                    assert_eq!(raw.len(), SlhDsaVariant::Sha2_128s.private_key_bytes());
                    let mut public_key = [0u8; 32];
                    let mut private_key = [0u8; 64];
                    // SAFETY: The output buffers are the sizes the function
                    // writes. It reads the first 48 bytes of `raw`, the seed
                    // (SK.seed || SK.prf || PK.seed), and `raw` is 64 bytes.
                    unsafe {
                        boringssl::SLHDSA_SHA2_128S_generate_key_from_seed(
                            public_key.as_mut_ptr(),
                            private_key.as_mut_ptr(),
                            raw.as_ptr(),
                        );
                    }
                    // The recomputed public key (PK.seed || PK.root) is the
                    // last 32 bytes of a consistent private key. Neither is
                    // secret, so a plain comparison is fine.
                    let consistent = public_key[..] == raw[32..];
                    // SAFETY: Both buffers are valid for their lengths.
                    unsafe {
                        ffi::OPENSSL_cleanse(private_key.as_mut_ptr().cast(), private_key.len());
                        ffi::OPENSSL_cleanse(raw.as_mut_ptr().cast(), raw.len());
                    }
                    Ok(consistent)
                }
            }
        } else {
            let ctx = openssl::pkey_ctx::PkeyCtx::new(pkey)?;
            // SAFETY: ctx is a valid EVP_PKEY_CTX holding the key. For
            // SLH-DSA, EVP_PKEY_check recomputes PK.root from the private key.
            // Anything but 1 means the key can't be shown to be consistent.
            let consistent = unsafe { ffi::EVP_PKEY_check(ctx.as_ptr()) } == 1;
            if !consistent {
                // Discard the errors that say why the check failed.
                openssl::error::ErrorStack::get();
            }
            Ok(consistent)
        }
    }
}

pub fn sign(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
    data: &[u8],
    context: &[u8],
) -> OpenSSLResult<Vec<u8>> {
    let mut md_ctx = openssl::md_ctx::MdCtx::new()?;
    let pkey_ctx = md_ctx.digest_sign_init(None, pkey)?;
    if !context.is_empty() {
        set_context_string(pkey_ctx, context)?;
    }
    let mut sig = vec![];
    md_ctx.digest_sign_to_vec(data, &mut sig)?;
    Ok(sig)
}

pub fn verify(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
    signature: &[u8],
    data: &[u8],
    context: &[u8],
) -> OpenSSLResult<bool> {
    let mut md_ctx = openssl::md_ctx::MdCtx::new()?;
    let pkey_ctx = md_ctx.digest_verify_init(None, pkey)?;
    if !context.is_empty() {
        set_context_string(pkey_ctx, context)?;
    }
    Ok(md_ctx.digest_verify(data, signature).unwrap_or(false))
}

fn set_context_string<T>(
    pkey_ctx: &mut openssl::pkey_ctx::PkeyCtxRef<T>,
    context: &[u8],
) -> OpenSSLResult<()> {
    cfg_if::cfg_if! {
        if #[cfg(CRYPTOGRAPHY_IS_BORINGSSL)] {
            // SAFETY: pkey_ctx is a valid EVP_PKEY_CTX, and the context is
            // copied by the call.
            cvt(unsafe {
                ffi::EVP_PKEY_CTX_set1_signature_context_string(
                    pkey_ctx.as_ptr(),
                    context.as_ptr(),
                    context.len(),
                )
            })?;
        } else {
            pkey_ctx.set_context_string(context)?;
        }
    }
    Ok(())
}

/// BoringSSL functions that openssl-sys does not bind, because its BoringSSL
/// bindgen run does not include `<openssl/slhdsa.h>`.
#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
mod boringssl {
    extern "C" {
        pub(super) fn SLHDSA_SHA2_128S_generate_key_from_seed(
            out_public_key: *mut u8,
            out_private_key: *mut u8,
            seed: *const u8,
        );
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
