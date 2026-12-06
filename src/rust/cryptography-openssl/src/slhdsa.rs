// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

//! SLH-DSA (FIPS 205) support.
//!
//! OpenSSL 3.5+ implements SLH-DSA in its default provider, and BoringSSL
//! implements SLH-DSA-SHA2-128s through its EVP API. AWS-LC and LibreSSL do
//! not implement it.

#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
use foreign_types_shared::{ForeignType, ForeignTypeRef};
#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
use openssl_sys as ffi;

use crate::OpenSSLResult;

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

    #[cfg(CRYPTOGRAPHY_OPENSSL_350_OR_GREATER)]
    fn key_type(self) -> shim::KeyType {
        match self {
            SlhDsaVariant::Sha2_128s => shim::KeyType::SLH_DSA_SHA2_128S,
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
                if shim::is_a(pkey, SlhDsaVariant::Sha2_128s.key_type()) {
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
            shim::is_a(pkey, SlhDsaVariant::Sha2_128s.key_type())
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
            let mut ctx = shim::pkey_ctx_new_from_name(variant.key_type())?;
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
            shim::private_key_from_raw_bytes_ex(variant.key_type(), data)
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
            shim::public_key_from_raw_bytes_ex(variant.key_type(), data)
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
                    assert_eq!(raw.len(), SlhDsaVariant::Sha2_128s.private_key_bytes());
                    let mut public_key = [0u8; 32];
                    let mut private_key = [0u8; 64];
                    // SAFETY: The output buffers are the sizes the function
                    // requires. The first 48 bytes of a private key are the
                    // seed (SK.seed || SK.prf || PK.seed) that the function
                    // reads, and `raw` is 64 bytes long.
                    unsafe {
                        boringssl_shim::SLHDSA_SHA2_128S_generate_key_from_seed(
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
            let res = unsafe {
                ffi::EVP_PKEY_CTX_set1_signature_context_string(
                    pkey_ctx.as_ptr(),
                    context.as_ptr(),
                    context.len(),
                )
            };
            crate::cvt(res)?;
        } else {
            pkey_ctx.set_context_string(context)?;
        }
    }
    Ok(())
}

/// Declarations of BoringSSL functions that openssl-sys does not bind yet,
/// because its BoringSSL bindgen run does not include `<openssl/slhdsa.h>`.
/// Once it does, this module can be deleted and its callers pointed at
/// `ffi`.
#[cfg(CRYPTOGRAPHY_IS_BORINGSSL)]
mod boringssl_shim {
    extern "C" {
        pub(super) fn SLHDSA_SHA2_128S_generate_key_from_seed(
            out_public_key: *mut u8,
            out_private_key: *mut u8,
            seed: *const u8,
        );
    }
}

/// Stand-ins for rust-openssl APIs that SLH-DSA needs on OpenSSL 3.5+ but
/// that rust-openssl does not have yet.
///
/// Each item mirrors the name and signature of an existing or proposed
/// rust-openssl API, so once rust-openssl has them this module can be deleted
/// and each call replaced with the rust-openssl one:
///
/// - `KeyType::SLH_DSA_SHA2_128S` -> `openssl::pkey::KeyType::SLH_DSA_SHA2_128S`
///   (new constant; `KeyType`'s field is private, so it cannot be defined
///   outside rust-openssl, and so neither can any call taking a `KeyType`).
/// - `is_a(pkey, t)` -> `pkey.is_a(t)` (exists).
/// - `private_key_from_raw_bytes_ex(t, b)` ->
///   `PKey::private_key_from_raw_bytes_ex(None, t, None, b)` (exists).
/// - `public_key_from_raw_bytes_ex(t, b)` ->
///   `PKey::public_key_from_raw_bytes_ex(None, t, None, b)` (exists).
/// - `pkey_ctx_new_from_name(t)` -> `PkeyCtx::new_from_name(None, t, None)`
///   (new; wraps `EVP_PKEY_CTX_new_from_name`).
/// - `check(&mut ctx)` -> `ctx.check()` (new; wraps `EVP_PKEY_check`).
#[cfg(CRYPTOGRAPHY_OPENSSL_350_OR_GREATER)]
mod shim {
    use std::ffi::CStr;
    use std::ptr;

    use foreign_types_shared::{ForeignType, ForeignTypeRef};
    use openssl_sys as ffi;

    use crate::{cvt_p, OpenSSLResult};

    /// The name of a key algorithm. Mirrors `openssl::pkey::KeyType`.
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub(super) struct KeyType(&'static CStr);

    impl KeyType {
        pub(super) const SLH_DSA_SHA2_128S: KeyType = KeyType(c"SLH-DSA-SHA2-128s");

        fn as_cstr(&self) -> &'static CStr {
            self.0
        }
    }

    pub(super) fn is_a<T>(pkey: &openssl::pkey::PKeyRef<T>, key_type: KeyType) -> bool {
        // SAFETY: pkey is a valid EVP_PKEY and the name is a NUL-terminated
        // string.
        unsafe { ffi::EVP_PKEY_is_a(pkey.as_ptr(), key_type.as_cstr().as_ptr()) == 1 }
    }

    pub(super) fn private_key_from_raw_bytes_ex(
        key_type: KeyType,
        bytes: &[u8],
    ) -> OpenSSLResult<openssl::pkey::PKey<openssl::pkey::Private>> {
        // SAFETY: EVP_PKEY_new_raw_private_key_ex copies `bytes` into a new
        // EVP_PKEY, or returns NULL on error.
        unsafe {
            let pkey = cvt_p(ffi::EVP_PKEY_new_raw_private_key_ex(
                ptr::null_mut(),
                key_type.as_cstr().as_ptr(),
                ptr::null(),
                bytes.as_ptr(),
                bytes.len(),
            ))?;
            Ok(openssl::pkey::PKey::from_ptr(pkey))
        }
    }

    pub(super) fn public_key_from_raw_bytes_ex(
        key_type: KeyType,
        bytes: &[u8],
    ) -> OpenSSLResult<openssl::pkey::PKey<openssl::pkey::Public>> {
        // SAFETY: EVP_PKEY_new_raw_public_key_ex copies `bytes` into a new
        // EVP_PKEY, or returns NULL on error.
        unsafe {
            let pkey = cvt_p(ffi::EVP_PKEY_new_raw_public_key_ex(
                ptr::null_mut(),
                key_type.as_cstr().as_ptr(),
                ptr::null(),
                bytes.as_ptr(),
                bytes.len(),
            ))?;
            Ok(openssl::pkey::PKey::from_ptr(pkey))
        }
    }

    pub(super) fn pkey_ctx_new_from_name(
        key_type: KeyType,
    ) -> OpenSSLResult<openssl::pkey_ctx::PkeyCtx<()>> {
        // SAFETY: EVP_PKEY_CTX_new_from_name returns a new EVP_PKEY_CTX, or
        // NULL on error. Ownership passes to the returned PkeyCtx, which
        // frees it.
        unsafe {
            let ctx = cvt_p(ffi::EVP_PKEY_CTX_new_from_name(
                ptr::null_mut(),
                key_type.as_cstr().as_ptr(),
                ptr::null(),
            ))?;
            Ok(openssl::pkey_ctx::PkeyCtx::from_ptr(ctx))
        }
    }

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
