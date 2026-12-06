// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use cryptography_openssl::slhdsa::SlhDsaVariant;

use crate::backend::utils;
use crate::buf::CffiBuf;
use crate::error::{CryptographyError, CryptographyResult};
use crate::exceptions;

const MAX_CONTEXT_BYTES: usize = 255;

fn context_bytes<'a>(context: &'a Option<CffiBuf<'_>>) -> CryptographyResult<&'a [u8]> {
    let ctx_bytes = context.as_ref().map_or(&[][..], |c| c.as_bytes());
    if ctx_bytes.len() > MAX_CONTEXT_BYTES {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err("Context must be at most 255 bytes"),
        ));
    }
    Ok(ctx_bytes)
}

#[pyo3::pyclass(
    frozen,
    module = "cryptography.hazmat.bindings._rust.openssl.slhdsa",
    name = "SLHDSASHA2128sPrivateKey"
)]
pub(crate) struct SlhDsaSha2_128sPrivateKey {
    pkey: openssl::pkey::PKey<openssl::pkey::Private>,
}

#[pyo3::pyclass(
    frozen,
    module = "cryptography.hazmat.bindings._rust.openssl.slhdsa",
    name = "SLHDSASHA2128sPublicKey"
)]
pub(crate) struct SlhDsaSha2_128sPublicKey {
    pkey: openssl::pkey::PKey<openssl::pkey::Public>,
}

pub(crate) fn slhdsa_sha2_128s_private_key_from_pkey(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
) -> SlhDsaSha2_128sPrivateKey {
    SlhDsaSha2_128sPrivateKey {
        pkey: pkey.to_owned(),
    }
}

pub(crate) fn slhdsa_sha2_128s_public_key_from_pkey(
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
) -> SlhDsaSha2_128sPublicKey {
    SlhDsaSha2_128sPublicKey {
        pkey: pkey.to_owned(),
    }
}

#[pyo3::pyfunction]
fn generate_slhdsa_sha2_128s_key(
    py: pyo3::Python<'_>,
) -> CryptographyResult<SlhDsaSha2_128sPrivateKey> {
    let pkey = py.detach(|| cryptography_openssl::slhdsa::generate(SlhDsaVariant::Sha2_128s))?;
    Ok(SlhDsaSha2_128sPrivateKey { pkey })
}

#[pyo3::pyfunction]
fn from_slhdsa_sha2_128s_private_bytes(
    py: pyo3::Python<'_>,
    data: CffiBuf<'_>,
) -> CryptographyResult<SlhDsaSha2_128sPrivateKey> {
    let data = data.as_bytes();
    if data.len() != SlhDsaVariant::Sha2_128s.private_key_bytes() {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err(
                "An SLH-DSA-SHA2-128s private key is 64 bytes long",
            ),
        ));
    }
    let pkey = cryptography_openssl::slhdsa::new_raw_private_key(SlhDsaVariant::Sha2_128s, data)?;
    if !py.detach(|| cryptography_openssl::slhdsa::check_private_key(&pkey))? {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err(
                "Invalid SLH-DSA-SHA2-128s private key: PK.root does not match the rest of the key",
            ),
        ));
    }
    Ok(SlhDsaSha2_128sPrivateKey { pkey })
}

#[pyo3::pyfunction]
fn from_slhdsa_sha2_128s_public_bytes(
    data: CffiBuf<'_>,
) -> CryptographyResult<SlhDsaSha2_128sPublicKey> {
    let data = data.as_bytes();
    if data.len() != SlhDsaVariant::Sha2_128s.public_key_bytes() {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err(
                "An SLH-DSA-SHA2-128s public key is 32 bytes long",
            ),
        ));
    }
    let pkey = cryptography_openssl::slhdsa::new_raw_public_key(SlhDsaVariant::Sha2_128s, data)?;
    Ok(SlhDsaSha2_128sPublicKey { pkey })
}

// NO-COVERAGE-START
#[pyo3::pymethods]
// NO-COVERAGE-END
impl SlhDsaSha2_128sPrivateKey {
    #[pyo3(signature = (data, context=None))]
    fn sign<'p>(
        &self,
        py: pyo3::Python<'p>,
        data: CffiBuf<'_>,
        context: Option<CffiBuf<'_>>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        let ctx_bytes = context_bytes(&context)?;
        let data_bytes = data.as_bytes();
        // SLH-DSA signing is slow (on the order of hundreds of milliseconds
        // for the "s" parameter sets), so release the GIL while it runs.
        let sig =
            py.detach(|| cryptography_openssl::slhdsa::sign(&self.pkey, data_bytes, ctx_bytes))?;
        Ok(pyo3::types::PyBytes::new(py, &sig))
    }

    fn public_key(&self) -> CryptographyResult<SlhDsaSha2_128sPublicKey> {
        let raw_bytes = self.pkey.raw_public_key()?;
        Ok(SlhDsaSha2_128sPublicKey {
            pkey: cryptography_openssl::slhdsa::new_raw_public_key(
                SlhDsaVariant::Sha2_128s,
                &raw_bytes,
            )?,
        })
    }

    fn private_bytes_raw<'p>(
        &self,
        py: pyo3::Python<'p>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        let raw_bytes = self.pkey.raw_private_key()?;
        Ok(pyo3::types::PyBytes::new(py, &raw_bytes))
    }

    fn private_bytes<'p>(
        slf: &pyo3::Bound<'p, Self>,
        py: pyo3::Python<'p>,
        encoding: crate::serialization::Encoding,
        format: crate::serialization::PrivateFormat,
        encryption_algorithm: &pyo3::Bound<'p, pyo3::PyAny>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        utils::pkey_private_bytes(
            py,
            slf,
            &slf.borrow().pkey,
            encoding,
            format,
            encryption_algorithm,
            false,
            true,
        )
    }

    fn __copy__(slf: pyo3::PyRef<'_, Self>) -> pyo3::PyRef<'_, Self> {
        slf
    }

    fn __deepcopy__<'p>(
        slf: pyo3::PyRef<'p, Self>,
        _memo: &pyo3::Bound<'p, pyo3::PyAny>,
    ) -> pyo3::PyRef<'p, Self> {
        slf
    }
}

#[pyo3::pymethods]
impl SlhDsaSha2_128sPublicKey {
    #[pyo3(signature = (signature, data, context=None))]
    fn verify(
        &self,
        py: pyo3::Python<'_>,
        signature: CffiBuf<'_>,
        data: CffiBuf<'_>,
        context: Option<CffiBuf<'_>>,
    ) -> CryptographyResult<()> {
        let ctx_bytes = context_bytes(&context)?;
        let sig_bytes = signature.as_bytes();
        let data_bytes = data.as_bytes();
        let valid = py
            .detach(|| {
                cryptography_openssl::slhdsa::verify(&self.pkey, sig_bytes, data_bytes, ctx_bytes)
            })
            .unwrap_or(false);

        if !valid {
            return Err(CryptographyError::from(
                exceptions::InvalidSignature::new_err(()),
            ));
        }

        Ok(())
    }

    fn public_bytes_raw<'p>(
        &self,
        py: pyo3::Python<'p>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        let raw_bytes = self.pkey.raw_public_key()?;
        Ok(pyo3::types::PyBytes::new(py, &raw_bytes))
    }

    fn public_bytes<'p>(
        slf: &pyo3::Bound<'p, Self>,
        py: pyo3::Python<'p>,
        encoding: crate::serialization::Encoding,
        format: crate::serialization::PublicFormat,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        utils::pkey_public_bytes(py, slf, &slf.borrow().pkey, encoding, format, false, true)
    }

    fn __eq__(&self, other: pyo3::PyRef<'_, Self>) -> bool {
        self.pkey.public_eq(&other.pkey)
    }

    fn __copy__(slf: pyo3::PyRef<'_, Self>) -> pyo3::PyRef<'_, Self> {
        slf
    }

    fn __deepcopy__<'p>(
        slf: pyo3::PyRef<'p, Self>,
        _memo: &pyo3::Bound<'p, pyo3::PyAny>,
    ) -> pyo3::PyRef<'p, Self> {
        slf
    }
}

#[pyo3::pymodule(gil_used = false)]
pub(crate) mod slhdsa {
    #[pymodule_export]
    use super::{
        from_slhdsa_sha2_128s_private_bytes, from_slhdsa_sha2_128s_public_bytes,
        generate_slhdsa_sha2_128s_key, SlhDsaSha2_128sPrivateKey, SlhDsaSha2_128sPublicKey,
    };
}
