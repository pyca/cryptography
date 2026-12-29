// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use pyo3::types::PyDictMethods;

use crate::error::CryptographyResult;

#[pyo3::pyclass(frozen, module = "cryptography.hazmat.bindings._rust")]
pub(crate) struct ObjectIdentifier {
    pub(crate) oid: asn1::ObjectIdentifier,
}

#[pyo3::pymethods]
impl ObjectIdentifier {
    #[new]
    fn new(value: &str) -> CryptographyResult<Self> {
        let oid = asn1::ObjectIdentifier::from_string(value)
            .ok_or_else(|| asn1::ParseError::new(asn1::ParseErrorKind::InvalidValue))?;
        Ok(ObjectIdentifier { oid })
    }

    #[getter]
    fn dotted_string(&self) -> String {
        self.oid.to_string()
    }

    #[getter]
    fn _name(&self) -> &'static str {
        cryptography_x509::oid::OID_NAMES
            .get(&self.oid)
            .copied()
            .unwrap_or("Unknown OID")
    }

    fn __deepcopy__(
        slf: pyo3::PyRef<'_, Self>,
        _memo: pyo3::Py<pyo3::PyAny>,
    ) -> pyo3::PyRef<'_, Self> {
        slf
    }

    fn __repr__<'py>(
        slf: &pyo3::Bound<'py, Self>,
        py: pyo3::Python<'py>,
    ) -> pyo3::PyResult<pyo3::Bound<'py, pyo3::types::PyString>> {
        let oid = slf.get();
        pyo3::types::PyString::from_fmt(
            py,
            format_args!("<ObjectIdentifier(oid={}, name={})>", oid.oid, oid._name()),
        )
    }

    fn __eq__(&self, other: pyo3::PyRef<'_, ObjectIdentifier>) -> bool {
        self.oid == other.oid
    }

    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.oid.hash(&mut hasher);
        hasher.finish()
    }
}

/// Returns the names of well-known OIDs, for `_OID_NAMES` on the Python side.
#[pyo3::pyfunction]
pub(crate) fn _oid_names(
    py: pyo3::Python<'_>,
) -> pyo3::PyResult<pyo3::Bound<'_, pyo3::types::PyDict>> {
    let names = pyo3::types::PyDict::new(py);
    for (oid, name) in cryptography_x509::oid::OID_NAMES.iter() {
        names.set_item(ObjectIdentifier { oid: oid.clone() }, name)?;
    }
    Ok(names)
}
