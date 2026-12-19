// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use cryptography_x509::certificate::Certificate;
use cryptography_x509::extensions::SubjectAlternativeName;
use cryptography_x509::oid::SUBJECT_ALTERNATIVE_NAME_OID;
use cryptography_x509_verification::ops::{CryptoOps, VerificationCertificate};
use cryptography_x509_verification::policy::{Policy, PolicyDefinition, Subject};
use cryptography_x509_verification::trust_store::Store;
use cryptography_x509_verification::types::{DNSName, IPAddress};
use pyo3::types::{PyAnyMethods, PyListMethods};

mod extension_policy;
mod policy;
pub(crate) use extension_policy::{PyCriticality, PyExtensionPolicy};
pub(crate) use policy::PyPolicy;

use super::parse_general_names;
use crate::backend::keys;
use crate::error::{CryptographyError, CryptographyResult};
use crate::types;
use crate::x509::certificate::Certificate as PyCertificate;
use crate::x509::common::{datetime_now, py_to_datetime};
use crate::x509::sign;

#[derive(Clone)]
pub(crate) struct PyCryptoOps {}

impl CryptoOps for PyCryptoOps {
    type Key = pyo3::Py<pyo3::PyAny>;
    type Err = CryptographyError;
    type CertificateExtra = pyo3::Py<PyCertificate>;
    type PolicyExtra = pyo3::Py<PyPolicy>;

    fn public_key(&self, cert: &Certificate<'_>) -> Result<Self::Key, Self::Err> {
        pyo3::Python::attach(|py| -> Result<Self::Key, Self::Err> {
            Ok(keys::load_der_public_key_bytes(py, cert.tbs_cert.spki.tlv().full_data())?.unbind())
        })
    }

    fn verify_signed_by(&self, cert: &Certificate<'_>, key: &Self::Key) -> Result<(), Self::Err> {
        pyo3::Python::attach(|py| -> CryptographyResult<()> {
            sign::verify_signature_with_signature_algorithm(
                py,
                key.bind(py).clone(),
                &cert.signature_alg,
                cert.signature.as_bytes(),
                &asn1::write_single(&cert.tbs_cert)?,
            )
        })
    }

    fn clone_public_key(key: &Self::Key) -> Self::Key {
        pyo3::Python::attach(|py| key.clone_ref(py))
    }

    fn clone_extra(extra: &Self::CertificateExtra) -> Self::CertificateExtra {
        pyo3::Python::attach(|py| extra.clone_ref(py))
    }
}

pyo3::create_exception!(
    cryptography.hazmat.bindings._rust.x509,
    VerificationError,
    pyo3::exceptions::PyException
);

macro_rules! policy_builder_set_once_check {
    ($self: ident, $property: ident, $human_readable_name: literal) => {
        if $self.$property.is_some() {
            return Err(CryptographyError::from(
                pyo3::exceptions::PyValueError::new_err(concat!(
                    "The ",
                    $human_readable_name,
                    " may only be set once."
                )),
            ));
        }
    };
}

#[pyo3::pyclass(frozen, module = "cryptography.x509.verification")]
pub(crate) struct PolicyBuilder {
    time: Option<asn1::DateTime>,
    store: Option<pyo3::Py<PyStore>>,
    max_chain_depth: Option<u8>,
    ca_ext_policy: Option<pyo3::Py<PyExtensionPolicy>>,
    ee_ext_policy: Option<pyo3::Py<PyExtensionPolicy>>,
}

impl PolicyBuilder {
    fn py_clone(&self, py: pyo3::Python<'_>) -> PolicyBuilder {
        PolicyBuilder {
            time: self.time.clone(),
            store: self.store.as_ref().map(|s| s.clone_ref(py)),
            max_chain_depth: self.max_chain_depth,
            ca_ext_policy: self.ca_ext_policy.as_ref().map(|p| p.clone_ref(py)),
            ee_ext_policy: self.ee_ext_policy.as_ref().map(|p| p.clone_ref(py)),
        }
    }
}

// NO-COVERAGE-START
#[pyo3::pymethods]
// NO-COVERAGE-END
impl PolicyBuilder {
    #[new]
    fn new() -> PolicyBuilder {
        PolicyBuilder {
            time: None,
            store: None,
            max_chain_depth: None,
            ca_ext_policy: None,
            ee_ext_policy: None,
        }
    }

    fn time(
        &self,
        py: pyo3::Python<'_>,
        time: pyo3::Bound<'_, pyo3::types::PyDateTime>,
    ) -> CryptographyResult<PolicyBuilder> {
        policy_builder_set_once_check!(self, time, "validation time");

        Ok(PolicyBuilder {
            time: Some(py_to_datetime(py, time)?),
            ..self.py_clone(py)
        })
    }

    fn store(
        &self,
        py: pyo3::Python<'_>,
        store: pyo3::Py<PyStore>,
    ) -> CryptographyResult<PolicyBuilder> {
        policy_builder_set_once_check!(self, store, "trust store");

        Ok(PolicyBuilder {
            store: Some(store),
            ..self.py_clone(py)
        })
    }

    fn max_chain_depth(
        &self,
        py: pyo3::Python<'_>,
        max_chain_depth: u8,
    ) -> CryptographyResult<PolicyBuilder> {
        policy_builder_set_once_check!(self, max_chain_depth, "maximum chain depth");

        Ok(PolicyBuilder {
            max_chain_depth: Some(max_chain_depth),
            ..self.py_clone(py)
        })
    }

    #[pyo3(signature = (*, ca_policy, ee_policy))]
    fn extension_policies(
        &self,
        py: pyo3::Python<'_>,
        ca_policy: pyo3::Py<PyExtensionPolicy>,
        ee_policy: pyo3::Py<PyExtensionPolicy>,
    ) -> CryptographyResult<PolicyBuilder> {
        // Enough to check one of the two, since they can only be set together.
        policy_builder_set_once_check!(self, ca_ext_policy, "extension policies");

        Ok(PolicyBuilder {
            ca_ext_policy: Some(ca_policy),
            ee_ext_policy: Some(ee_policy),
            ..self.py_clone(py)
        })
    }

    fn build_client_verifier(&self, py: pyo3::Python<'_>) -> CryptographyResult<PyClientVerifier> {
        let store = match self.store.as_ref() {
            Some(s) => s.clone_ref(py),
            None => {
                return Err(CryptographyError::from(
                    pyo3::exceptions::PyValueError::new_err(
                        "A client verifier must have a trust store.",
                    ),
                ));
            }
        };

        let time = match self.time.as_ref() {
            Some(t) => t.clone(),
            None => datetime_now(py)?,
        };

        let policy_definition = OwnedPolicyDefinition::try_new(None, |_subject| {
            PolicyDefinition::client(
                PyCryptoOps {},
                time,
                self.max_chain_depth,
                self.ca_ext_policy
                    .as_ref()
                    .map(|p| p.get().clone_inner_policy()),
                self.ee_ext_policy
                    .as_ref()
                    .map(|p| p.get().clone_inner_policy()),
            )
            .map_err(pyo3::exceptions::PyValueError::new_err)
        })?;

        let py_policy = PyPolicy {
            policy_definition,
            subject: py.None(),
        };

        Ok(PyClientVerifier {
            py_policy: pyo3::Py::new(py, py_policy)?,
            store,
        })
    }

    fn build_server_verifier(
        &self,
        py: pyo3::Python<'_>,
        subject: pyo3::Py<pyo3::PyAny>,
    ) -> CryptographyResult<PyServerVerifier> {
        let store = match self.store.as_ref() {
            Some(s) => s.clone_ref(py),
            None => {
                return Err(CryptographyError::from(
                    pyo3::exceptions::PyValueError::new_err(
                        "A server verifier must have a trust store.",
                    ),
                ));
            }
        };

        let time = match self.time.as_ref() {
            Some(t) => t.clone(),
            None => datetime_now(py)?,
        };
        let subject_owner = build_subject_owner(py, &subject)?;

        let policy_definition =
            OwnedPolicyDefinition::try_new(Some(subject_owner), |subject_owner| {
                let subject = build_subject(
                    py,
                    subject_owner
                        .as_ref()
                        .expect("subject_owner for ServerVerifier can not be None"),
                )?;

                PolicyDefinition::server(
                    PyCryptoOps {},
                    subject,
                    time,
                    self.max_chain_depth,
                    self.ca_ext_policy
                        .as_ref()
                        .map(|p| p.get().clone_inner_policy()),
                    self.ee_ext_policy
                        .as_ref()
                        .map(|p| p.get().clone_inner_policy()),
                )
                .map_err(pyo3::exceptions::PyValueError::new_err)
            })?;

        let py_policy = PyPolicy {
            policy_definition,
            subject,
        };

        Ok(PyServerVerifier {
            py_policy: pyo3::Py::new(py, py_policy)?,
            store,
        })
    }
}

type PyCryptoPolicyDefinition<'a> = PolicyDefinition<'a, PyCryptoOps>;

/// This enum exists solely to provide heterogeneously typed ownership for `OwnedPolicyDefinition`.
enum SubjectOwner {
    // TODO: Switch this to `Py<PyString>` once Pyo3's `to_str()` preserves a
    // lifetime relationship between an a `PyString` and its borrowed `&str`
    // reference in all limited API builds. PyO3 can't currently do that in
    // older limited API builds because it needs `PyUnicode_AsUTF8AndSize` to do
    // so, which was only stabilized with 3.10.
    DNSName(String),
    IPAddress(pyo3::Py<pyo3::types::PyBytes>),
}

self_cell::self_cell!(
    struct OwnedPolicyDefinition {
        owner: Option<SubjectOwner>,

        #[covariant]
        dependent: PyCryptoPolicyDefinition,
    }
);

#[pyo3::pyclass(
    frozen,
    name = "VerifiedClient",
    module = "cryptography.hazmat.bindings._rust.x509"
)]
pub(crate) struct PyVerifiedClient {
    #[pyo3(get)]
    subjects: Option<pyo3::Py<pyo3::PyAny>>,
    #[pyo3(get)]
    chain: pyo3::Py<pyo3::types::PyList>,
}

#[pyo3::pyclass(
    frozen,
    name = "ClientVerifier",
    module = "cryptography.hazmat.bindings._rust.x509"
)]
pub(crate) struct PyClientVerifier {
    #[pyo3(get, name = "policy")]
    py_policy: pyo3::Py<PyPolicy>,
    #[pyo3(get)]
    store: pyo3::Py<PyStore>,
}

impl PyClientVerifier {
    fn as_policy_def(&self) -> &PyCryptoPolicyDefinition<'_> {
        self.py_policy.get().policy_definition.borrow_dependent()
    }
}

#[pyo3::pymethods]
impl PyClientVerifier {
    fn verify(
        &self,
        py: pyo3::Python<'_>,
        leaf: pyo3::Py<PyCertificate>,
        intermediates: Vec<pyo3::Py<PyCertificate>>,
    ) -> CryptographyResult<PyVerifiedClient> {
        let policy = Policy::new(self.as_policy_def(), self.py_policy.clone_ref(py));
        let store = self.store.get();

        let intermediates = intermediates
            .iter()
            .map(|i| VerificationCertificate::new(i.get().raw.borrow_dependent(), i.clone_ref(py)))
            .collect::<Vec<_>>();

        let v = VerificationCertificate::new(leaf.get().raw.borrow_dependent(), leaf.clone_ref(py));

        let chain = cryptography_x509_verification::verify(
            &v,
            &intermediates,
            &policy,
            store.raw.borrow_dependent(),
        )
        .or_else(|e| handle_validation_error(py, e))?;

        let py_chain = pyo3::types::PyList::empty(py);
        for c in &chain {
            py_chain.append(c.extra())?;
        }

        // NOTE: The `unwrap()` cannot fail, since the underlying policy
        // enforces the well-formedness of the extension set.
        let subjects = match &chain[0]
            .certificate()
            .extensions()
            .ok()
            .unwrap()
            .get_extension(&SUBJECT_ALTERNATIVE_NAME_OID)
        {
            Some(leaf_san) => {
                let leaf_gns = leaf_san.value::<SubjectAlternativeName<'_>>()?;
                Some(parse_general_names(py, &leaf_gns)?.unbind())
            }
            None => None,
        };

        Ok(PyVerifiedClient {
            subjects,
            chain: py_chain.unbind(),
        })
    }
}

#[pyo3::pyclass(
    frozen,
    name = "ServerVerifier",
    module = "cryptography.hazmat.bindings._rust.x509"
)]
pub(crate) struct PyServerVerifier {
    #[pyo3(get, name = "policy")]
    py_policy: pyo3::Py<PyPolicy>,
    #[pyo3(get)]
    store: pyo3::Py<PyStore>,
}

impl PyServerVerifier {
    fn as_policy_def(&self) -> &PyCryptoPolicyDefinition<'_> {
        self.py_policy.get().policy_definition.borrow_dependent()
    }
}

#[pyo3::pymethods]
impl PyServerVerifier {
    fn verify<'p>(
        &self,
        py: pyo3::Python<'p>,
        leaf: pyo3::Py<PyCertificate>,
        intermediates: Vec<pyo3::Py<PyCertificate>>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyList>> {
        let policy = Policy::new(self.as_policy_def(), self.py_policy.clone_ref(py));
        let store = self.store.get();

        let intermediates = intermediates
            .iter()
            .map(|i| VerificationCertificate::new(i.get().raw.borrow_dependent(), i.clone_ref(py)))
            .collect::<Vec<_>>();

        let v = VerificationCertificate::new(leaf.get().raw.borrow_dependent(), leaf.clone_ref(py));

        let chain = cryptography_x509_verification::verify(
            &v,
            &intermediates,
            &policy,
            store.raw.borrow_dependent(),
        )
        .or_else(|e| handle_validation_error(py, e))?;

        let result = pyo3::types::PyList::empty(py);
        for c in chain {
            result.append(c.extra())?;
        }
        Ok(result)
    }
}

fn build_subject_owner(
    py: pyo3::Python<'_>,
    subject: &pyo3::Py<pyo3::PyAny>,
) -> pyo3::PyResult<SubjectOwner> {
    let subject = subject.bind(py);

    if subject.is_instance(&types::DNS_NAME.get(py)?)? {
        let value = subject
            .getattr(pyo3::intern!(py, "value"))?
            // TODO: switch this to borrowing the string (using Bound::to_str) once our
            // minimum Python version is 3.10
            .extract::<String>()?;
        Ok(SubjectOwner::DNSName(value))
    } else if subject.is_instance(&types::IP_ADDRESS.get(py)?)? {
        let value = subject
            .getattr(pyo3::intern!(py, "_packed"))?
            .call0()?
            .cast::<pyo3::types::PyBytes>()?
            .clone();
        Ok(SubjectOwner::IPAddress(value.unbind()))
    } else {
        Err(pyo3::exceptions::PyTypeError::new_err(
            "unsupported subject type",
        ))
    }
}

/// Whether `s` is an IPv4 address in one of the non-canonical forms that
/// `inet_aton` (and therefore `getaddrinfo`) accepts: 1-4 dot-separated
/// parts, each decimal, octal (leading `0`), or hex (`0x` prefix), where
/// the last part fills the remaining bytes (e.g. `192.513`, `0xc0.0.2.1`,
/// `3221225985` are all 192.0.2.1). A caller resolving such a name reaches
/// that address, so it must not be matched as a DNS name either.
fn is_inet_aton_ipv4(s: &str) -> bool {
    fn parse_part(part: &str) -> Option<u64> {
        let (digits, radix) = if let Some(hex) = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
        {
            (hex, 16)
        } else if part.len() > 1 && part.starts_with('0') {
            (part, 8)
        } else {
            (part, 10)
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        u64::from_str_radix(digits, radix).ok()
    }

    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 4 {
        return false;
    }
    let mut values = Vec::with_capacity(parts.len());
    for part in &parts {
        match parse_part(part) {
            Some(v) => values.push(v),
            None => return false,
        }
    }
    // All but the last part are single bytes; the last part fills the
    // remaining bytes.
    let (last, head) = values.split_last().unwrap();
    if head.iter().any(|&v| v > 0xff) {
        return false;
    }
    *last < (1u64 << (8 * (5 - values.len())))
}

fn build_subject<'a>(
    py: pyo3::Python<'_>,
    subject: &'a SubjectOwner,
) -> pyo3::PyResult<Subject<'a>> {
    match subject {
        SubjectOwner::DNSName(dns_name) => {
            // An IP address literal is not a host name (RFC 1123 2.1). Matching
            // one against DNS SANs would let e.g. `*.0.2.1` match `192.0.2.1`,
            // and DNS SANs are not checked against IP name constraints. The
            // same applies to non-canonical IPv4 forms (e.g. `0xc0.0.2.1`)
            // that resolvers still read as an address.
            if IPAddress::from_str(dns_name).is_some() || is_inet_aton_ipv4(dns_name) {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "IP addresses must be passed as an IPAddress subject, not a DNSName",
                ));
            }
            let dns_name = DNSName::new(dns_name)
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid domain name"))?;

            Ok(Subject::DNS(dns_name))
        }
        SubjectOwner::IPAddress(ip_addr) => {
            let ip_addr = IPAddress::from_bytes(ip_addr.as_bytes(py))
                .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("invalid IP address"))?;

            Ok(Subject::IP(ip_addr))
        }
    }
}

fn handle_validation_error<T>(
    py: pyo3::Python<'_>,
    e: cryptography_x509_verification::ValidationError<'_, PyCryptoOps>,
) -> CryptographyResult<T> {
    let mut msg = format!("validation failed: {e}");
    if let Some(cert) = e.certificate() {
        let cert_repr = cert.extra().bind(py).repr()?;
        msg = format!("{msg} (encountered processing {cert_repr})");
    }

    Err(CryptographyError::from(VerificationError::new_err(msg)))
}

type PyCryptoOpsStore<'a> = Store<'a, PyCryptoOps>;

self_cell::self_cell!(
    struct RawPyStore {
        owner: Vec<pyo3::Py<PyCertificate>>,

        #[covariant]
        dependent: PyCryptoOpsStore,
    }
);

// NO-COVERAGE-START
#[pyo3::pyclass(
    frozen,
    name = "Store",
    module = "cryptography.hazmat.bindings._rust.x509"
)]
// NO-COVERAGE-END
pub(crate) struct PyStore {
    raw: RawPyStore,
}

#[pyo3::pymethods]
impl PyStore {
    #[new]
    fn new(py: pyo3::Python<'_>, certs: Vec<pyo3::Py<PyCertificate>>) -> pyo3::PyResult<Self> {
        if certs.is_empty() {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "can't create an empty store",
            ));
        }
        Ok(Self {
            raw: RawPyStore::new(certs, |v| {
                Store::new(v.iter().map(|t| {
                    VerificationCertificate::new(t.get().raw.borrow_dependent(), t.clone_ref(py))
                }))
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{is_inet_aton_ipv4, PyCryptoOps};

    #[test]
    fn test_is_inet_aton_ipv4() {
        for s in [
            "192.0.2.1",
            "192.0.2.01",
            "0xc0.0.2.1",
            "0300.0.2.1",
            "192.513",
            "192.0.513",
            "3221225985",
            "0xc0000201",
            "127.1",
            "0",
        ] {
            assert!(is_inet_aton_ipv4(s), "{s}");
        }
        for s in [
            "cryptography.io",
            "192.0.2.256",
            "192.65536",
            "4294967296",
            "08.0.0.1",
            "1.2.3.4.5",
            "1..2.3",
            "0x",
            "123.example",
            "",
        ] {
            assert!(!is_inet_aton_ipv4(s), "{s}");
        }
    }

    #[test]
    fn test_crypto_ops_clone() {
        // Just for coverage.
        // The trait is needed to be able to clone ExtensionPolicy<'_, PyCryptoOps>.
        let _ = PyCryptoOps {}.clone();
    }
}
