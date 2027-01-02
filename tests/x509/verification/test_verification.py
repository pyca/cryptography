# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

import datetime
import os
import typing
from functools import lru_cache
from ipaddress import IPv4Address, IPv6Address
from typing import Optional

import pytest

from cryptography import x509
from cryptography.hazmat._oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ExtensionType
from cryptography.x509.general_name import DNSName, IPAddress
from cryptography.x509.oid import NameOID
from cryptography.x509.verification import (
    Criticality,
    ExtensionPolicy,
    Policy,
    PolicyBuilder,
    Store,
    VerificationError,
)
from tests.utils import load_vectors_from_file
from tests.x509.test_x509 import _load_cert

WEBPKI_MINIMUM_RSA_MODULUS = 2048


@lru_cache(maxsize=1)
def dummy_store() -> Store:
    cert = _load_cert(
        os.path.join("x509", "cryptography.io.pem"),
        x509.load_pem_x509_certificate,
    )
    return Store([cert])


class TestPolicyBuilder:
    def test_time_already_set(self):
        with pytest.raises(ValueError):
            PolicyBuilder().time(datetime.datetime.now()).time(
                datetime.datetime.now()
            )

    def test_store_already_set(self):
        with pytest.raises(ValueError):
            PolicyBuilder().store(dummy_store()).store(dummy_store())

    def test_max_chain_depth_already_set(self):
        with pytest.raises(ValueError):
            PolicyBuilder().max_chain_depth(8).max_chain_depth(9)

    def test_ipaddress_subject(self):
        verifier = (
            PolicyBuilder()
            .store(dummy_store())
            .build_server_verifier(IPAddress(IPv4Address("0.0.0.0")))
        )
        assert verifier.policy.subject == IPAddress(IPv4Address("0.0.0.0"))

    def test_dnsname_subject(self):
        verifier = (
            PolicyBuilder()
            .store(dummy_store())
            .build_server_verifier(DNSName("cryptography.io"))
        )
        assert verifier.policy.subject == DNSName("cryptography.io")

    def test_dnsname_subject_ip_address(self):
        with pytest.raises(ValueError, match="IPAddress subject"):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                DNSName("192.0.2.1")
            )

    def test_subject_bad_types(self):
        # Subject must be a supported GeneralName type
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                typing.cast(typing.Any, "cryptography.io")
            )
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                typing.cast(typing.Any, "0.0.0.0")
            )
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                typing.cast(typing.Any, IPv4Address("0.0.0.0"))
            )
        with pytest.raises(TypeError):
            PolicyBuilder().store(dummy_store()).build_server_verifier(
                typing.cast(typing.Any, None)
            )

    def test_builder_pattern(self):
        now = datetime.datetime.now().replace(microsecond=0)
        store = dummy_store()
        max_chain_depth = 16

        builder = PolicyBuilder()
        builder = builder.time(now)
        builder = builder.store(store)
        builder = builder.max_chain_depth(max_chain_depth)

        subject = DNSName("cryptography.io")
        verifier = builder.build_server_verifier(subject)
        assert verifier.policy.subject == subject
        assert verifier.policy.validation_time == now
        assert verifier.policy.max_chain_depth == max_chain_depth

        assert (
            verifier.policy.extended_key_usage
            == ExtendedKeyUsageOID.SERVER_AUTH
        )
        assert (
            verifier.policy.minimum_rsa_modulus == WEBPKI_MINIMUM_RSA_MODULUS
        )
        assert verifier.store == store

    def test_build_server_verifier_missing_store(self):
        with pytest.raises(
            ValueError, match="A server verifier must have a trust store"
        ):
            PolicyBuilder().build_server_verifier(DNSName("cryptography.io"))


class TestStore:
    def test_store_rejects_empty_list(self):
        with pytest.raises(ValueError):
            Store([])

    def test_store_rejects_non_certificates(self):
        with pytest.raises(TypeError):
            Store([typing.cast(typing.Any, "not a cert")])


class TestClientVerifier:
    def test_build_client_verifier_missing_store(self):
        with pytest.raises(
            ValueError, match="A client verifier must have a trust store"
        ):
            PolicyBuilder().build_client_verifier()

    def test_verify(self):
        # expires 2018-11-16 01:15:03 UTC
        leaf = _load_cert(
            os.path.join("x509", "cryptography.io.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        validation_time = datetime.datetime.fromisoformat(
            "2018-11-16T00:00:00+00:00"
        )
        max_chain_depth = 16

        builder = PolicyBuilder().store(store)
        builder = builder.time(validation_time).max_chain_depth(
            max_chain_depth
        )
        verifier = builder.build_client_verifier()

        assert verifier.policy.subject is None
        assert verifier.policy.validation_time == validation_time.replace(
            tzinfo=None
        )
        assert verifier.policy.max_chain_depth == max_chain_depth

        assert (
            verifier.policy.extended_key_usage
            == ExtendedKeyUsageOID.CLIENT_AUTH
        )
        assert (
            verifier.policy.minimum_rsa_modulus == WEBPKI_MINIMUM_RSA_MODULUS
        )
        assert verifier.store is store

        verified_client = verifier.verify(leaf, [])
        assert verified_client.chain == [leaf]

        assert verified_client.subjects is not None
        assert x509.DNSName("www.cryptography.io") in verified_client.subjects
        assert x509.DNSName("cryptography.io") in verified_client.subjects
        assert len(verified_client.subjects) == 2

    def test_verify_fails_renders_oid(self):
        leaf = _load_cert(
            os.path.join("x509", "custom", "ekucrit-testuser-cert.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        validation_time = datetime.datetime.fromisoformat(
            "2024-06-26T00:00:00+00:00"
        )

        builder = PolicyBuilder().store(store)
        builder = builder.time(validation_time)
        verifier = builder.build_client_verifier()

        pattern = (
            r"invalid extension: extendedKeyUsage \(2\.5\.29\.37\): "
            r"Certificate extension has incorrect criticality"
        )
        with pytest.raises(
            VerificationError,
            match=pattern,
        ):
            verifier.verify(leaf, [])


class TestServerVerifier:
    @pytest.mark.parametrize(
        ("validation_time", "valid"),
        [
            # 03:15:02 UTC+2, or 1 second before expiry in UTC
            ("2018-11-16T03:15:02+02:00", True),
            # 00:15:04 UTC-1, or 1 second after expiry in UTC
            ("2018-11-16T00:15:04-01:00", False),
        ],
    )
    def test_verify_tz_aware(self, validation_time, valid):
        # expires 2018-11-16 01:15:03 UTC
        leaf = _load_cert(
            os.path.join("x509", "cryptography.io.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        builder = PolicyBuilder().store(store)
        builder = builder.time(
            datetime.datetime.fromisoformat(validation_time)
        )
        verifier = builder.build_server_verifier(DNSName("cryptography.io"))

        if valid:
            assert verifier.verify(leaf, []) == [leaf]
        else:
            with pytest.raises(
                x509.verification.VerificationError,
                match="cert is not valid at validation time",
            ):
                verifier.verify(leaf, [])

    def test_error_message(self):
        # expires 2018-11-16 01:15:03 UTC
        leaf = _load_cert(
            os.path.join("x509", "cryptography.io.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])

        builder = PolicyBuilder().store(store)
        verifier = builder.build_server_verifier(DNSName("cryptography.io"))

        with pytest.raises(
            x509.verification.VerificationError,
            match=r"<Certificate\(subject=.*?CN=www.cryptography.io.*?\)>",
        ):
            verifier.verify(leaf, [])


SUPPORTED_EXTENSION_TYPES = (
    x509.AuthorityInformationAccess,
    x509.AuthorityKeyIdentifier,
    x509.SubjectKeyIdentifier,
    x509.KeyUsage,
    x509.SubjectAlternativeName,
    x509.BasicConstraints,
    x509.NameConstraints,
    x509.ExtendedKeyUsage,
)


class TestCustomExtensionPolicies:
    leaf = _load_cert(
        os.path.join("x509", "cryptography.io.pem"),
        x509.load_pem_x509_certificate,
    )
    ca = _load_cert(
        os.path.join("x509", "rapidssl_sha256_ca_g3.pem"),
        x509.load_pem_x509_certificate,
    )
    store = Store([ca])
    validation_time = datetime.datetime.fromisoformat(
        "2018-11-16T00:00:00+00:00"
    )

    def test_builder_methods(self):
        ext_policy = ExtensionPolicy.permit_all()
        ext_policy = ext_policy.require_not_present(x509.BasicConstraints)

        def ensure_duplicate_ext_throws(method, *args):
            oid_str = x509.BasicConstraints.oid.dotted_string
            with pytest.raises(
                ValueError,
                match="ExtensionPolicy already configured for"
                f" extension with OID {oid_str}",
            ):
                method(ext_policy, x509.BasicConstraints, *args)

        ensure_duplicate_ext_throws(ExtensionPolicy.require_not_present)
        ensure_duplicate_ext_throws(
            ExtensionPolicy.may_be_present, Criticality.AGNOSTIC, None
        )
        ensure_duplicate_ext_throws(
            ExtensionPolicy.require_present, Criticality.AGNOSTIC, None
        )

        with pytest.raises(TypeError):

            class _Extension:
                pass

            ext_policy.require_present(
                typing.cast(typing.Any, _Extension),
                Criticality.AGNOSTIC,
                None,
            )

    def test_arbitrary_extension_supported(self):
        # Extension types that aren't among the handful with built-in
        # validators can still be added to a policy. See GH #14850.
        for extension_type in (x509.Admissions, x509.CertificatePolicies):
            ext_policy = ExtensionPolicy.permit_all()
            ext_policy.may_be_present(
                extension_type, Criticality.AGNOSTIC, None
            )
            ext_policy.require_present(
                extension_type, Criticality.AGNOSTIC, None
            )
            ext_policy.require_not_present(extension_type)

    @staticmethod
    def _chain_with_leaf_extension(leaf_extension, critical=True):
        # Builds a (ca, leaf) chain where the leaf additionally carries the
        # given extension. Used to exercise extensions that aren't among those
        # with a built-in validator. See GH #14850.
        ca_key = ec.generate_private_key(ec.SECP256R1())
        leaf_key = ec.generate_private_key(ec.SECP256R1())

        not_before = datetime.datetime(2024, 1, 1)
        not_after = datetime.datetime(2034, 1, 1)
        validation_time = datetime.datetime(2025, 1, 1)

        ca_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]
        )
        ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )

        leaf_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]
        )
        leaf = (
            x509.CertificateBuilder()
            .subject_name(leaf_name)
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.com")]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=False,
            )
            .add_extension(leaf_extension, critical=critical)
            .sign(ca_key, hashes.SHA256())
        )

        return ca, leaf, validation_time

    def test_critical_unaccounted_extension_fails(self):
        ca, leaf, validation_time = self._chain_with_leaf_extension(
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        x509.ObjectIdentifier("1.2.3.4"), None
                    )
                ]
            )
        )
        builder = PolicyBuilder().store(Store([ca])).time(validation_time)
        with pytest.raises(
            VerificationError,
            match="unaccounted-for critical extensions",
        ):
            builder.build_client_verifier().verify(leaf, [])

    def test_critical_extension_accounted_for(self):
        ca, leaf, validation_time = self._chain_with_leaf_extension(
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        x509.ObjectIdentifier("1.2.3.4"), None
                    )
                ]
            )
        )

        seen = []

        def validator(policy, cert, ext):
            assert isinstance(policy, Policy)
            assert isinstance(cert, x509.Certificate)
            assert isinstance(ext, x509.CertificatePolicies)
            seen.append(ext)

        ee_policy = ExtensionPolicy.webpki_defaults_ee().require_present(
            x509.CertificatePolicies, Criticality.CRITICAL, validator
        )
        builder = (
            PolicyBuilder()
            .store(Store([ca]))
            .time(validation_time)
            .extension_policies(
                ca_policy=ExtensionPolicy.webpki_defaults_ca(),
                ee_policy=ee_policy,
            )
        )
        builder.build_client_verifier().verify(leaf, [])
        assert len(seen) == 1

    def test_unparseable_extension_passed_as_unrecognized(self):
        # An extension whose value can't be parsed into a known Python object
        # is delivered to the validator callback as an UnrecognizedExtension,
        # rather than as None.
        custom_oid = x509.ObjectIdentifier("1.2.3.4.5.6.7.8")
        ca, leaf, validation_time = self._chain_with_leaf_extension(
            x509.UnrecognizedExtension(custom_oid, b"\x04\x03abc"),
            critical=True,
        )

        seen = []

        def validator(policy, cert, ext):
            assert isinstance(ext, x509.UnrecognizedExtension)
            assert ext.oid == custom_oid
            assert ext.value == b"\x04\x03abc"
            seen.append(ext)

        # A custom extension type carrying the OID, so it can be registered.
        class CustomExtension(x509.ExtensionType):
            oid = custom_oid

        ee_policy = ExtensionPolicy.webpki_defaults_ee().require_present(
            CustomExtension, Criticality.CRITICAL, validator
        )
        builder = (
            PolicyBuilder()
            .store(Store([ca]))
            .time(validation_time)
            .extension_policies(
                ca_policy=ExtensionPolicy.webpki_defaults_ca(),
                ee_policy=ee_policy,
            )
        )
        builder.build_client_verifier().verify(leaf, [])
        assert len(seen) == 1

    def test_additional_extension_absent(self):
        # Covers the required-but-absent handling for an additional (arbitrary)
        # extension, i.e. one without a dedicated field. self.leaf does not
        # carry this extension.
        custom_oid = x509.ObjectIdentifier("1.2.3.4.5.6.7.8")

        class CustomExtension(x509.ExtensionType):
            oid = custom_oid

        default_builder = (
            PolicyBuilder().store(self.store).time(self.validation_time)
        )

        # require_present for an absent additional extension fails.
        require_present_builder = default_builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.webpki_defaults_ee().require_present(
                CustomExtension, Criticality.AGNOSTIC, None
            ),
        )
        with pytest.raises(
            VerificationError,
            match="missing required extension",
        ):
            require_present_builder.build_client_verifier().verify(
                self.leaf, []
            )

        # may_be_present for an absent additional extension still invokes the
        # callback, with ext=None.
        seen: list[Optional[ExtensionType]] = []

        def validator(policy, cert, ext):
            assert ext is None
            seen.append(ext)

        may_be_present_builder = default_builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.webpki_defaults_ee().may_be_present(
                CustomExtension, Criticality.AGNOSTIC, validator
            ),
        )
        may_be_present_builder.build_client_verifier().verify(self.leaf, [])
        assert seen == [None]

    @staticmethod
    def _make_validator_cb(extension_type: type[ExtensionType]):
        def validator_cb(policy, cert, ext: Optional[ExtensionType]):
            assert isinstance(policy, Policy)
            assert (
                policy.validation_time
                == TestCustomExtensionPolicies.validation_time.replace(
                    tzinfo=None
                )
            )
            assert isinstance(cert, x509.Certificate)
            assert ext is None or isinstance(ext, extension_type)

        return validator_cb

    def test_require_not_present(self):
        default_ee = ExtensionPolicy.webpki_defaults_ee()
        no_basic_constraints_ee = default_ee.require_not_present(
            x509.BasicConstraints
        )

        default_builder = (
            PolicyBuilder().store(self.store).time(self.validation_time)
        )
        builder_no_basic_constraints = default_builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=no_basic_constraints_ee,
        )

        default_builder.build_client_verifier().verify(self.leaf, [])

        with pytest.raises(
            VerificationError,
            match="Certificate contains prohibited extension",
        ):
            builder_no_basic_constraints.build_client_verifier().verify(
                self.leaf, []
            )

    def test_require_present(self):
        default_builder = (
            PolicyBuilder().store(self.store).time(self.validation_time)
        )
        builder_require_subject_keyid = default_builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.webpki_defaults_ee().require_present(
                x509.SubjectKeyIdentifier,
                Criticality.AGNOSTIC,
                self._make_validator_cb(x509.SubjectKeyIdentifier),
            ),
        )
        builder_require_san = default_builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.webpki_defaults_ee().require_present(
                x509.SubjectAlternativeName,
                Criticality.AGNOSTIC,
                self._make_validator_cb(x509.SubjectAlternativeName),
            ),
        )

        default_builder.build_client_verifier().verify(self.leaf, [])
        builder_require_san.build_client_verifier().verify(self.leaf, [])

        with pytest.raises(
            VerificationError,
            match="missing required extension",
        ):
            builder_require_subject_keyid.build_client_verifier().verify(
                self.leaf, []
            )

    def test_criticality_constraints(self):
        builder = PolicyBuilder().store(self.store).time(self.validation_time)
        noncrit_key_usage_builder = builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.webpki_defaults_ee().require_present(
                x509.KeyUsage, Criticality.NON_CRITICAL, None
            ),
        )
        critical_eku_builder = builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.webpki_defaults_ee().require_present(
                x509.ExtendedKeyUsage, Criticality.CRITICAL, None
            ),
        )

        def make_pattern(name: str, extension_type: type[ExtensionType]):
            return (
                f"invalid extension: {name} "
                rf"\({extension_type.oid.dotted_string}\):"
                " Certificate extension has incorrect criticality"
            )

        builder.build_client_verifier().verify(self.leaf, [])
        with pytest.raises(
            VerificationError,
            match=make_pattern("keyUsage", x509.KeyUsage),
        ):
            noncrit_key_usage_builder.build_client_verifier().verify(
                self.leaf, []
            )
        with pytest.raises(
            VerificationError,
            match=make_pattern("extendedKeyUsage", x509.ExtendedKeyUsage),
        ):
            critical_eku_builder.build_client_verifier().verify(self.leaf, [])

    @pytest.mark.parametrize(
        "extension_type",
        SUPPORTED_EXTENSION_TYPES,
    )
    def test_custom_cb_pass(self, extension_type: type[x509.ExtensionType]):
        ca_ext_policy = ExtensionPolicy.webpki_defaults_ca()
        ee_ext_policy = ExtensionPolicy.webpki_defaults_ee()

        if extension_type is x509.SubjectAlternativeName:
            # subjectAltName must be required for server verification
            ee_ext_policy = ee_ext_policy.require_present(
                extension_type,
                Criticality.AGNOSTIC,
                self._make_validator_cb(extension_type),
            )
        else:
            ee_ext_policy = ee_ext_policy.may_be_present(
                extension_type,
                Criticality.AGNOSTIC,
                self._make_validator_cb(extension_type),
            )

        builder = PolicyBuilder().store(self.store)
        builder = builder.time(self.validation_time).max_chain_depth(16)
        builder = builder.extension_policies(
            ca_policy=ca_ext_policy, ee_policy=ee_ext_policy
        )

        builder.build_client_verifier().verify(self.leaf, [])

        path = builder.build_server_verifier(
            DNSName("cryptography.io")
        ).verify(self.leaf, [])
        assert path == [self.leaf, self.ca]

    @pytest.mark.parametrize(
        "extension_type",
        SUPPORTED_EXTENSION_TYPES,
    )
    def test_custom_cb_exception_fails_verification(self, extension_type):
        ca_ext_policy = ExtensionPolicy.webpki_defaults_ca()
        ee_ext_policy = ExtensionPolicy.webpki_defaults_ee()

        def validator(*_):
            raise ValueError("test")

        if extension_type is x509.BasicConstraints:
            # basicConstraints must be required in a ca extension policy
            ca_ext_policy = ca_ext_policy.require_present(
                extension_type,
                Criticality.AGNOSTIC,
                validator,
            )
        else:
            ca_ext_policy = ca_ext_policy.may_be_present(
                extension_type,
                Criticality.AGNOSTIC,
                validator,
            )

        builder = PolicyBuilder().store(self.store).time(self.validation_time)
        builder = builder.extension_policies(
            ca_policy=ca_ext_policy, ee_policy=ee_ext_policy
        )

        for verifier in (
            builder.build_client_verifier(),
            builder.build_server_verifier(DNSName("cryptography.io")),
        ):
            with pytest.raises(
                VerificationError,
                match="Python extension validator failed: ValueError: test",
            ):
                verifier.verify(self.leaf, [])

    def test_custom_cb_no_retval_enforced(self):
        ca_ext_policy = ExtensionPolicy.webpki_defaults_ca()
        ee_ext_policy = ExtensionPolicy.webpki_defaults_ee()

        def validator(*_):
            return False

        ee_ext_policy = ee_ext_policy.may_be_present(
            x509.ExtendedKeyUsage,
            Criticality.AGNOSTIC,
            validator,
        )

        builder = PolicyBuilder().store(self.store).time(self.validation_time)
        builder = builder.extension_policies(
            ca_policy=ca_ext_policy, ee_policy=ee_ext_policy
        )

        for verifier in (
            builder.build_client_verifier(),
            builder.build_server_verifier(DNSName("cryptography.io")),
        ):
            with pytest.raises(
                VerificationError,
                match=r"Python validator must return None\.",
            ):
                verifier.verify(self.leaf, [])

    def test_no_subject_alt_name(self):
        leaf = _load_cert(
            os.path.join("x509", "custom", "no_sans.pem"),
            x509.load_pem_x509_certificate,
        )

        store = Store([leaf])
        validation_time = datetime.datetime.fromisoformat(
            "2025-04-14T00:00:00+00:00"
        )

        builder = PolicyBuilder().store(store)
        builder = builder.time(validation_time)

        with pytest.raises(
            VerificationError,
            match="missing required extension",
        ):
            builder.build_client_verifier().verify(leaf, [])
        with pytest.raises(
            VerificationError,
            match="missing required extension",
        ):
            builder.build_server_verifier(DNSName("example.com")).verify(
                leaf, []
            )

        builder = builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ExtensionPolicy.permit_all(),
        )

        verified_client = builder.build_client_verifier().verify(leaf, [])
        assert verified_client.subjects is None

        # Trying to build a ServerVerifier with an EE ExtensionPolicy
        # that doesn't require SAN extension must fail.
        with pytest.raises(
            ValueError,
            match=(
                r"An EE extension policy used for server verification"
                r" must require the subjectAltName extension to be present\."
            ),
        ):
            builder.build_server_verifier(DNSName("example.com"))

    def test_ca_ext_policy_must_require_basic_constraints(self):
        ca_policies = [
            ExtensionPolicy.webpki_defaults_ca().require_not_present(
                x509.BasicConstraints
            ),
            ExtensionPolicy.webpki_defaults_ca().may_be_present(
                x509.BasicConstraints, Criticality.AGNOSTIC, None
            ),
        ]

        for ca_policy in ca_policies:
            builder = (
                PolicyBuilder().store(self.store).time(self.validation_time)
            )
            builder = builder.extension_policies(
                ca_policy=ca_policy,
                ee_policy=ExtensionPolicy.webpki_defaults_ee(),
            )
            pattern = (
                "A CA extension policy must require the"
                " basicConstraints extension to be present."
            )
            with pytest.raises(
                ValueError,
                match=pattern,
            ):
                builder.build_server_verifier(DNSName("example.com"))
            with pytest.raises(
                ValueError,
                match=pattern,
            ):
                builder.build_client_verifier()

    def test_wrong_subject_alt_name(self):
        ee_extension_policy = (
            ExtensionPolicy.webpki_defaults_ee().require_present(
                x509.SubjectAlternativeName, Criticality.AGNOSTIC, None
            )
        )
        builder = PolicyBuilder().store(self.store)
        builder = builder.time(self.validation_time)
        builder = builder.extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(),
            ee_policy=ee_extension_policy,
        )

        builder.build_client_verifier().verify(self.leaf, [])

        # For ServerVerifier, SAN must be matched against the subject
        # even if the extension policy permits any SANs.
        with pytest.raises(
            VerificationError,
            match=r"leaf certificate has no matching subjectAltName for "
            r"wrong\.io \(",
        ):
            builder.build_server_verifier(DNSName("wrong.io")).verify(
                self.leaf, []
            )
        with pytest.raises(
            VerificationError,
            match=r"leaf certificate has no matching subjectAltName for "
            r"2001:db8::1 \(",
        ):
            builder.build_server_verifier(
                IPAddress(IPv6Address("2001:db8::1"))
            ).verify(self.leaf, [])


class TestNameConstraints:
    validation_time = datetime.datetime(2025, 1, 1)
    dirname = x509.DirectoryName(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PyCA")])
    )

    @classmethod
    def _build_chain(cls, name_constraints, leaf_sans, *, nc_critical):
        # Builds a (ca, leaf) chain where the CA carries the given
        # nameConstraints extension and the leaf the given SANs.
        ca_key = ec.generate_private_key(ec.SECP256R1())
        leaf_key = ec.generate_private_key(ec.SECP256R1())

        not_before = datetime.datetime(2024, 1, 1)
        not_after = datetime.datetime(2034, 1, 1)

        ca_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]
        )
        ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(name_constraints, critical=nc_critical)
            .sign(ca_key, hashes.SHA256())
        )

        leaf = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]
                )
            )
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.SubjectAlternativeName(leaf_sans), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_key.public_key()
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        return ca, leaf

    def _verifier(self, ca):
        builder = PolicyBuilder().store(Store([ca]))
        builder = builder.time(self.validation_time)
        return builder.build_client_verifier()

    @pytest.mark.parametrize("subtree", ["permitted", "excluded"])
    def test_critical_dirname_constraint_rejected(self, subtree):
        # Per RFC 5280 4.2.1.10, directoryName constraints apply to the
        # subject field as well as directoryName SANs, and an application
        # that cannot process a constraint in a critical nameConstraints
        # extension must reject the certificate. We don't implement
        # directoryName matching, so a critical extension containing a
        # directoryName constraint is rejected outright.
        ca, leaf = self._build_chain(
            x509.NameConstraints(
                permitted_subtrees=(
                    [self.dirname] if subtree == "permitted" else None
                ),
                excluded_subtrees=(
                    [self.dirname] if subtree == "excluded" else None
                ),
            ),
            [x509.DNSName("example.com")],
            nc_critical=True,
        )
        with pytest.raises(
            VerificationError,
            match="critical nameConstraints extension contains an "
            "unsupported directoryName constraint",
        ):
            self._verifier(ca).verify(leaf, [])

    def test_critical_supported_constraint_ok(self):
        # A critical nameConstraints extension without directoryName
        # constraints is processed normally.
        ca, leaf = self._build_chain(
            x509.NameConstraints(
                permitted_subtrees=[x509.DNSName("example.com")],
                excluded_subtrees=None,
            ),
            [x509.DNSName("example.com")],
            nc_critical=True,
        )
        self._verifier(ca).verify(leaf, [])

    def test_noncritical_dirname_constraint_with_dirname_san(self):
        # A non-critical directoryName constraint isn't rejected outright,
        # but evaluating it against a directoryName SAN is still
        # unsupported.
        ca, leaf = self._build_chain(
            x509.NameConstraints(
                permitted_subtrees=[self.dirname], excluded_subtrees=None
            ),
            [x509.DNSName("example.com"), self.dirname],
            nc_critical=False,
        )
        with pytest.raises(
            VerificationError, match="unsupported name constraint"
        ):
            self._verifier(ca).verify(leaf, [])

    def test_noncritical_dirname_constraint_ignored(self):
        # A non-critical directoryName constraint is ignored when no SAN
        # is a directoryName.
        ca, leaf = self._build_chain(
            x509.NameConstraints(
                permitted_subtrees=[self.dirname], excluded_subtrees=None
            ),
            [x509.DNSName("example.com")],
            nc_critical=False,
        )
        self._verifier(ca).verify(leaf, [])

    @staticmethod
    def _raw_dns_constraint(subtree, *, minimum=None, maximum=None):
        # x509.NameConstraints can't express a GeneralSubtree's minimum or
        # maximum, so encode the extension by hand.
        def tlv(tag, value):
            assert len(value) < 128
            return bytes([tag, len(value)]) + value

        assert minimum is None or 0 < minimum < 128
        assert maximum is None or 0 <= maximum < 128
        body = tlv(0x82, b"example.com")
        if minimum is not None:
            body += tlv(0x80, bytes([minimum]))
        if maximum is not None:
            body += tlv(0x81, bytes([maximum]))
        tag = 0xA0 if subtree == "permitted" else 0xA1
        return x509.UnrecognizedExtension(
            x509.oid.ExtensionOID.NAME_CONSTRAINTS,
            tlv(0x30, tlv(tag, tlv(0x30, body))),
        )

    @pytest.mark.parametrize("subtree", ["permitted", "excluded"])
    @pytest.mark.parametrize(
        ("minimum", "maximum"), [(1, None), (None, 0), (1, 2)]
    )
    def test_critical_base_distance_rejected(self, subtree, minimum, maximum):
        # RFC 5280 4.2.1.10 requires an application that encounters a
        # critical name constraints extension with a non-zero minimum, or
        # any maximum, to process those fields or reject the certificate.
        ca, leaf = self._build_chain(
            self._raw_dns_constraint(
                subtree, minimum=minimum, maximum=maximum
            ),
            [x509.DNSName("a.example.com")],
            nc_critical=True,
        )
        with pytest.raises(
            VerificationError,
            match="critical nameConstraints extension contains an "
            "unsupported minimum or maximum",
        ):
            self._verifier(ca).verify(leaf, [])

    def test_noncritical_base_distance_ignored(self):
        # A non-critical extension may be partially ignored, so its
        # minimum and maximum are ignored and the base is still applied.
        ca, leaf = self._build_chain(
            self._raw_dns_constraint("permitted", maximum=0),
            [x509.DNSName("a.example.com")],
            nc_critical=False,
        )
        self._verifier(ca).verify(leaf, [])

        ca, leaf = self._build_chain(
            self._raw_dns_constraint("permitted", maximum=0),
            [x509.DNSName("a.example.org")],
            nc_critical=False,
        )
        with pytest.raises(
            VerificationError, match="no permitted name constraints matched"
        ):
            self._verifier(ca).verify(leaf, [])


class TestRSAKeySize:
    @pytest.mark.skip_fips(reason="Unsupported key size in FIPS mode.")
    @pytest.mark.parametrize("key_size", [2040, 2047])
    def test_undersized_rsa_issuer_rejected(self, key_size):
        # The DER encoding of both of these moduli is 256 bytes long
        # (2040 bits with a leading zero byte), so the key size check
        # must count bits rather than encoded bytes.
        ca_key = load_vectors_from_file(
            os.path.join("x509", "custom", "ca", f"rsa_{key_size}_key.pem"),
            lambda pemfile: serialization.load_pem_private_key(
                pemfile.read(), None
            ),
            mode="rb",
        )
        assert isinstance(ca_key, rsa.RSAPrivateKey)
        assert ca_key.key_size == key_size
        leaf_key = ec.generate_private_key(ec.SECP256R1())

        not_before = datetime.datetime(2024, 1, 1)
        not_after = datetime.datetime(2034, 1, 1)

        ca_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]
        )
        ca = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )
        leaf = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, "example.com")]
                )
            )
            .issuer_name(ca_name)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.com")]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_key.public_key()
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        verifier = (
            PolicyBuilder()
            .store(Store([ca]))
            .time(datetime.datetime(2025, 1, 1))
            .build_client_verifier()
        )
        with pytest.raises(VerificationError, match="RSA key is too weak"):
            verifier.verify(leaf, [])


class TestIssuerNotFound:
    validation_time = datetime.datetime(2025, 1, 1)
    no_issuer = (
        r"^validation failed: candidates exhausted: no issuer candidate "
        r"found for a certificate on the last attempted path$"
    )

    root_key: ec.EllipticCurvePrivateKey
    inter_key: ec.EllipticCurvePrivateKey
    leaf_key: ec.EllipticCurvePrivateKey
    other_key: ec.EllipticCurvePrivateKey
    root: x509.Certificate
    inter: x509.Certificate
    leaf: x509.Certificate
    other_root: x509.Certificate

    @staticmethod
    def _cert(subject, issuer, key, issuer_key, *, ca):
        builder = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
            )
            .issuer_name(
                x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])
            )
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime(2024, 1, 1))
            .not_valid_after(datetime.datetime(2034, 1, 1))
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None),
                critical=True,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    issuer_key.public_key()
                ),
                critical=False,
            )
        )
        if ca:
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        else:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.com")]),
                critical=False,
            )
        return builder.sign(issuer_key, hashes.SHA256())

    @classmethod
    def setup_class(cls):
        cls.root_key = ec.generate_private_key(ec.SECP256R1())
        cls.inter_key = ec.generate_private_key(ec.SECP256R1())
        cls.leaf_key = ec.generate_private_key(ec.SECP256R1())
        cls.other_key = ec.generate_private_key(ec.SECP256R1())
        cls.root = cls._cert(
            "Root", "Root", cls.root_key, cls.root_key, ca=True
        )
        cls.inter = cls._cert(
            "Intermediate", "Root", cls.inter_key, cls.root_key, ca=True
        )
        cls.leaf = cls._cert(
            "Leaf", "Intermediate", cls.leaf_key, cls.inter_key, ca=False
        )
        cls.other_root = cls._cert(
            "Other Root", "Other Root", cls.other_key, cls.other_key, ca=True
        )

    def _verify(self, anchors, leaf, intermediates):
        verifier = (
            PolicyBuilder()
            .store(Store(anchors))
            .time(self.validation_time)
            .build_server_verifier(DNSName("example.com"))
        )
        return verifier.verify(leaf, intermediates)

    def test_missing_intermediate(self):
        with pytest.raises(VerificationError, match=self.no_issuer):
            self._verify([self.root], self.leaf, [])

    def test_untrusted_root(self):
        with pytest.raises(VerificationError, match=self.no_issuer):
            self._verify([self.other_root], self.leaf, [self.inter])

    def test_untrusted_root_in_intermediates(self):
        with pytest.raises(VerificationError, match=self.no_issuer):
            self._verify([self.other_root], self.leaf, [self.inter, self.root])

    def test_untrusted_self_issued_in_intermediates(self):
        self_signed = self._cert(
            "Self", "Self", self.leaf_key, self.leaf_key, ca=False
        )
        with pytest.raises(VerificationError, match=self.no_issuer):
            self._verify([self.other_root], self_signed, [self_signed])
