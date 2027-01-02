# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


import binascii
import copy
import datetime
import json
import os

import pytest

from cryptography import x509
from cryptography.exceptions import InvalidSignature, _Reasons
from cryptography.hazmat.backends.openssl.backend import (
    backend as openssl_backend,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, slhdsa
from cryptography.hazmat.primitives.asymmetric.slhdsa import (
    SLHDSASHA2128sPrivateKey,
    SLHDSASHA2128sPublicKey,
)

from ...doubles import DummyKeySerializationEncryption
from ...utils import load_vectors_from_file, raises_unsupported_algorithm

PUBLIC_KEY_SIZE = 32
PRIVATE_KEY_SIZE = 64
SIGNATURE_SIZE = 7856


def _load_json_vectors(name):
    return load_vectors_from_file(
        os.path.join("asymmetric", "SLHDSA", name),
        json.load,
    )["tests"]


def _load_der(name):
    return load_vectors_from_file(
        os.path.join("asymmetric", "SLHDSA", name),
        lambda f: f.read(),
        mode="rb",
    )


@pytest.mark.supported(
    only_if=lambda backend: not backend.slhdsa_supported(),
    skip_message="Requires a backend without SLH-DSA support",
)
def test_slhdsa_unsupported():
    assert not slhdsa.is_supported()

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        SLHDSASHA2128sPublicKey.from_public_bytes(b"0" * PUBLIC_KEY_SIZE)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        SLHDSASHA2128sPrivateKey.from_private_bytes(b"0" * PRIVATE_KEY_SIZE)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        SLHDSASHA2128sPrivateKey.generate()


# Signing with SLH-DSA-SHA2-128s is slow, so tests share a key and a
# signature where they can. Module-scoped fixtures are set up before the
# function-scoped `backend` fixture that checks for support, so this checks
# for itself.
@pytest.fixture(scope="module")
def key():
    if not openssl_backend.slhdsa_supported():
        pytest.skip("Requires a backend with SLH-DSA support")
    return SLHDSASHA2128sPrivateKey.generate()


@pytest.fixture(scope="module")
def signature(key):
    return key.sign(b"test data")


@pytest.mark.supported(
    only_if=lambda backend: backend.slhdsa_supported(),
    skip_message="Requires a backend with SLH-DSA support",
)
class TestSLHDSASHA2128s:
    def test_is_supported(self):
        assert slhdsa.is_supported()

    def test_sign_verify(self, key, signature):
        assert len(signature) == SIGNATURE_SIZE
        key.public_key().verify(signature, b"test data")

    def test_sign_verify_with_context(self, key):
        sig = key.sign(b"", b"ctx")
        key.public_key().verify(sig, b"", b"ctx")
        with pytest.raises(InvalidSignature):
            key.public_key().verify(sig, b"", b"other ctx")
        with pytest.raises(InvalidSignature):
            key.public_key().verify(sig, b"")

    def test_empty_context_equivalence(self, key, signature):
        # An empty context and no context are the same thing.
        key.public_key().verify(signature, b"test data", b"")
        key.public_key().verify(signature, b"test data", None)

    def test_signing_is_randomized(self, key, signature):
        assert key.sign(b"test data") != signature

    def test_invalid_signature(self, key, signature):
        pub = key.public_key()
        with pytest.raises(InvalidSignature):
            pub.verify(signature, b"wrong data")
        # Malformed signatures (too short, too long, modified) are covered
        # by the ACVP sigVer vectors.

    def test_context_too_long(self, key):
        with pytest.raises(ValueError):
            key.sign(b"data", b"x" * 256)
        with pytest.raises(ValueError):
            key.public_key().verify(b"sig", b"data", b"x" * 256)

    def test_keygen_vectors(self, subtests):
        for vector in _load_json_vectors("slhdsa_sha2_128s_keygen.json"):
            with subtests.test():
                sk = binascii.unhexlify(vector["sk"])
                pk = binascii.unhexlify(vector["pk"])
                key = SLHDSASHA2128sPrivateKey.from_private_bytes(sk)
                assert key.private_bytes_raw() == sk
                assert key.public_key().public_bytes_raw() == pk
                assert (
                    key.public_key()
                    == SLHDSASHA2128sPublicKey.from_public_bytes(pk)
                )

    def test_siggen_vectors(self, subtests):
        # Signing is randomized and the ACVP randomness can't be injected, so
        # check that the expected signatures verify and that the private key
        # matches the public key.
        for vector in _load_json_vectors("slhdsa_sha2_128s_siggen.json"):
            with subtests.test():
                sk = binascii.unhexlify(vector["sk"])
                pk = binascii.unhexlify(vector["pk"])
                key = SLHDSASHA2128sPrivateKey.from_private_bytes(sk)
                assert key.public_key().public_bytes_raw() == pk
                key.public_key().verify(
                    binascii.unhexlify(vector["signature"]),
                    binascii.unhexlify(vector["message"]),
                    binascii.unhexlify(vector["context"]),
                )

    def test_sigver_vectors(self, subtests):
        for vector in _load_json_vectors("slhdsa_sha2_128s_sigver.json"):
            with subtests.test():
                pub = SLHDSASHA2128sPublicKey.from_public_bytes(
                    binascii.unhexlify(vector["pk"])
                )
                sig = binascii.unhexlify(vector["signature"])
                msg = binascii.unhexlify(vector["message"])
                ctx = binascii.unhexlify(vector["context"])
                if vector["testPassed"]:
                    pub.verify(sig, msg, ctx)
                else:
                    with pytest.raises(InvalidSignature):
                        pub.verify(sig, msg, ctx)

    def test_private_bytes_raw_round_trip(self, key):
        raw = key.private_bytes_raw()
        assert len(raw) == PRIVATE_KEY_SIZE
        assert raw == key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        key2 = SLHDSASHA2128sPrivateKey.from_private_bytes(raw)
        assert key2.private_bytes_raw() == raw
        assert key2.public_key() == key.public_key()

        pub = key.public_key()
        raw_pub = pub.public_bytes_raw()
        assert len(raw_pub) == PUBLIC_KEY_SIZE
        assert raw_pub == pub.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        # The private key ends with the public key.
        assert raw[-PUBLIC_KEY_SIZE:] == raw_pub
        pub2 = SLHDSASHA2128sPublicKey.from_public_bytes(raw_pub)
        assert pub2 == pub

    def test_from_private_bytes_inconsistent_root(self, key):
        raw = bytearray(key.private_bytes_raw())
        raw[-1] ^= 1
        with pytest.raises(ValueError):
            SLHDSASHA2128sPrivateKey.from_private_bytes(bytes(raw))

    @pytest.mark.parametrize(
        ("encoding", "encryption", "passwd", "load_func"),
        [
            (
                serialization.Encoding.PEM,
                serialization.NoEncryption(),
                None,
                serialization.load_pem_private_key,
            ),
            (
                serialization.Encoding.DER,
                serialization.NoEncryption(),
                None,
                serialization.load_der_private_key,
            ),
            (
                serialization.Encoding.PEM,
                serialization.BestAvailableEncryption(b"password"),
                b"password",
                serialization.load_pem_private_key,
            ),
            (
                serialization.Encoding.DER,
                serialization.BestAvailableEncryption(b"password"),
                b"password",
                serialization.load_der_private_key,
            ),
        ],
    )
    def test_round_trip_private_serialization(
        self, key, encoding, encryption, passwd, load_func
    ):
        serialized = key.private_bytes(
            encoding, serialization.PrivateFormat.PKCS8, encryption
        )
        loaded_key = load_func(serialized, passwd)
        assert isinstance(loaded_key, SLHDSASHA2128sPrivateKey)
        assert loaded_key.private_bytes_raw() == key.private_bytes_raw()

    @pytest.mark.parametrize(
        ("encoding", "load_func"),
        [
            (serialization.Encoding.PEM, serialization.load_pem_public_key),
            (serialization.Encoding.DER, serialization.load_der_public_key),
        ],
    )
    def test_round_trip_public_serialization(self, key, encoding, load_func):
        pub = key.public_key()
        serialized = pub.public_bytes(
            encoding, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        loaded_pub = load_func(serialized)
        assert isinstance(loaded_pub, SLHDSASHA2128sPublicKey)
        assert loaded_pub == pub

    def test_load_openssl_keys(self):
        # Keys generated by OpenSSL, to check interoperability of the
        # RFC 9909 PKCS#8 and SubjectPublicKeyInfo encodings.
        priv_der = _load_der("slhdsa_sha2_128s_priv.der")
        pub_der = _load_der("slhdsa_sha2_128s_pub.der")
        priv_pem = _load_der("slhdsa_sha2_128s_priv.pem")
        pub_pem = _load_der("slhdsa_sha2_128s_pub.pem")

        key = serialization.load_der_private_key(priv_der, None)
        assert isinstance(key, SLHDSASHA2128sPrivateKey)
        pub = serialization.load_der_public_key(pub_der)
        assert isinstance(pub, SLHDSASHA2128sPublicKey)
        assert key.public_key() == pub
        assert serialization.load_pem_private_key(priv_pem, None) is not None
        assert serialization.load_pem_public_key(pub_pem) == pub

        assert (
            key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            == priv_der
        )
        assert (
            pub.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            == pub_der
        )

    def test_certificate_with_slhdsa_public_key(self, key):
        # Certificates can carry an SLH-DSA subject public key (signing
        # certificates with SLH-DSA is not supported yet).
        issuer_key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, "slh-dsa")]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(issuer_key, None)
        )
        cert = x509.load_der_x509_certificate(
            cert.public_bytes(serialization.Encoding.DER)
        )
        assert (
            cert.public_key_algorithm_oid
            == x509.oid.PublicKeyAlgorithmOID.SLH_DSA_SHA2_128S
        )
        assert cert.public_key() == key.public_key()

    def test_csr_with_slhdsa_public_key(self, key):
        # A CSR can carry an SLH-DSA public key while being signed by another
        # key (signing with SLH-DSA is not supported yet).
        signing_key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name(
            [x509.NameAttribute(x509.NameOID.COMMON_NAME, "slh-dsa")]
        )
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(name)
            .public_key(key.public_key())
            .sign(signing_key, None)
        )
        csr = x509.load_der_x509_csr(
            csr.public_bytes(serialization.Encoding.DER)
        )
        assert csr.public_key() == key.public_key()

    def test_load_pkcs8_inconsistent_root(self):
        der = _load_der("slhdsa_sha2_128s_bad_root_priv.der")
        with pytest.raises(ValueError):
            serialization.load_der_private_key(der, None)

    @pytest.mark.parametrize(
        "path",
        [
            "slhdsa_sha2_128s_short_priv.der",
            "slhdsa_sha2_128s_params_priv.der",
        ],
    )
    def test_load_pkcs8_invalid(self, path):
        der = _load_der(path)
        with pytest.raises(ValueError):
            serialization.load_der_private_key(der, None)

    @pytest.mark.parametrize(
        "path",
        [
            "slhdsa_sha2_128s_short_pub.der",
            "slhdsa_sha2_128s_params_pub.der",
        ],
    )
    def test_load_spki_invalid(self, path):
        der = _load_der(path)
        with pytest.raises(ValueError):
            serialization.load_der_public_key(der)

    def test_invalid_length_from_public_bytes(self):
        with pytest.raises(ValueError):
            SLHDSASHA2128sPublicKey.from_public_bytes(b"a" * 31)
        with pytest.raises(ValueError):
            SLHDSASHA2128sPublicKey.from_public_bytes(b"a" * 33)

    def test_invalid_length_from_private_bytes(self):
        with pytest.raises(ValueError):
            SLHDSASHA2128sPrivateKey.from_private_bytes(b"a" * 63)
        with pytest.raises(ValueError):
            SLHDSASHA2128sPrivateKey.from_private_bytes(b"a" * 65)

    def test_invalid_type_public_bytes(self):
        with pytest.raises(TypeError):
            SLHDSASHA2128sPublicKey.from_public_bytes(
                object()  # type: ignore[arg-type]
            )

    def test_invalid_type_private_bytes(self):
        with pytest.raises(TypeError):
            SLHDSASHA2128sPrivateKey.from_private_bytes(
                object()  # type: ignore[arg-type]
            )

    def test_invalid_private_bytes(self, key):
        with pytest.raises(TypeError):
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                None,
            )
        with pytest.raises(ValueError):
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                DummyKeySerializationEncryption(),
            )
        with pytest.raises(ValueError):
            key.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.PKCS8,
                DummyKeySerializationEncryption(),
            )
        with pytest.raises(ValueError):
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        with pytest.raises(ValueError):
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.OpenSSH,
                serialization.NoEncryption(),
            )

    def test_invalid_public_bytes(self, key):
        pub = key.public_key()
        with pytest.raises(ValueError):
            pub.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        with pytest.raises(ValueError):
            pub.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.PKCS1,
            )
        with pytest.raises(ValueError):
            pub.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.Raw,
            )
        with pytest.raises(ValueError):
            pub.public_bytes(
                serialization.Encoding.OpenSSH,
                serialization.PublicFormat.OpenSSH,
            )

    def test_public_key_equality(self, key):
        pub1 = key.public_key()
        pub2 = key.public_key()
        pub3 = SLHDSASHA2128sPrivateKey.generate().public_key()
        assert pub1 == pub2
        assert pub1 != pub3
        assert pub1 != object()

        with pytest.raises(TypeError):
            pub1 < pub2

    def test_public_key_copy(self, key):
        pub1 = key.public_key()
        assert copy.copy(pub1) == pub1
        assert copy.deepcopy(pub1) == pub1

    def test_private_key_copy(self, key):
        assert copy.copy(key).private_bytes_raw() == key.private_bytes_raw()
        assert (
            copy.deepcopy(key).private_bytes_raw() == key.private_bytes_raw()
        )
