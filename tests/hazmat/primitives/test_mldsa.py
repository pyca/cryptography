# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


import binascii
import copy
import dataclasses
import hashlib
import os
import typing

import pytest

from cryptography.exceptions import (
    AlreadyFinalized,
    InvalidSignature,
    UnsupportedAlgorithm,
    _Reasons,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA44PublicKey,
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
    MLDSA87PublicKey,
)

from ...doubles import DummyKeySerializationEncryption
from ...utils import (
    load_nist_vectors,
    load_vectors_from_file,
    raises_unsupported_algorithm,
)


@dataclasses.dataclass
class MLDSAVariant:
    name: str
    private_key_class: type
    public_key_class: type
    pub_key_size: int
    sig_size: int
    seed_size: int


ML_DSA_VARIANTS = [
    pytest.param(
        MLDSAVariant(
            name="44",
            private_key_class=MLDSA44PrivateKey,
            public_key_class=MLDSA44PublicKey,
            pub_key_size=1312,
            sig_size=2420,
            seed_size=32,
        ),
        id="ML-DSA-44",
    ),
    pytest.param(
        MLDSAVariant(
            name="65",
            private_key_class=MLDSA65PrivateKey,
            public_key_class=MLDSA65PublicKey,
            pub_key_size=1952,
            sig_size=3309,
            seed_size=32,
        ),
        id="ML-DSA-65",
    ),
    pytest.param(
        MLDSAVariant(
            name="87",
            private_key_class=MLDSA87PrivateKey,
            public_key_class=MLDSA87PublicKey,
            pub_key_size=2592,
            sig_size=4627,
            seed_size=32,
        ),
        id="ML-DSA-87",
    ),
]


def test_key_type_aliases():
    # typing.get_args is used because isinstance() doesn't support
    # typing.Union on Python 3.9.
    assert typing.get_args(mldsa.MLDSAPrivateKeyTypes) == (
        MLDSA44PrivateKey,
        MLDSA65PrivateKey,
        MLDSA87PrivateKey,
    )
    assert typing.get_args(mldsa.MLDSAPublicKeyTypes) == (
        MLDSA44PublicKey,
        MLDSA65PublicKey,
        MLDSA87PublicKey,
    )


@pytest.mark.supported(
    only_if=lambda backend: not backend.mldsa_supported(),
    skip_message="Requires a backend without ML-DSA support",
)
def test_mldsa_unsupported():
    assert not mldsa.is_supported()

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA44PublicKey.from_public_bytes(b"0" * 1312)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA44PrivateKey.from_seed_bytes(b"0" * 32)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA44PrivateKey.generate()

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA65PublicKey.from_public_bytes(b"0" * 1952)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA65PrivateKey.from_seed_bytes(b"0" * 32)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA65PrivateKey.generate()

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA87PublicKey.from_public_bytes(b"0" * 2592)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA87PrivateKey.from_seed_bytes(b"0" * 32)

    with raises_unsupported_algorithm(
        _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM
    ):
        MLDSA87PrivateKey.generate()


@pytest.mark.supported(
    only_if=lambda backend: backend.mldsa_supported(),
    skip_message="Requires a backend with ML-DSA support",
)
class TestMLDSA:
    def test_is_supported(self):
        assert mldsa.is_supported()

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_sign_verify(self, variant):
        key = variant.private_key_class.generate()
        sig = key.sign(b"test data")
        key.public_key().verify(sig, b"test data")

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_sign_verify_empty_message(self, variant):
        key = variant.private_key_class.generate()
        sig = key.sign(b"")
        key.public_key().verify(sig, b"")

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    @pytest.mark.parametrize(
        "ctx",
        [
            b"ctx",
            b"a" * 255,
        ],
    )
    def test_sign_verify_with_context(self, variant, ctx):
        key = variant.private_key_class.generate()
        sig = key.sign(b"test data", ctx)
        key.public_key().verify(sig, b"test data", ctx)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_empty_context_equivalence(self, variant):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        data = b"test data"
        sig = key.sign(data)
        pub.verify(sig, data, b"")
        sig2 = key.sign(data, b"")
        pub.verify(sig2, data)

    @staticmethod
    def _compute_mu(pub_raw: bytes, data: bytes, ctx: bytes = b"") -> bytes:
        # FIPS 204: mu = SHAKE256(SHAKE256(pk, 64) || M', 64) where for pure
        # ML-DSA M' = 0x00 || len(ctx) || ctx || M.
        tr = hashlib.shake_256(pub_raw).digest(64)
        m_prime = b"\x00" + bytes([len(ctx)]) + ctx + data
        return hashlib.shake_256(tr + m_prime).digest(64)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_sign_verify_mu(self, variant):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        data = b"test data"
        mu = self._compute_mu(pub.public_bytes_raw(), data)

        sig = key.sign_mu(mu)
        # Round-trips through the external-mu API.
        pub.verify_mu(sig, mu)
        # An external-mu signature is an ordinary ML-DSA signature.
        pub.verify(sig, data)
        # An ordinary signature verifies through the external-mu API.
        sig2 = key.sign(data)
        pub.verify_mu(sig2, mu)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_sign_verify_mu_with_context(self, variant):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        data = b"test data"
        ctx = b"a context"
        mu = self._compute_mu(pub.public_bytes_raw(), data, ctx)

        sig = key.sign_mu(mu)
        # The context is folded into mu, so the ordinary verify must supply it.
        pub.verify(sig, data, ctx)
        pub.verify_mu(sig, mu)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_mu_wrong_length(self, variant):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        with pytest.raises(ValueError):
            key.sign_mu(b"0" * 63)
        with pytest.raises(ValueError):
            key.sign_mu(b"0" * 65)
        sig = key.sign_mu(b"0" * 64)
        with pytest.raises(ValueError):
            pub.verify_mu(sig, b"0" * 63)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_verify_mu_invalid(self, variant):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        mu = b"\x01" * 64
        sig = key.sign_mu(mu)
        with pytest.raises(InvalidSignature):
            pub.verify_mu(sig, b"\x02" * 64)
        with pytest.raises(InvalidSignature):
            pub.verify_mu(b"0" * variant.sig_size, mu)

    def test_kat_vectors_44(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("asymmetric", "MLDSA", "kat_MLDSA_44_det_pure.rsp"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                xi = binascii.unhexlify(vector["xi"])
                pk = binascii.unhexlify(vector["pk"])
                msg = binascii.unhexlify(vector["msg"])
                ctx = binascii.unhexlify(vector["ctx"])
                sm = binascii.unhexlify(vector["sm"])
                expected_sig = sm[:2420]

                key = MLDSA44PrivateKey.from_seed_bytes(xi)
                assert key.private_bytes_raw() == xi
                assert key.public_key().public_bytes_raw() == pk

                pub = MLDSA44PublicKey.from_public_bytes(pk)
                pub.verify(expected_sig, msg, ctx)

    def test_kat_vectors_65(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("asymmetric", "MLDSA", "kat_MLDSA_65_det_pure.rsp"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                xi = binascii.unhexlify(vector["xi"])
                pk = binascii.unhexlify(vector["pk"])
                msg = binascii.unhexlify(vector["msg"])
                ctx = binascii.unhexlify(vector["ctx"])
                sm = binascii.unhexlify(vector["sm"])
                expected_sig = sm[:3309]

                key = MLDSA65PrivateKey.from_seed_bytes(xi)
                assert key.private_bytes_raw() == xi
                assert key.public_key().public_bytes_raw() == pk

                pub = MLDSA65PublicKey.from_public_bytes(pk)
                pub.verify(expected_sig, msg, ctx)

    def test_kat_vectors_87(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("asymmetric", "MLDSA", "kat_MLDSA_87_det_pure.rsp"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                xi = binascii.unhexlify(vector["xi"])
                pk = binascii.unhexlify(vector["pk"])
                msg = binascii.unhexlify(vector["msg"])
                ctx = binascii.unhexlify(vector["ctx"])
                sm = binascii.unhexlify(vector["sm"])
                expected_sig = sm[:4627]

                key = MLDSA87PrivateKey.from_seed_bytes(xi)
                assert key.private_bytes_raw() == xi
                assert key.public_key().public_bytes_raw() == pk

                pub = MLDSA87PublicKey.from_public_bytes(pk)
                pub.verify(expected_sig, msg, ctx)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_kat_vectors_external_mu(self, variant, subtests):
        # The deterministic pure KAT signatures come from an independent
        # reference implementation. mu is fully determined by the public key,
        # context, and message (FIPS 204 Algorithm 2), so deriving it and
        # checking verify_mu accepts the reference signature exercises the
        # external-mu path against known-answer data.
        vectors = load_vectors_from_file(
            os.path.join(
                "asymmetric", "MLDSA", f"kat_MLDSA_{variant.name}_det_pure.rsp"
            ),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                pk = binascii.unhexlify(vector["pk"])
                msg = binascii.unhexlify(vector["msg"])
                ctx = binascii.unhexlify(vector["ctx"])
                sm = binascii.unhexlify(vector["sm"])
                expected_sig = sm[: variant.sig_size]
                mu = self._compute_mu(pk, msg, ctx)

                pub = variant.public_key_class.from_public_bytes(pk)
                pub.verify_mu(expected_sig, mu)

                # A signature that is valid for this mu must be rejected for a
                # different mu.
                wrong_mu = bytes([mu[0] ^ 0x01]) + mu[1:]
                with pytest.raises(InvalidSignature):
                    pub.verify_mu(expected_sig, wrong_mu)

    @pytest.mark.supported(
        only_if=lambda backend: backend.hash_supported(
            hashes.SHAKE256(digest_size=64)
        ),
        skip_message="Requires SHAKE256 support for mu computation",
    )
    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    @pytest.mark.parametrize("ctx", [b"", b"a context"])
    def test_mu_hasher_matches_reference(self, variant, ctx):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        data = b"the quick brown fox jumps over the lazy dog"
        expected = self._compute_mu(pub.public_bytes_raw(), data, ctx)

        # One-shot update.
        hasher = mldsa.MLDSAMuHasher(pub, ctx)
        hasher.update(data)
        mu = hasher.finalize()
        assert mu == expected
        assert len(mu) == 64

        # Chunked updates produce the same mu.
        chunked = mldsa.MLDSAMuHasher(pub, ctx)
        for i in range(0, len(data), 7):
            chunked.update(data[i : i + 7])
        assert chunked.finalize() == expected

        # The computed mu round-trips through the external-mu API.
        sig = key.sign_mu(mu)
        pub.verify_mu(sig, mu)
        pub.verify(sig, data, ctx)

    @pytest.mark.supported(
        only_if=lambda backend: backend.hash_supported(
            hashes.SHAKE256(digest_size=64)
        ),
        skip_message="Requires SHAKE256 support for mu computation",
    )
    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_mu_hasher_kat(self, variant, subtests):
        vectors = load_vectors_from_file(
            os.path.join(
                "asymmetric", "MLDSA", f"kat_MLDSA_{variant.name}_det_pure.rsp"
            ),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                pk = binascii.unhexlify(vector["pk"])
                msg = binascii.unhexlify(vector["msg"])
                ctx = binascii.unhexlify(vector["ctx"])
                sm = binascii.unhexlify(vector["sm"])
                expected_sig = sm[: variant.sig_size]

                pub = variant.public_key_class.from_public_bytes(pk)
                hasher = mldsa.MLDSAMuHasher(pub, ctx)
                hasher.update(msg)
                mu = hasher.finalize()

                assert mu == self._compute_mu(pk, msg, ctx)
                pub.verify_mu(expected_sig, mu)

    @pytest.mark.supported(
        only_if=lambda backend: backend.hash_supported(
            hashes.SHAKE256(digest_size=64)
        ),
        skip_message="Requires SHAKE256 support for mu computation",
    )
    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_mu_hasher_context_too_long(self, variant):
        pub = variant.private_key_class.generate().public_key()
        mldsa.MLDSAMuHasher(pub, b"a" * 255)
        with pytest.raises(ValueError):
            mldsa.MLDSAMuHasher(pub, b"a" * 256)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_mu_hasher_rejects_private_key(self, variant):
        # mu computation is a public-key operation; private keys are rejected.
        key = variant.private_key_class.generate()
        with pytest.raises(TypeError):
            mldsa.MLDSAMuHasher(key)

    def test_mu_hasher_invalid_key_type(self):
        with pytest.raises(TypeError):
            mldsa.MLDSAMuHasher(
                typing.cast(typing.Any, ed25519.Ed25519PrivateKey.generate())
            )
        with pytest.raises(TypeError):
            mldsa.MLDSAMuHasher(typing.cast(typing.Any, b"not a key"))

    @pytest.mark.supported(
        only_if=lambda backend: backend.hash_supported(
            hashes.SHAKE256(digest_size=64)
        ),
        skip_message="Requires SHAKE256 support for mu computation",
    )
    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_mu_hasher_already_finalized(self, variant):
        pub = variant.private_key_class.generate().public_key()
        hasher = mldsa.MLDSAMuHasher(pub)
        hasher.update(b"data")
        hasher.finalize()
        with pytest.raises(AlreadyFinalized):
            hasher.update(b"more")
        with pytest.raises(AlreadyFinalized):
            hasher.finalize()
        with pytest.raises(AlreadyFinalized):
            hasher.copy()

    @pytest.mark.supported(
        only_if=lambda backend: backend.hash_supported(
            hashes.SHAKE256(digest_size=64)
        ),
        skip_message="Requires SHAKE256 support for mu computation",
    )
    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_mu_hasher_copy(self, variant):
        pub = variant.private_key_class.generate().public_key()
        hasher = mldsa.MLDSAMuHasher(pub)
        hasher.update(b"common prefix")

        forked = hasher.copy()
        hasher.update(b"-a")
        forked.update(b"-b")
        mu_a = hasher.finalize()
        mu_b = forked.finalize()
        assert mu_a != mu_b

        # The fork is independent and matches a from-scratch computation.
        reference = mldsa.MLDSAMuHasher(pub)
        reference.update(b"common prefix-b")
        assert mu_b == reference.finalize()

    @pytest.mark.supported(
        only_if=lambda backend: (
            not backend.hash_supported(hashes.SHAKE256(digest_size=64))
        ),
        skip_message="Requires a backend without SHAKE256 support",
    )
    def test_mu_hasher_unsupported(self):
        # On backends with ML-DSA but no SHAKE256 through the EVP interface
        # (BoringSSL), sign_mu/verify_mu work but mu cannot be computed.
        pub = MLDSA65PrivateKey.generate().public_key()
        with pytest.raises(UnsupportedAlgorithm):
            mldsa.MLDSAMuHasher(pub)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_private_bytes_raw_round_trip(self, variant):
        key = variant.private_key_class.generate()
        seed = key.private_bytes_raw()
        assert len(seed) == variant.seed_size
        key2 = variant.private_key_class.from_seed_bytes(seed)
        assert key2.private_bytes_raw() == seed
        assert seed == key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

        pub = key.public_key()
        raw_pub = pub.public_bytes_raw()
        assert len(raw_pub) == variant.pub_key_size
        pub2 = variant.public_key_class.from_public_bytes(raw_pub)
        assert pub2.public_bytes_raw() == raw_pub

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    @pytest.mark.parametrize(
        ("encoding", "fmt", "encryption", "passwd", "load_func"),
        [
            (
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
                None,
                serialization.load_pem_private_key,
            ),
            (
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
                None,
                serialization.load_der_private_key,
            ),
            (
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(b"password"),
                b"password",
                serialization.load_pem_private_key,
            ),
            (
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(b"password"),
                b"password",
                serialization.load_der_private_key,
            ),
        ],
    )
    def test_round_trip_private_serialization(
        self, variant, encoding, fmt, encryption, passwd, load_func
    ):
        key = variant.private_key_class.generate()
        serialized = key.private_bytes(encoding, fmt, encryption)
        loaded_key = load_func(serialized, passwd)
        assert isinstance(loaded_key, variant.private_key_class)
        assert loaded_key.private_bytes_raw() == key.private_bytes_raw()
        sig = loaded_key.sign(b"test data")
        key.public_key().verify(sig, b"test data")

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    @pytest.mark.parametrize(
        ("encoding", "fmt", "load_func"),
        [
            (
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
                serialization.load_pem_public_key,
            ),
            (
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
                serialization.load_der_public_key,
            ),
        ],
    )
    def test_round_trip_public_serialization(
        self, variant, encoding, fmt, load_func
    ):
        key = variant.private_key_class.generate()
        pub = key.public_key()
        serialized = pub.public_bytes(encoding, fmt)
        loaded_pub = load_func(serialized)
        assert isinstance(loaded_pub, variant.public_key_class)
        assert loaded_pub == pub

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_signature(self, variant):
        key = variant.private_key_class.generate()
        sig = key.sign(b"test data")
        with pytest.raises(InvalidSignature):
            key.public_key().verify(sig, b"wrong data")

        with pytest.raises(InvalidSignature):
            key.public_key().verify(b"0" * variant.sig_size, b"test data")

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_context_wrong_context(self, variant):
        key = variant.private_key_class.generate()
        sig = key.sign(b"test data", b"ctx-a")
        with pytest.raises(InvalidSignature):
            key.public_key().verify(sig, b"test data", b"ctx-b")

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_context_too_long(self, variant):
        key = variant.private_key_class.generate()
        with pytest.raises(ValueError):
            key.sign(b"data", b"x" * 256)
        with pytest.raises(ValueError):
            key.public_key().verify(b"sig", b"data", b"x" * 256)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_length_from_public_bytes(self, variant):
        with pytest.raises(ValueError):
            variant.public_key_class.from_public_bytes(b"a" * 10)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_length_from_seed_bytes(self, variant):
        with pytest.raises(ValueError):
            variant.private_key_class.from_seed_bytes(b"a" * 10)

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_type_public_bytes(self, variant):
        with pytest.raises(TypeError):
            variant.public_key_class.from_public_bytes(object())

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_type_seed_bytes(self, variant):
        with pytest.raises(TypeError):
            variant.private_key_class.from_seed_bytes(object())

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_private_bytes(self, variant):
        key = variant.private_key_class.generate()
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

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_invalid_public_bytes(self, variant):
        key = variant.private_key_class.generate().public_key()
        with pytest.raises(ValueError):
            key.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )

        with pytest.raises(ValueError):
            key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.PKCS1,
            )

        with pytest.raises(ValueError):
            key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.Raw,
            )

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_public_key_equality(self, variant):
        key = variant.private_key_class.generate()
        pub1 = key.public_key()
        pub2 = key.public_key()
        pub3 = variant.private_key_class.generate().public_key()
        assert pub1 == pub2
        assert pub1 != pub3
        assert pub1 != object()

        with pytest.raises(TypeError):
            pub1 < pub2

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_public_key_copy(self, variant):
        key = variant.private_key_class.generate()
        pub1 = key.public_key()
        pub2 = copy.copy(pub1)
        assert pub1 == pub2

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_public_key_deepcopy(self, variant):
        key = variant.private_key_class.generate()
        pub1 = key.public_key()
        pub2 = copy.deepcopy(pub1)
        assert pub1 == pub2

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_private_key_copy(self, variant):
        key1 = variant.private_key_class.generate()
        key2 = copy.copy(key1)
        assert key1.private_bytes_raw() == key2.private_bytes_raw()

    @pytest.mark.parametrize("variant", ML_DSA_VARIANTS)
    def test_private_key_deepcopy(self, variant):
        key1 = variant.private_key_class.generate()
        key2 = copy.deepcopy(key1)
        assert key1.private_bytes_raw() == key2.private_bytes_raw()


@pytest.mark.supported(
    only_if=lambda backend: backend.mldsa_supported(),
    skip_message="Requires a backend with ML-DSA support",
)
def test_mldsa65_private_key_no_seed():
    pkcs8_der = load_vectors_from_file(
        os.path.join("asymmetric", "MLDSA", "mldsa65_noseed_priv.der"),
        lambda derfile: derfile.read(),
        mode="rb",
    )
    with pytest.raises(ValueError):
        serialization.load_der_private_key(pkcs8_der, password=None)
