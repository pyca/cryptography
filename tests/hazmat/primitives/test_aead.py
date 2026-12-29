# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


import binascii
import itertools
import mmap
import os
import sys
import threading
import typing
from concurrent.futures import ThreadPoolExecutor

import pytest

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm, _Reasons
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives.ciphers.aead import (
    AESCCM,
    AESGCM,
    AESGCMSIV,
    AESOCB3,
    AESSIV,
    ChaCha20Poly1305,
)

from ...utils import (
    load_nist_ccm_vectors,
    load_nist_vectors,
    load_vectors_from_file,
    raises_unsupported_algorithm,
)
from .utils import _load_all_params


def _aead_supported(cls):
    try:
        cls(b"0" * 32)
        return True
    except UnsupportedAlgorithm:
        return False


def large_mmap(length: int = 2**32):
    # Silencing mypy prot argument warning on Windows, even though this
    # function is only used in non-Windows-based tests.
    return mmap.mmap(-1, length, prot=mmap.PROT_READ)  # type: ignore[call-arg,attr-defined,unused-ignore]


def _check_context_reuse(cls, key, nonce_lengths):
    # Contexts are reused across operations on an object. Whatever sequence of
    # operations came before, the result must match that of a new object.
    aead = cls(key)
    # 4096 is large enough that the GIL is released.
    for nonce_len, length, aad in itertools.product(
        nonce_lengths, [0, 1, 16, 77, 4096], [None, b"", b"a" * 21]
    ):
        nonce = os.urandom(nonce_len)
        data = os.urandom(length)
        ct = cls(key).encrypt(nonce, data, aad)
        # encrypt after decrypt (or a new object), then encrypt after encrypt
        assert aead.encrypt(nonce, data, aad) == ct
        assert aead.encrypt(nonce, data, aad) == ct
        # decrypt after encrypt, then decrypt after decrypt
        assert aead.decrypt(nonce, ct, aad) == data
        assert aead.decrypt(nonce, ct, aad) == data
        # A failure must not affect later operations, nor may a tag from an
        # earlier operation be accepted.
        with pytest.raises(InvalidTag):
            aead.decrypt(nonce, ct[:-1] + bytes([ct[-1] ^ 1]), aad)
        assert aead.decrypt(nonce, ct, aad) == data


def _check_concurrent_use(cls, key):
    aead = cls(key)
    num_threads = 4
    barrier = threading.Barrier(num_threads)

    def worker(i):
        # Large enough that the GIL is released during each operation.
        data = bytes([i]) * 8192
        barrier.wait()
        for n in range(200):
            nonce = bytes([i]) + n.to_bytes(11, "big")
            ct = aead.encrypt(nonce, data, None)
            assert aead.decrypt(nonce, ct, None) == data

    with ThreadPoolExecutor(num_threads) as executor:
        list(executor.map(worker, range(num_threads)))


@pytest.mark.skipif(
    _aead_supported(ChaCha20Poly1305),
    reason="Requires OpenSSL without ChaCha20Poly1305 support",
)
def test_chacha20poly1305_unsupported_on_older_openssl():
    with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_CIPHER):
        ChaCha20Poly1305(ChaCha20Poly1305.generate_key())


@pytest.mark.skipif(
    not _aead_supported(ChaCha20Poly1305),
    reason="Does not support ChaCha20Poly1305",
)
class TestChaCha20Poly1305:
    @pytest.mark.skipif(
        sys.platform not in {"linux", "darwin"} or sys.maxsize < 2**31,
        reason="mmap and 64-bit platform required",
    )
    def test_data_too_large(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = b"0" * 12

        large_data = large_mmap()

        with pytest.raises(OverflowError):
            chacha.encrypt(nonce, large_data, b"")

        with pytest.raises(OverflowError):
            chacha.encrypt(nonce, b"", large_data)

    def test_generate_key(self):
        key = ChaCha20Poly1305.generate_key()
        assert len(key) == 32

    def test_bad_key(self):
        with pytest.raises(TypeError):
            ChaCha20Poly1305(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            ChaCha20Poly1305(b"0" * 31)

    @pytest.mark.parametrize(
        ("nonce", "data", "associated_data"),
        [
            [object(), b"data", b""],
            [b"0" * 12, object(), b""],
            [b"0" * 12, b"data", object()],
        ],
    )
    def test_params_not_bytes_encrypt(self, nonce, data, associated_data):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        with pytest.raises(TypeError):
            chacha.encrypt(nonce, data, associated_data)

        with pytest.raises(TypeError):
            chacha.decrypt(nonce, data, associated_data)

    def test_nonce_not_12_bytes(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        with pytest.raises(ValueError):
            chacha.encrypt(b"00", b"hello", b"")

        with pytest.raises(ValueError):
            buf = bytearray(16)
            chacha.encrypt_into(b"00", b"hello", b"", buf)

        with pytest.raises(ValueError):
            chacha.decrypt(b"00", b"hello", b"")

        with pytest.raises(ValueError):
            buf = bytearray(1)
            chacha.decrypt_into(b"00", b"hello", b"", buf)

    def test_decrypt_data_too_short(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        with pytest.raises(InvalidTag):
            chacha.decrypt(b"0" * 12, b"0", None)

        with pytest.raises(InvalidTag):
            buf = bytearray(16)
            chacha.decrypt_into(b"0" * 12, b"0", None, buf)

    def test_associated_data_none_equal_to_empty_bytestring(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        ct1 = chacha.encrypt(nonce, b"some_data", None)
        ct2 = chacha.encrypt(nonce, b"some_data", b"")
        assert ct1 == ct2
        pt1 = chacha.decrypt(nonce, ct1, None)
        pt2 = chacha.decrypt(nonce, ct2, b"")
        assert pt1 == pt2

    def test_openssl_vectors(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("ciphers", "ChaCha20Poly1305", "openssl.txt"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                nonce = binascii.unhexlify(vector["iv"])
                aad = binascii.unhexlify(vector["aad"])
                tag = binascii.unhexlify(vector["tag"])
                pt = binascii.unhexlify(vector["plaintext"])
                ct = binascii.unhexlify(vector["ciphertext"])
                chacha = ChaCha20Poly1305(key)
                if vector.get("result") == b"CIPHERFINAL_ERROR":
                    with pytest.raises(InvalidTag):
                        chacha.decrypt(nonce, ct + tag, aad)
                else:
                    computed_pt = chacha.decrypt(nonce, ct + tag, aad)
                    assert computed_pt == pt
                    computed_ct = chacha.encrypt(nonce, pt, aad)
                    assert computed_ct == ct + tag

    def test_boringssl_vectors(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("ciphers", "ChaCha20Poly1305", "boringssl.txt"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                nonce = binascii.unhexlify(vector["nonce"])
                if vector["ad"].startswith(b'"'):
                    aad = vector["ad"][1:-1]
                else:
                    aad = binascii.unhexlify(vector["ad"])
                tag = binascii.unhexlify(vector["tag"])
                if vector["in"].startswith(b'"'):
                    pt = vector["in"][1:-1]
                else:
                    pt = binascii.unhexlify(vector["in"])
                ct = binascii.unhexlify(vector["ct"].strip(b'"'))
                chacha = ChaCha20Poly1305(key)
                computed_pt = chacha.decrypt(nonce, ct + tag, aad)
                assert computed_pt == pt
                computed_ct = chacha.encrypt(nonce, pt, aad)
                assert computed_ct == ct + tag

    def test_context_reuse(self):
        key = ChaCha20Poly1305.generate_key()
        _check_context_reuse(ChaCha20Poly1305, key, [12])

    def test_concurrent_use(self):
        _check_concurrent_use(
            ChaCha20Poly1305, ChaCha20Poly1305.generate_key()
        )

    def test_buffer_protocol(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        pt = b"encrypt me"
        ad = b"additional"
        nonce = os.urandom(12)
        ct = chacha.encrypt(nonce, pt, ad)
        computed_pt = chacha.decrypt(nonce, ct, ad)
        assert computed_pt == pt
        chacha2 = ChaCha20Poly1305(bytearray(key))
        ct2 = chacha2.encrypt(bytearray(nonce), pt, ad)
        assert ct2 == ct
        computed_pt2 = chacha2.decrypt(bytearray(nonce), ct2, ad)
        assert computed_pt2 == pt

    def test_encrypt_into(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        pt = b"encrypt me"
        ad = b"additional"
        buf = bytearray(len(pt) + 16)
        n = chacha.encrypt_into(nonce, pt, ad, buf)
        assert n == len(pt) + 16
        ct = chacha.encrypt(nonce, pt, ad)
        assert buf == ct

    @pytest.mark.parametrize(
        ("ptlen", "buflen"), [(10, 25), (10, 27), (15, 30), (20, 37)]
    )
    def test_encrypt_into_buffer_incorrect_size(self, ptlen, buflen):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        pt = b"x" * ptlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            chacha.encrypt_into(nonce, pt, None, buf)

    def test_decrypt_into(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        pt = b"decrypt me"
        ad = b"additional"
        ct = chacha.encrypt(nonce, pt, ad)
        buf = bytearray(len(pt))
        n = chacha.decrypt_into(nonce, ct, ad, buf)
        assert n == len(pt)
        assert buf == pt

    @pytest.mark.parametrize(
        ("ctlen", "buflen"), [(26, 9), (26, 11), (31, 14), (36, 21)]
    )
    def test_decrypt_into_buffer_incorrect_size(self, ctlen, buflen):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        ct = b"x" * ctlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            chacha.decrypt_into(nonce, ct, None, buf)

    def test_decrypt_into_invalid_tag(self):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        pt = b"some data"
        ad = b"additional"
        ct = chacha.encrypt(nonce, pt, ad)
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 1
        buf = bytearray(len(pt))
        with pytest.raises(InvalidTag):
            chacha.decrypt_into(nonce, bytes(corrupted_ct), ad, buf)
        assert buf == bytearray(len(pt))

    @pytest.mark.parametrize("offset", [0, 1, 12, 16])
    def test_encrypt_into_overlapping_buffer(self, offset):
        key = ChaCha20Poly1305.generate_key()
        chacha = ChaCha20Poly1305(key)
        nonce = os.urandom(12)
        pt = os.urandom(1000)
        ad = b"additional"
        ct = chacha.encrypt(nonce, pt, ad)

        buf = bytearray(offset + len(pt) + 16)
        buf[: len(pt)] = pt
        with pytest.raises(ValueError, match="must not overlap"):
            chacha.encrypt_into(
                nonce, memoryview(buf)[: len(pt)], ad, memoryview(buf)[offset:]
            )

        buf = bytearray(ct + bytes(offset))
        with pytest.raises(ValueError, match="must not overlap"):
            chacha.decrypt_into(
                nonce,
                memoryview(buf)[: len(ct)],
                ad,
                memoryview(buf)[offset : offset + len(pt)],
            )


@pytest.mark.skipif(
    not _aead_supported(AESCCM),
    reason="Does not support AESCCM",
)
class TestAESCCM:
    @pytest.mark.skipif(
        sys.platform not in {"linux", "darwin"} or sys.maxsize < 2**31,
        reason="mmap and 64-bit platform required",
    )
    def test_data_too_large(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = b"0" * 12

        large_data = large_mmap()

        with pytest.raises(OverflowError):
            aesccm.encrypt(nonce, large_data, b"")

        with pytest.raises(OverflowError):
            aesccm.encrypt(nonce, b"", large_data)

    def test_default_tag_length(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        pt = b"hello"
        ct = aesccm.encrypt(nonce, pt, None)
        assert len(ct) == len(pt) + 16

    def test_invalid_tag_length(self):
        key = AESCCM.generate_key(128)
        with pytest.raises(ValueError):
            AESCCM(key, tag_length=7)

        with pytest.raises(ValueError):
            AESCCM(key, tag_length=2)

        with pytest.raises(TypeError):
            AESCCM(key, tag_length=typing.cast(typing.Any, "notanint"))

    def test_invalid_nonce_length(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        pt = b"hello"
        nonce = os.urandom(14)
        with pytest.raises(ValueError):
            aesccm.encrypt(nonce, pt, None)

        with pytest.raises(ValueError):
            aesccm.encrypt(nonce[:6], pt, None)

        with pytest.raises(ValueError):
            buf = bytearray(16)
            aesccm.decrypt_into(nonce, b"x" * 20, None, buf)

        with pytest.raises(ValueError):
            buf = bytearray(16)
            aesccm.decrypt_into(nonce[:6], b"x" * 20, None, buf)

    def test_vectors(self, subtests):
        vectors = _load_all_params(
            os.path.join("ciphers", "AES", "CCM"),
            [
                "DVPT128.rsp",
                "DVPT192.rsp",
                "DVPT256.rsp",
                "VADT128.rsp",
                "VADT192.rsp",
                "VADT256.rsp",
                "VNT128.rsp",
                "VNT192.rsp",
                "VNT256.rsp",
                "VPT128.rsp",
                "VPT192.rsp",
                "VPT256.rsp",
            ],
            load_nist_ccm_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                nonce = binascii.unhexlify(vector["nonce"])
                adata = binascii.unhexlify(vector["adata"])[: vector["alen"]]
                ct = binascii.unhexlify(vector["ct"])
                pt = binascii.unhexlify(vector["payload"])[: vector["plen"]]
                aesccm = AESCCM(key, vector["tlen"])
                if vector.get("fail"):
                    with pytest.raises(InvalidTag):
                        aesccm.decrypt(nonce, ct, adata)
                else:
                    computed_pt = aesccm.decrypt(nonce, ct, adata)
                    assert computed_pt == pt
                    assert aesccm.encrypt(nonce, pt, adata) == ct

    def test_roundtrip(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        pt = b"encrypt me"
        ad = b"additional"
        nonce = os.urandom(12)
        ct = aesccm.encrypt(nonce, pt, ad)
        computed_pt = aesccm.decrypt(nonce, ct, ad)
        assert computed_pt == pt

    def test_nonce_too_long(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        pt = b"encrypt me" * 6600
        # pt can be no more than 65535 bytes when nonce is 13 bytes
        nonce = os.urandom(13)
        with pytest.raises(ValueError):
            aesccm.encrypt(nonce, pt, None)

        with pytest.raises(ValueError):
            aesccm.decrypt(nonce, pt, None)

    def test_data_longest_encodable_length(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        # A 13 byte nonce leaves a 2 octet length field in B_0, so the
        # longest message that can be encoded is 2 ** 16 - 1 bytes.
        nonce = os.urandom(13)
        pt = b"\x00" * (2**16 - 1)
        ct = aesccm.encrypt(nonce, pt, None)
        assert aesccm.decrypt(nonce, ct, None) == pt

        with pytest.raises(ValueError, match="Data too long for nonce"):
            aesccm.encrypt(nonce, pt + b"\x00", None)

        with pytest.raises(ValueError, match="Data too long for nonce"):
            aesccm.decrypt(nonce, ct + b"\x00", None)

    @pytest.mark.parametrize(
        ("nonce", "data", "associated_data"),
        [
            [object(), b"data", b""],
            [b"0" * 12, object(), b""],
            [b"0" * 12, b"data", object()],
        ],
    )
    def test_params_not_bytes(self, nonce, data, associated_data):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        with pytest.raises(TypeError):
            aesccm.encrypt(nonce, data, associated_data)

    def test_bad_key(self):
        with pytest.raises(TypeError):
            AESCCM(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESCCM(b"0" * 31)

    def test_bad_generate_key(self):
        with pytest.raises(TypeError):
            AESCCM.generate_key(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESCCM.generate_key(129)

    def test_associated_data_none_equal_to_empty_bytestring(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        ct1 = aesccm.encrypt(nonce, b"some_data", None)
        ct2 = aesccm.encrypt(nonce, b"some_data", b"")
        assert ct1 == ct2
        pt1 = aesccm.decrypt(nonce, ct1, None)
        pt2 = aesccm.decrypt(nonce, ct2, b"")
        assert pt1 == pt2

    def test_decrypt_data_too_short(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        with pytest.raises(InvalidTag):
            aesccm.decrypt(b"0" * 12, b"0", None)

        with pytest.raises(InvalidTag):
            buf = bytearray(16)
            aesccm.decrypt_into(b"0" * 12, b"0", None, buf)

    def test_buffer_protocol(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        pt = b"encrypt me"
        ad = b"additional"
        nonce = os.urandom(12)
        ct = aesccm.encrypt(nonce, pt, ad)
        computed_pt = aesccm.decrypt(nonce, ct, ad)
        assert computed_pt == pt
        aesccm2 = AESCCM(bytearray(key))
        ct2 = aesccm2.encrypt(bytearray(nonce), pt, ad)
        assert ct2 == ct
        computed_pt2 = aesccm2.decrypt(bytearray(nonce), ct2, ad)
        assert computed_pt2 == pt

    def test_max_data_length(self):
        plaintext = b"A" * 65535
        aad = b"authenticated but unencrypted data"
        aesccm = AESCCM(AESCCM.generate_key(128))
        nonce = os.urandom(13)

        ciphertext = aesccm.encrypt(nonce, plaintext, aad)
        decrypted_data = aesccm.decrypt(nonce, ciphertext, aad)
        assert decrypted_data == plaintext

    def test_encrypt_into(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        pt = b"encrypt me"
        ad = b"additional"
        buf = bytearray(len(pt) + 16)
        n = aesccm.encrypt_into(nonce, pt, ad, buf)
        assert n == len(pt) + 16
        ct = aesccm.encrypt(nonce, pt, ad)
        assert buf == ct

    @pytest.mark.parametrize(
        ("ptlen", "buflen"), [(10, 25), (10, 27), (15, 30), (20, 37)]
    )
    def test_encrypt_into_buffer_incorrect_size(self, ptlen, buflen):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        pt = b"x" * ptlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesccm.encrypt_into(nonce, pt, None, buf)

    def test_decrypt_into(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        pt = b"decrypt me"
        ad = b"additional"
        ct = aesccm.encrypt(nonce, pt, ad)
        buf = bytearray(len(pt))
        n = aesccm.decrypt_into(nonce, ct, ad, buf)
        assert n == len(pt)
        assert buf == pt

    @pytest.mark.parametrize(
        ("ctlen", "buflen"), [(26, 9), (26, 11), (31, 14), (36, 21)]
    )
    def test_decrypt_into_buffer_incorrect_size(self, ctlen, buflen):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        ct = b"x" * ctlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesccm.decrypt_into(nonce, ct, None, buf)

    def test_decrypt_into_invalid_tag(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        nonce = os.urandom(12)
        pt = b"some data"
        ad = b"additional"
        ct = aesccm.encrypt(nonce, pt, ad)
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 1
        buf = bytearray(len(pt))
        with pytest.raises(InvalidTag):
            aesccm.decrypt_into(nonce, bytes(corrupted_ct), ad, buf)
        assert buf == bytearray(len(pt))

    def test_decrypt_into_nonce_too_long(self):
        key = AESCCM.generate_key(128)
        aesccm = AESCCM(key)
        pt = b"encrypt me" * 6600
        nonce = os.urandom(13)
        buf = bytearray(len(pt))
        with pytest.raises(ValueError, match="Data too long for nonce"):
            aesccm.decrypt_into(nonce, pt, None, buf)


def _load_gcm_vectors():
    vectors = _load_all_params(
        os.path.join("ciphers", "AES", "GCM"),
        [
            "gcmDecrypt128.rsp",
            "gcmDecrypt192.rsp",
            "gcmDecrypt256.rsp",
            "gcmEncryptExtIV128.rsp",
            "gcmEncryptExtIV192.rsp",
            "gcmEncryptExtIV256.rsp",
        ],
        load_nist_vectors,
    )
    return [x for x in vectors if len(x["tag"]) == 32 and len(x["iv"]) >= 16]


class TestAESGCM:
    @pytest.mark.skipif(
        sys.platform not in {"linux", "darwin"} or sys.maxsize < 2**31,
        reason="mmap and 64-bit platform required",
    )
    def test_data_too_large(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = b"0" * 12

        large_data = large_mmap()

        with pytest.raises(OverflowError):
            aesgcm.encrypt(nonce, large_data, b"")

        with pytest.raises(OverflowError):
            aesgcm.encrypt(nonce, b"", large_data)

    def test_decrypt_data_too_short(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        with pytest.raises(InvalidTag):
            aesgcm.decrypt(b"0" * 12, b"0", None)

        with pytest.raises(InvalidTag):
            buf = bytearray(16)
            aesgcm.decrypt_into(b"0" * 12, b"0", None, buf)

    def test_vectors(self, backend, subtests):
        vectors = _load_gcm_vectors()
        for vector in vectors:
            with subtests.test():
                nonce = binascii.unhexlify(vector["iv"])

                if backend._fips_enabled and len(nonce) != 12:
                    # Red Hat disables non-96-bit IV support as part of its
                    # FIPS patches.
                    pytest.skip("Non-96-bit IVs unsupported in FIPS mode.")

                key = binascii.unhexlify(vector["key"])
                aad = binascii.unhexlify(vector["aad"])
                ct = binascii.unhexlify(vector["ct"])
                pt = binascii.unhexlify(vector.get("pt", b""))
                tag = binascii.unhexlify(vector["tag"])
                aesgcm = AESGCM(key)
                if vector.get("fail") is True:
                    with pytest.raises(InvalidTag):
                        aesgcm.decrypt(nonce, ct + tag, aad)
                else:
                    computed_ct = aesgcm.encrypt(nonce, pt, aad)
                    assert computed_ct[:-16] == ct
                    assert computed_ct[-16:] == tag
                    computed_pt = aesgcm.decrypt(nonce, ct + tag, aad)
                    assert computed_pt == pt

    @pytest.mark.parametrize(
        ("nonce", "data", "associated_data"),
        [
            [object(), b"data", b""],
            [b"0" * 12, object(), b""],
            [b"0" * 12, b"data", object()],
        ],
    )
    def test_params_not_bytes(self, nonce, data, associated_data):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        with pytest.raises(TypeError):
            aesgcm.encrypt(nonce, data, associated_data)

        with pytest.raises(TypeError):
            aesgcm.decrypt(nonce, data, associated_data)

    @pytest.mark.parametrize("length", [7, 129])
    def test_invalid_nonce_length(self, length, backend):
        if backend._fips_enabled:
            # Red Hat disables non-96-bit IV support as part of its FIPS
            # patches.
            pytest.skip("Non-96-bit IVs unsupported in FIPS mode.")

        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        with pytest.raises(ValueError):
            aesgcm.encrypt(b"\x00" * length, b"hi", None)
        with pytest.raises(ValueError):
            buf = bytearray(length)
            aesgcm.encrypt_into(b"\x00" * length, b"hi", None, buf)
        with pytest.raises(ValueError):
            aesgcm.decrypt(b"\x00" * length, b"hi", None)
        with pytest.raises(ValueError):
            buf = bytearray(16)
            aesgcm.decrypt_into(b"\x00" * length, b"hi", None, buf)

    def test_bad_key(self):
        with pytest.raises(TypeError):
            AESGCM(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESGCM(b"0" * 31)

    def test_bad_generate_key(self):
        with pytest.raises(TypeError):
            AESGCM.generate_key(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESGCM.generate_key(129)

    @pytest.mark.parametrize("key_size", [128, 192, 256])
    def test_context_reuse(self, key_size, backend):
        # FIPS mode only allows 12-byte nonces.
        nonce_lengths = [12] if backend._fips_enabled else [12, 8, 128, 12]
        _check_context_reuse(
            AESGCM, AESGCM.generate_key(key_size), nonce_lengths
        )

    def test_concurrent_use(self):
        _check_concurrent_use(AESGCM, AESGCM.generate_key(256))

    def test_associated_data_none_equal_to_empty_bytestring(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ct1 = aesgcm.encrypt(nonce, b"some_data", None)
        ct2 = aesgcm.encrypt(nonce, b"some_data", b"")
        assert ct1 == ct2
        pt1 = aesgcm.decrypt(nonce, ct1, None)
        pt2 = aesgcm.decrypt(nonce, ct2, b"")
        assert pt1 == pt2

    def test_buffer_protocol(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        pt = b"encrypt me"
        ad = b"additional"
        nonce = os.urandom(12)
        ct = aesgcm.encrypt(nonce, pt, ad)
        computed_pt = aesgcm.decrypt(nonce, ct, ad)
        assert computed_pt == pt
        aesgcm2 = AESGCM(bytearray(key))
        ct2 = aesgcm2.encrypt(bytearray(nonce), bytearray(pt), bytearray(ad))
        assert ct2 == ct
        b_nonce = bytearray(nonce)
        b_ct2 = bytearray(ct2)
        b_ad = bytearray(ad)
        computed_pt2 = aesgcm2.decrypt(b_nonce, b_ct2, b_ad)
        assert computed_pt2 == pt
        aesgcm3 = AESGCM(memoryview(key))
        m_nonce = memoryview(nonce)
        m_pt = memoryview(pt)
        m_ad = memoryview(ad)
        ct3 = aesgcm3.encrypt(m_nonce, m_pt, m_ad)
        assert ct3 == ct
        m_ct3 = memoryview(ct3)
        computed_pt3 = aesgcm3.decrypt(m_nonce, m_ct3, m_ad)
        assert computed_pt3 == pt

    def test_encrypt_into(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        pt = b"encrypt me"
        ad = b"additional"
        buf = bytearray(len(pt) + 16)
        n = aesgcm.encrypt_into(nonce, pt, ad, buf)
        assert n == len(pt) + 16
        ct = aesgcm.encrypt(nonce, pt, ad)
        assert buf == ct

    @pytest.mark.parametrize(
        ("ptlen", "buflen"), [(10, 25), (10, 27), (15, 30), (20, 37)]
    )
    def test_encrypt_into_buffer_incorrect_size(self, ptlen, buflen):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        pt = b"x" * ptlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesgcm.encrypt_into(nonce, pt, None, buf)

    def test_decrypt_into(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        pt = b"decrypt me"
        ad = b"additional"
        ct = aesgcm.encrypt(nonce, pt, ad)
        buf = bytearray(len(pt))
        n = aesgcm.decrypt_into(nonce, ct, ad, buf)
        assert n == len(pt)
        assert buf == pt

    @pytest.mark.parametrize(
        ("ctlen", "buflen"), [(26, 9), (26, 11), (31, 14), (36, 21)]
    )
    def test_decrypt_into_buffer_incorrect_size(self, ctlen, buflen):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ct = b"x" * ctlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesgcm.decrypt_into(nonce, ct, None, buf)

    def test_decrypt_into_invalid_tag(self):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        pt = b"some data"
        ad = b"additional"
        ct = aesgcm.encrypt(nonce, pt, ad)
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 1
        buf = bytearray(len(pt))
        with pytest.raises(InvalidTag):
            aesgcm.decrypt_into(nonce, bytes(corrupted_ct), ad, buf)
        assert buf == bytearray(len(pt))

    @pytest.mark.parametrize("offset", [0, 12])
    def test_encrypt_into_overlapping_buffer(self, offset):
        key = AESGCM.generate_key(128)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        pt = os.urandom(1000)
        ad = b"additional"
        ct = aesgcm.encrypt(nonce, pt, ad)

        buf = bytearray(offset + len(pt) + 16)
        buf[: len(pt)] = pt
        with pytest.raises(ValueError, match="must not overlap"):
            aesgcm.encrypt_into(
                nonce, memoryview(buf)[: len(pt)], ad, memoryview(buf)[offset:]
            )

        buf = bytearray(ct + bytes(offset))
        with pytest.raises(ValueError, match="must not overlap"):
            aesgcm.decrypt_into(
                nonce,
                memoryview(buf)[: len(ct)],
                ad,
                memoryview(buf)[offset : offset + len(pt)],
            )


@pytest.mark.skipif(
    _aead_supported(AESOCB3),
    reason="Requires OpenSSL without AESOCB3 support",
)
def test_aesocb3_unsupported_on_older_openssl():
    with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_CIPHER):
        AESOCB3(AESOCB3.generate_key(128))


@pytest.mark.skipif(
    not _aead_supported(AESOCB3),
    reason="Does not support AESOCB3",
)
class TestAESOCB3:
    @pytest.mark.skipif(
        sys.platform not in {"linux", "darwin"} or sys.maxsize < 2**31,
        reason="mmap and 64-bit platform required",
    )
    def test_data_too_large(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = b"0" * 12

        large_data = large_mmap()

        with pytest.raises(OverflowError):
            aesocb3.encrypt(nonce, large_data, b"")

        with pytest.raises(OverflowError):
            aesocb3.encrypt(nonce, b"", large_data)

    def test_vectors(self, subtests):
        vectors = []
        for f in [
            "rfc7253.txt",
            "openssl.txt",
            "test-vector-1-nonce104.txt",
            "test-vector-1-nonce112.txt",
            "test-vector-1-nonce120.txt",
        ]:
            vectors.extend(
                load_vectors_from_file(
                    os.path.join("ciphers", "AES", "OCB3", f),
                    load_nist_vectors,
                )
            )

        for vector in vectors:
            with subtests.test():
                nonce = binascii.unhexlify(vector["nonce"])
                key = binascii.unhexlify(vector["key"])
                aad = binascii.unhexlify(vector["aad"])
                ct = binascii.unhexlify(vector["ciphertext"])
                pt = binascii.unhexlify(vector.get("plaintext", b""))
                aesocb3 = AESOCB3(key)
                computed_ct = aesocb3.encrypt(nonce, pt, aad)
                assert computed_ct == ct
                computed_pt = aesocb3.decrypt(nonce, ct, aad)
                assert computed_pt == pt

    def test_vectors_invalid(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("ciphers", "AES", "OCB3", "rfc7253.txt"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                nonce = binascii.unhexlify(vector["nonce"])
                key = binascii.unhexlify(vector["key"])
                aad = binascii.unhexlify(vector["aad"])
                ct = binascii.unhexlify(vector["ciphertext"])
                aesocb3 = AESOCB3(key)
                with pytest.raises(InvalidTag):
                    badkey = AESOCB3(AESOCB3.generate_key(128))
                    badkey.decrypt(nonce, ct, aad)
                with pytest.raises(InvalidTag):
                    aesocb3.decrypt(nonce, b"nonsense", aad)
                with pytest.raises(InvalidTag):
                    aesocb3.decrypt(b"\x00" * 12, ct, aad)
                with pytest.raises(InvalidTag):
                    aesocb3.decrypt(nonce, ct, b"nonsense")

    @pytest.mark.parametrize(
        ("key_len", "expected"),
        [
            (128, b"g\xe9D\xd22V\xc5\xe0\xb6\xc6\x1f\xa2/\xdf\x1e\xa2"),
            (192, b"\xf6s\xf2\xc3\xe7\x17J\xae{\xae\x98l\xa9\xf2\x9e\x17"),
            (256, b"\xd9\x0e\xb8\xe9\xc9w\xc8\x8by\xddy=\x7f\xfa\x16\x1c"),
        ],
    )
    def test_rfc7253(self, key_len, expected):
        # This is derived from page 18 of RFC 7253, with a tag length of
        # 128 bits.

        k = AESOCB3(b"\x00" * ((key_len - 8) // 8) + b"\x80")

        c = b""

        for i in range(0, 128):
            s = b"\x00" * i
            n = (3 * i + 1).to_bytes(12, "big")
            c += k.encrypt(n, s, s)
            n = (3 * i + 2).to_bytes(12, "big")
            c += k.encrypt(n, s, b"")
            n = (3 * i + 3).to_bytes(12, "big")
            c += k.encrypt(n, b"", s)

        assert len(c) == 22400

        n = (385).to_bytes(12, "big")
        output = k.encrypt(n, b"", c)

        assert output == expected

    @pytest.mark.parametrize(
        ("nonce", "data", "associated_data"),
        [
            [object(), b"data", b""],
            [b"0" * 12, object(), b""],
            [b"0" * 12, b"data", object()],
        ],
    )
    def test_params_not_bytes(self, nonce, data, associated_data):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        with pytest.raises(TypeError):
            aesocb3.encrypt(nonce, data, associated_data)

        with pytest.raises(TypeError):
            aesocb3.decrypt(nonce, data, associated_data)

    def test_invalid_nonce_length(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        with pytest.raises(ValueError):
            aesocb3.encrypt(b"\x00" * 11, b"hi", None)
        with pytest.raises(ValueError):
            aesocb3.encrypt(b"\x00" * 16, b"hi", None)

        with pytest.raises(ValueError):
            buf = bytearray(18)
            aesocb3.encrypt_into(b"\x00" * 11, b"hi", None, buf)
        with pytest.raises(ValueError):
            buf = bytearray(18)
            aesocb3.encrypt_into(b"\x00" * 16, b"hi", None, buf)

        with pytest.raises(ValueError):
            aesocb3.decrypt(b"\x00" * 11, b"hi", None)
        with pytest.raises(ValueError):
            aesocb3.decrypt(b"\x00" * 16, b"hi", None)

        with pytest.raises(ValueError):
            buf = bytearray(16)
            aesocb3.decrypt_into(b"\x00" * 11, b"x" * 20, None, buf)
        with pytest.raises(ValueError):
            buf = bytearray(16)
            aesocb3.decrypt_into(b"\x00" * 16, b"x" * 20, None, buf)

    def test_bad_key(self):
        with pytest.raises(TypeError):
            AESOCB3(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESOCB3(b"0" * 31)

    def test_bad_generate_key(self):
        with pytest.raises(TypeError):
            AESOCB3.generate_key(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESOCB3.generate_key(129)

    def test_associated_data_none_equal_to_empty_bytestring(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        ct1 = aesocb3.encrypt(nonce, b"some_data", None)
        ct2 = aesocb3.encrypt(nonce, b"some_data", b"")
        assert ct1 == ct2
        pt1 = aesocb3.decrypt(nonce, ct1, None)
        pt2 = aesocb3.decrypt(nonce, ct2, b"")
        assert pt1 == pt2

    def test_buffer_protocol(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        pt = b"encrypt me"
        ad = b"additional"
        nonce = os.urandom(12)
        ct = aesocb3.encrypt(nonce, pt, ad)
        computed_pt = aesocb3.decrypt(nonce, ct, ad)
        assert computed_pt == pt
        aesocb3_ = AESOCB3(bytearray(key))
        ct2 = aesocb3_.encrypt(bytearray(nonce), pt, ad)
        assert ct2 == ct
        computed_pt2 = aesocb3_.decrypt(bytearray(nonce), ct2, ad)
        assert computed_pt2 == pt

    def test_encrypt_into(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        pt = b"encrypt me"
        ad = b"additional"
        buf = bytearray(len(pt) + 16)
        n = aesocb3.encrypt_into(nonce, pt, ad, buf)
        assert n == len(pt) + 16
        ct = aesocb3.encrypt(nonce, pt, ad)
        assert buf == ct

    @pytest.mark.parametrize(
        ("ptlen", "buflen"), [(10, 25), (10, 27), (15, 30), (20, 37)]
    )
    def test_encrypt_into_buffer_incorrect_size(self, ptlen, buflen):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        pt = b"x" * ptlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesocb3.encrypt_into(nonce, pt, None, buf)

    def test_decrypt_into(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        pt = b"decrypt me"
        ad = b"additional"
        ct = aesocb3.encrypt(nonce, pt, ad)
        buf = bytearray(len(pt))
        n = aesocb3.decrypt_into(nonce, ct, ad, buf)
        assert n == len(pt)
        assert buf == pt

    @pytest.mark.parametrize(
        ("ctlen", "buflen"), [(26, 9), (26, 11), (31, 14), (36, 21)]
    )
    def test_decrypt_into_buffer_incorrect_size(self, ctlen, buflen):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        ct = b"x" * ctlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesocb3.decrypt_into(nonce, ct, None, buf)

    def test_decrypt_into_invalid_tag(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        pt = b"some data"
        ad = b"additional"
        ct = aesocb3.encrypt(nonce, pt, ad)
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 1
        buf = bytearray(len(pt))
        with pytest.raises(InvalidTag):
            aesocb3.decrypt_into(nonce, bytes(corrupted_ct), ad, buf)
        assert buf == bytearray(len(pt))

    def test_decrypt_into_data_too_short(self):
        key = AESOCB3.generate_key(128)
        aesocb3 = AESOCB3(key)
        nonce = os.urandom(12)
        buf = bytearray(16)
        with pytest.raises(InvalidTag):
            aesocb3.decrypt_into(nonce, b"short", None, buf)


@pytest.mark.skipif(
    not _aead_supported(AESSIV),
    reason="Does not support AESSIV",
)
class TestAESSIV:
    @pytest.mark.skipif(
        sys.platform not in {"linux", "darwin"} or sys.maxsize < 2**31,
        reason="mmap and 64-bit platform required",
    )
    def test_data_too_large(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)

        large_data = large_mmap()

        with pytest.raises(OverflowError):
            aessiv.encrypt(large_data, None)

        with pytest.raises(OverflowError):
            aessiv.encrypt(b"irrelevant", [large_data])

        with pytest.raises(OverflowError):
            aessiv.decrypt(b"very very irrelevant", [large_data])

    def test_empty(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)

        if rust_openssl.CRYPTOGRAPHY_OPENSSL_350_OR_GREATER:
            assert (
                AESSIV(
                    b"+'\xe4)\xfbl\x02g\x8eX\x9c\xccD7\xc5\xad\xfbD\xb31\xabm!\xea2\x17'\xe6\xec\x03\xd3T"
                ).encrypt(b"", [b""])
                == b"\xb2\xb25N7$\xdc\xda\xa8^\xcf\x02\x9bI\xa9\x0c"
            )
        else:
            with pytest.raises(ValueError):
                aessiv.encrypt(b"", None)

            with pytest.raises(ValueError):
                buf = bytearray(16)
                aessiv.encrypt_into(b"", None, buf)

        with pytest.raises(InvalidTag):
            aessiv.decrypt(b"", None)

    def test_vectors(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("ciphers", "AES", "SIV", "openssl.txt"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                aad1 = vector.get("aad", None)
                aad2 = vector.get("aad2", None)
                aad3 = vector.get("aad3", None)
                aad = [
                    binascii.unhexlify(a)
                    for a in (aad1, aad2, aad3)
                    if a is not None
                ]
                ct = binascii.unhexlify(vector["ciphertext"])
                tag = binascii.unhexlify(vector["tag"])
                pt = binascii.unhexlify(vector.get("plaintext", b""))
                aessiv = AESSIV(key)
                computed_ct = aessiv.encrypt(pt, aad)
                assert computed_ct[:16] == tag
                assert computed_ct[16:] == ct
                computed_pt = aessiv.decrypt(computed_ct, aad)
                assert computed_pt == pt

    def test_vectors_invalid(self, subtests):
        vectors = load_vectors_from_file(
            os.path.join("ciphers", "AES", "SIV", "openssl.txt"),
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                aad1 = vector.get("aad", None)
                aad2 = vector.get("aad2", None)
                aad3 = vector.get("aad3", None)
                aad = [
                    binascii.unhexlify(a)
                    for a in (aad1, aad2, aad3)
                    if a is not None
                ]

                ct = binascii.unhexlify(vector["ciphertext"])
                aessiv = AESSIV(key)
                with pytest.raises(InvalidTag):
                    badkey = AESSIV(AESSIV.generate_key(256))
                    badkey.decrypt(ct, aad)
                with pytest.raises(InvalidTag):
                    aessiv.decrypt(ct, [*aad, b""])
                with pytest.raises(InvalidTag):
                    aessiv.decrypt(ct, [b"nonsense"])
                with pytest.raises(InvalidTag):
                    aessiv.decrypt(b"nonsense", aad)

    @pytest.mark.parametrize(
        ("data", "associated_data"),
        [
            [object(), [b""]],
            [b"data" * 5, [object()]],
            [b"data" * 5, b""],
        ],
    )
    def test_params_not_bytes(self, data, associated_data):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        with pytest.raises(TypeError):
            aessiv.encrypt(data, associated_data)

        with pytest.raises(TypeError):
            aessiv.decrypt(data, associated_data)

    def test_bad_key(self):
        with pytest.raises(TypeError):
            AESSIV(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESSIV(b"0" * 31)

    def test_bad_generate_key(self):
        with pytest.raises(TypeError):
            AESSIV.generate_key(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESSIV.generate_key(128)

    def test_data_too_short(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        with pytest.raises(InvalidTag):
            aessiv.decrypt(b"tooshort", None)
        with pytest.raises(InvalidTag):
            buf = bytearray(16)
            aessiv.decrypt_into(b"tooshort", None, buf)

    def test_associated_data_none_equal_to_empty_list(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        ct1 = aessiv.encrypt(b"some_data", None)
        ct2 = aessiv.encrypt(b"some_data", [])
        assert ct1 == ct2
        pt1 = aessiv.decrypt(ct1, None)
        pt2 = aessiv.decrypt(ct2, [])
        assert pt1 == pt2

    def test_buffer_protocol(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        pt = b"encrypt me"
        ad = [b"additional"]
        ct = aessiv.encrypt(pt, ad)
        computed_pt = aessiv.decrypt(ct, ad)
        assert computed_pt == pt
        aessiv = AESSIV(bytearray(key))
        ct2 = aessiv.encrypt(pt, ad)
        assert ct2 == ct
        computed_pt2 = aessiv.decrypt(ct2, ad)
        assert computed_pt2 == pt

    def test_encrypt_into(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        pt = b"encrypt me"
        ad = [b"additional"]
        buf = bytearray(len(pt) + 16)
        n = aessiv.encrypt_into(pt, ad, buf)
        assert n == len(pt) + 16
        ct = aessiv.encrypt(pt, ad)
        assert buf == ct

    @pytest.mark.parametrize(
        ("ptlen", "buflen"), [(10, 25), (10, 27), (15, 30), (20, 37)]
    )
    def test_encrypt_into_buffer_incorrect_size(self, ptlen, buflen):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        pt = b"x" * ptlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aessiv.encrypt_into(pt, None, buf)

    def test_decrypt_into(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        pt = b"decrypt me"
        ad = [b"additional"]
        ct = aessiv.encrypt(pt, ad)
        buf = bytearray(len(pt))
        n = aessiv.decrypt_into(ct, ad, buf)
        assert n == len(pt)
        assert buf == pt

    @pytest.mark.parametrize(
        ("ctlen", "buflen"), [(26, 9), (26, 11), (31, 14), (36, 21)]
    )
    def test_decrypt_into_buffer_incorrect_size(self, ctlen, buflen):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        ct = b"x" * ctlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aessiv.decrypt_into(ct, None, buf)

    def test_decrypt_into_invalid_tag(self):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        pt = b"some data"
        ad = [b"additional"]
        ct = aessiv.encrypt(pt, ad)
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 1
        buf = bytearray(len(pt))
        with pytest.raises(InvalidTag):
            aessiv.decrypt_into(bytes(corrupted_ct), ad, buf)
        assert buf == bytearray(len(pt))

    @pytest.mark.parametrize("offset", [0, 16])
    def test_encrypt_into_overlapping_buffer(self, offset):
        key = AESSIV.generate_key(256)
        aessiv = AESSIV(key)
        pt = os.urandom(1000)
        ad = [b"additional"]
        ct = aessiv.encrypt(pt, ad)

        buf = bytearray(len(pt) + 16)
        buf[offset : offset + len(pt)] = pt
        with pytest.raises(ValueError, match="must not overlap"):
            aessiv.encrypt_into(
                memoryview(buf)[offset : offset + len(pt)], ad, buf
            )

        buf = bytearray(ct)
        with pytest.raises(ValueError, match="must not overlap"):
            aessiv.decrypt_into(
                buf, ad, memoryview(buf)[offset : offset + len(pt)]
            )


@pytest.mark.skipif(
    not _aead_supported(AESGCMSIV),
    reason="Does not support AESGCMSIV",
)
class TestAESGCMSIV:
    @pytest.mark.skipif(
        sys.platform not in {"linux", "darwin"} or sys.maxsize < 2**31,
        reason="mmap and 64-bit platform required",
    )
    def test_data_too_large(self):
        key = AESGCMSIV.generate_key(256)
        nonce = os.urandom(12)
        aesgcmsiv = AESGCMSIV(key)

        large_data = large_mmap()

        with pytest.raises(OverflowError):
            aesgcmsiv.encrypt(nonce, large_data, None)

        with pytest.raises(OverflowError):
            aesgcmsiv.encrypt(nonce, b"irrelevant", large_data)

        with pytest.raises(OverflowError):
            aesgcmsiv.decrypt(nonce, b"very very irrelevant", large_data)

    def test_invalid_nonce_length(self):
        key = AESGCMSIV.generate_key(128)
        aesgcmsiv = AESGCMSIV(key)
        pt = b"hello"
        nonce = os.urandom(14)
        with pytest.raises(ValueError):
            aesgcmsiv.encrypt(nonce, pt, None)

        with pytest.raises(ValueError):
            buf = bytearray(len(pt) + 16)
            aesgcmsiv.encrypt_into(nonce, pt, None, buf)

        with pytest.raises(ValueError):
            aesgcmsiv.decrypt(nonce, pt, None)

        with pytest.raises(ValueError):
            buf = bytearray(16)
            aesgcmsiv.decrypt_into(nonce, b"x" * 20, None, buf)

    def test_empty(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)

        if (
            not rust_openssl.CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
            and not rust_openssl.CRYPTOGRAPHY_IS_BORINGSSL
            and not rust_openssl.CRYPTOGRAPHY_IS_AWSLC
        ):
            with pytest.raises(ValueError):
                aesgcmsiv.encrypt(nonce, b"", None)
        else:
            # From RFC 8452
            assert (
                AESGCMSIV(
                    b"\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                ).encrypt(
                    b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
                    b"",
                    b"",
                )
                == b"\xdc \xe2\xd8?%p[\xb4\x9eC\x9e\xcaV\xde%"
            )

        with pytest.raises(InvalidTag):
            aesgcmsiv.decrypt(nonce, b"", None)

    def test_vectors(self, subtests):
        vectors = _load_all_params(
            os.path.join("ciphers", "AES", "GCM-SIV"),
            [
                "openssl.txt",
                "aes-192-gcm-siv.txt",
            ],
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                nonce = binascii.unhexlify(vector["iv"])
                aad = binascii.unhexlify(vector.get("aad", b""))
                ct = binascii.unhexlify(vector["ciphertext"])
                tag = binascii.unhexlify(vector["tag"])
                pt = binascii.unhexlify(vector.get("plaintext", b""))

                # AWS-LC and BoringSSL only support AES-GCM-SIV with
                # 128- and 256-bit keys
                if len(key) == 24 and (
                    rust_openssl.CRYPTOGRAPHY_IS_BORINGSSL
                    or rust_openssl.CRYPTOGRAPHY_IS_AWSLC
                ):
                    continue

                aesgcmsiv = AESGCMSIV(key)
                computed_ct = aesgcmsiv.encrypt(nonce, pt, aad)
                assert computed_ct[:-16] == ct
                assert computed_ct[-16:] == tag
                computed_pt = aesgcmsiv.decrypt(nonce, computed_ct, aad)
                assert computed_pt == pt

    def test_vectors_invalid(self, subtests):
        vectors = _load_all_params(
            os.path.join("ciphers", "AES", "GCM-SIV"),
            [
                "openssl.txt",
                "aes-192-gcm-siv.txt",
            ],
            load_nist_vectors,
        )
        for vector in vectors:
            with subtests.test():
                key = binascii.unhexlify(vector["key"])
                nonce = binascii.unhexlify(vector["iv"])
                aad = binascii.unhexlify(vector.get("aad", b""))
                ct = binascii.unhexlify(vector["ciphertext"])

                # AWS-LC and BoringSSL only support AES-GCM-SIV with
                # 128- and 256-bit keys
                if len(key) == 24 and (
                    rust_openssl.CRYPTOGRAPHY_IS_BORINGSSL
                    or rust_openssl.CRYPTOGRAPHY_IS_AWSLC
                ):
                    continue

                aesgcmsiv = AESGCMSIV(key)
                with pytest.raises(InvalidTag):
                    badkey = AESGCMSIV(AESGCMSIV.generate_key(256))
                    badkey.decrypt(nonce, ct, aad)
                with pytest.raises(InvalidTag):
                    aesgcmsiv.decrypt(nonce, ct, b"nonsense")
                with pytest.raises(InvalidTag):
                    aesgcmsiv.decrypt(nonce, b"nonsense", aad)

    @pytest.mark.parametrize(
        ("nonce", "data", "associated_data"),
        [
            [object(), b"data", b""],
            [b"0" * 12, object(), b""],
            [b"0" * 12, b"data", object()],
        ],
    )
    def test_params_not_bytes(self, nonce, data, associated_data):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        with pytest.raises(TypeError):
            aesgcmsiv.encrypt(nonce, data, associated_data)

        with pytest.raises(TypeError):
            aesgcmsiv.decrypt(nonce, data, associated_data)

    def test_bad_key(self):
        with pytest.raises(TypeError):
            AESGCMSIV(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESGCMSIV(b"0" * 31)

        if (
            rust_openssl.CRYPTOGRAPHY_IS_BORINGSSL
            or rust_openssl.CRYPTOGRAPHY_IS_AWSLC
        ):
            with raises_unsupported_algorithm(_Reasons.UNSUPPORTED_CIPHER):
                AESGCMSIV(b"0" * 24)

    def test_bad_generate_key(self):
        with pytest.raises(TypeError):
            AESGCMSIV.generate_key(typing.cast(typing.Any, object()))

        with pytest.raises(ValueError):
            AESGCMSIV.generate_key(129)

    def test_associated_data_none_equal_to_empty_bytestring(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        ct1 = aesgcmsiv.encrypt(nonce, b"some_data", None)
        ct2 = aesgcmsiv.encrypt(nonce, b"some_data", b"")
        assert ct1 == ct2
        pt1 = aesgcmsiv.decrypt(nonce, ct1, None)
        pt2 = aesgcmsiv.decrypt(nonce, ct2, b"")
        assert pt1 == pt2

    def test_buffer_protocol(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        pt = b"encrypt me"
        ad = b"additional"
        ct = aesgcmsiv.encrypt(nonce, pt, ad)
        computed_pt = aesgcmsiv.decrypt(nonce, ct, ad)
        assert computed_pt == pt
        aesgcmsiv = AESGCMSIV(bytearray(key))
        ct2 = aesgcmsiv.encrypt(nonce, pt, ad)
        assert ct2 == ct
        computed_pt2 = aesgcmsiv.decrypt(nonce, ct2, ad)
        assert computed_pt2 == pt

    def test_encrypt_into(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        pt = b"encrypt me"
        ad = b"additional"
        buf = bytearray(len(pt) + 16)
        n = aesgcmsiv.encrypt_into(nonce, pt, ad, buf)
        assert n == len(pt) + 16
        ct = aesgcmsiv.encrypt(nonce, pt, ad)
        assert buf == ct

    @pytest.mark.parametrize(
        ("ptlen", "buflen"), [(10, 25), (10, 27), (15, 30), (20, 37)]
    )
    def test_encrypt_into_buffer_incorrect_size(self, ptlen, buflen):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        pt = b"x" * ptlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesgcmsiv.encrypt_into(nonce, pt, None, buf)

    def test_decrypt_into(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        pt = b"decrypt me"
        ad = b"additional"
        ct = aesgcmsiv.encrypt(nonce, pt, ad)
        buf = bytearray(len(pt))
        n = aesgcmsiv.decrypt_into(nonce, ct, ad, buf)
        assert n == len(pt)
        assert buf == pt

    @pytest.mark.parametrize(
        ("ctlen", "buflen"), [(26, 9), (26, 11), (31, 14), (36, 21)]
    )
    def test_decrypt_into_buffer_incorrect_size(self, ctlen, buflen):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        ct = b"x" * ctlen
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            aesgcmsiv.decrypt_into(nonce, ct, None, buf)

    def test_decrypt_into_invalid_tag(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        pt = b"some data"
        ad = b"additional"
        ct = aesgcmsiv.encrypt(nonce, pt, ad)
        # Corrupt the ciphertext
        corrupted_ct = bytearray(ct)
        corrupted_ct[0] ^= 1
        buf = bytearray(len(pt))
        with pytest.raises(InvalidTag):
            aesgcmsiv.decrypt_into(nonce, bytes(corrupted_ct), ad, buf)
        assert buf == bytearray(len(pt))

    def test_decrypt_into_data_too_short(self):
        key = AESGCMSIV.generate_key(256)
        aesgcmsiv = AESGCMSIV(key)
        nonce = os.urandom(12)
        buf = bytearray(16)
        with pytest.raises(InvalidTag):
            aesgcmsiv.decrypt_into(nonce, b"short", None, buf)
