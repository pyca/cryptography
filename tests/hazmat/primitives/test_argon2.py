# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


import base64
import binascii
import os
import threading

import pytest

from cryptography.exceptions import AlreadyFinalized, InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import (
    Argon2d,
    Argon2i,
    Argon2id,
)
from tests.utils import (
    load_nist_vectors,
    load_vectors_from_file,
    raises_unsupported_algorithm,
)

variants = (Argon2d, Argon2i, Argon2id)

vectors: list[tuple[type, dict]] = []
for clazz in variants:
    vectors.extend(
        (clazz, x)
        for x in load_vectors_from_file(
            os.path.join("KDF", f"{clazz.__name__.lower()}.txt"),
            load_nist_vectors,
        )
    )


@pytest.mark.supported(
    only_if=lambda backend: not backend.argon2_supported(),
    skip_message="Supports argon2 so can't test unsupported path",
)
def test_unsupported_backend():
    with raises_unsupported_algorithm(None):
        Argon2id(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )


@pytest.mark.supported(
    only_if=lambda backend: backend.argon2_supported(),
    skip_message="Argon2id not supported by this version of OpenSSL",
)
class TestArgon2:
    @staticmethod
    @pytest.fixture(scope="class", params=variants)
    def clazz(request) -> type:
        return request.param

    @pytest.mark.parametrize(
        "params", vectors, ids=lambda x: f"{x[0].__name__}-params"
    )
    def test_derive(self, params):
        argon_clazz, params = params
        salt = binascii.unhexlify(params["salt"])
        ad = binascii.unhexlify(params["ad"]) if "ad" in params else None
        secret = (
            binascii.unhexlify(params["secret"])
            if "secret" in params
            else None
        )
        length = int(params["length"])
        iterations = int(params["iter"])
        lanes = int(params["lanes"])
        memory_cost = int(params["memcost"])
        password = binascii.unhexlify(params["pass"])
        derived_key = params["output"].lower()

        variant = argon_clazz(
            salt=salt,
            length=length,
            iterations=iterations,
            lanes=lanes,
            memory_cost=memory_cost,
            ad=ad,
            secret=secret,
        )
        assert binascii.hexlify(variant.derive(password)) == derived_key

    def test_invalid_types(self, clazz):
        with pytest.raises(TypeError):
            clazz(
                salt="notbytes",
                length=32,
                iterations=1,
                lanes=1,
                memory_cost=32,
                ad=None,
                secret=None,
            )

        with pytest.raises(TypeError):
            clazz(
                salt=b"b" * 8,
                length=32,
                iterations=1,
                lanes=1,
                memory_cost=32,
                ad="string",
                secret=None,
            )

        with pytest.raises(TypeError):
            clazz(
                salt=b"b" * 8,
                length=32,
                iterations=1,
                lanes=1,
                memory_cost=32,
                ad=None,
                secret="string",
            )

    @pytest.mark.parametrize(
        "params",
        [
            (b"b" * 7, 3, 1, 1, 32),  # salt < 8
            (b"b" * 8, 3, 1, 1, 32),  # length < 4
            (b"b" * 8, 32, 0, 1, 32),  # iterations < 1
            (b"b" * 8, 32, 1, 0, 32),  # lanes < 1
            (b"b" * 8, 32, 1, 1, 7),  # memory_cost < 8 * lanes
            (b"b" * 8, 32, 1, 32, 200),  # memory_cost < 8 * lanes
        ],
    )
    def test_invalid_values(self, clazz, params):
        (salt, length, iterations, lanes, memory_cost) = params
        with pytest.raises(ValueError):
            clazz(
                salt=salt,
                length=length,
                iterations=iterations,
                lanes=lanes,
                memory_cost=memory_cost,
            )

    @pytest.mark.malloc_failure
    def test_argon2_malloc_failure(self, clazz):
        # memory_cost is in KiB, so 2**32 - 1 KiB is ~4 TiB. This should
        # fail to allocate on any reasonable system.
        argon2 = clazz(
            salt=b"salt" * 2,
            length=32,
            iterations=1,
            lanes=1,
            memory_cost=2**32 - 1,
        )
        with pytest.raises(MemoryError):
            argon2.derive(b"password")

    def test_concurrent_multi_lane_derive(self, clazz):
        # Concurrent multi-lane derivations used to deadlock in OpenSSL's
        # shared thread pool. Daemon threads so a regression fails the test
        # instead of hanging the interpreter.
        lanes = 4
        expected = clazz(
            salt=b"salt" * 4,
            length=32,
            iterations=1,
            lanes=lanes,
            memory_cost=8 * lanes,
        ).derive(b"password")
        results: list[bytes] = []

        def derive() -> None:
            results.append(
                clazz(
                    salt=b"salt" * 4,
                    length=32,
                    iterations=1,
                    lanes=lanes,
                    memory_cost=8 * lanes,
                ).derive(b"password")
            )

        threads = [
            threading.Thread(target=derive, daemon=True) for _ in range(4)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
            assert not t.is_alive()
        assert results == [expected] * len(threads)

    def test_already_finalized(self, clazz):
        argon2id = clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )
        argon2id.derive(b"password")
        with pytest.raises(AlreadyFinalized):
            argon2id.derive(b"password")

    def test_already_finalized_verify(self, clazz):
        argon2id = clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )
        digest = argon2id.derive(b"password")
        with pytest.raises(AlreadyFinalized):
            argon2id.verify(b"password", digest)

    @pytest.mark.parametrize("digest", [b"invalidkey", b"0" * 32])
    def test_invalid_verify(self, clazz, digest):
        argon2id = clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )
        with pytest.raises(InvalidKey):
            argon2id.verify(b"password", digest)

    def test_verify(self, clazz):
        argon2id = clazz(
            salt=b"salt" * 2,
            length=32,
            iterations=1,
            lanes=1,
            memory_cost=32,
            ad=None,
            secret=None,
        )
        digest = argon2id.derive(b"password")
        clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        ).verify(b"password", digest)

    def test_derive_into(self, clazz):
        argon2 = clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )
        buf = bytearray(32)
        n = argon2.derive_into(b"password", buf)
        assert n == 32
        # Verify the output matches what derive would produce
        argon2_2 = clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )
        expected = argon2_2.derive(b"password")
        assert buf == expected

    @pytest.mark.parametrize(
        ("buflen", "outlen"), [(31, 32), (33, 32), (16, 32), (64, 32)]
    )
    def test_derive_into_buffer_incorrect_size(self, clazz, buflen, outlen):
        argon2 = clazz(
            salt=b"salt" * 2,
            length=outlen,
            iterations=1,
            lanes=1,
            memory_cost=32,
        )
        buf = bytearray(buflen)
        with pytest.raises(ValueError, match="buffer must be"):
            argon2.derive_into(b"password", buf)

    def test_derive_into_already_finalized(self, clazz):
        argon2 = clazz(
            salt=b"salt" * 2, length=32, iterations=1, lanes=1, memory_cost=32
        )
        buf = bytearray(32)
        argon2.derive_into(b"password", buf)
        with pytest.raises(AlreadyFinalized):
            argon2.derive_into(b"password2", buf)

    def test_derive_phc_encoded(self):
        # Test that we can generate a PHC formatted string
        argon2id = Argon2id(
            salt=b"0" * 8,
            length=32,
            iterations=2,
            lanes=2,
            memory_cost=64,
        )
        encoded = argon2id.derive_phc_encoded(b"password")

        # Verify the general format is correct
        assert encoded == (
            "$argon2id$v=19$m=64,t=2,p=2$"
            "MDAwMDAwMDA$"
            "jFn1qYAgmfVKFWVeUGQcVK4d8RSiQJFTS7R7VII+fRk"
        )

    def test_verify_phc_encoded(self, clazz):
        # First generate a PHC string
        argon2 = clazz(
            salt=b"0" * 8,
            length=32,
            iterations=1,
            lanes=1,
            memory_cost=32,
        )
        encoded = argon2.derive_phc_encoded(b"password")

        clazz.verify_phc_encoded(b"password", encoded)
        clazz(
            salt=b"0" * 8,
            length=32,
            iterations=1,
            lanes=1,
            memory_cost=32,
        ).verify(b"password", base64.b64decode(encoded.split("$")[-1] + "="))

        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(b"wrong_password", encoded)

    def test_verify_phc_vector(self):
        # From https://github.com/P-H-C/phc-string-format/blob/master/phc-sf-spec.md#example
        Argon2id.verify_phc_encoded(
            b"hunter2",
            "$argon2id$v=19$m=65536,t=2,p=1$gZiV/M1gPc22ElAH/Jh1Hw$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno",
            secret=b"pepper",
        )

    def test_verify_phc_encoded_invalid_format(self, clazz):
        # Totally invalid string
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(b"password", "not-a-valid-format")

        # Invalid algorithm
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", "$krypton7$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$hash"
            )

        # Incorrect variant specified, offer a more helpful error message
        wrong_variant = "argon2id" if clazz is not Argon2id else "argon2d"
        with pytest.raises(InvalidKey, match="did you mean to use"):
            clazz.verify_phc_encoded(
                b"password",
                f"${wrong_variant}$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$!invalid!",
            )

        variant = clazz.__name__.lower()

        # Invalid version
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=18$m=32,t=1,p=1$c2FsdHNhbHQ$hash"
            )

        # Missing parameters
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=32,t=1$c2FsdHNhbHQ$hash"
            )

        # Parameters in wrong order
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$t=1,m=32,p=1$c2FsdHNhbHQ$hash"
            )

        # Invalid memory cost
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=abc,t=1,p=1$!invalid!$hash"
            )

        # Invalid iterations
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=32,t=abc,p=1$!invalid!$hash"
            )

        # Invalid lanes
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=32,t=1,p=abc$!invalid!$hash"
            )

        # Invalid base64 in salt
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=32,t=1,p=1$!invalid!$hash"
            )

        # Invalid base64 in hash
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password",
                f"${variant}$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$!invalid!",
            )

        hash_b64 = "jFn1qYAgmfVKFWVeUGQcVK4d8RSiQJFTS7R7VII+fRk"

        # Memory cost below 8 * lanes
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password",
                f"${variant}$v=19$m=0,t=1,p=1$c2FsdHNhbHQ${hash_b64}",
            )

        # Zero iterations
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password",
                f"${variant}$v=19$m=32,t=0,p=1$c2FsdHNhbHQ${hash_b64}",
            )

        # Zero lanes
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password",
                f"${variant}$v=19$m=32,t=1,p=0$c2FsdHNhbHQ${hash_b64}",
            )

        # Salt shorter than 8 bytes
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=32,t=1,p=1$c2FsdA${hash_b64}"
            )

        # Hash shorter than 4 bytes
        with pytest.raises(InvalidKey):
            clazz.verify_phc_encoded(
                b"password", f"${variant}$v=19$m=32,t=1,p=1$c2FsdHNhbHQ$aGFz"
            )
