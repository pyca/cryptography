# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import abc

from cryptography.exceptions import UnsupportedAlgorithm, _Reasons
from cryptography.hazmat.bindings._rust import openssl as rust_openssl
from cryptography.hazmat.primitives import _serialization
from cryptography.utils import Buffer


def is_supported() -> bool:
    """
    Returns ``True`` if SLH-DSA-SHA2-128s is supported by the backend
    ``cryptography`` is using, and ``False`` otherwise.
    """
    from cryptography.hazmat.backends.openssl.backend import backend

    return backend.slhdsa_supported()


class SLHDSASHA2128sPublicKey(metaclass=abc.ABCMeta):
    @classmethod
    def from_public_bytes(cls, data: Buffer) -> SLHDSASHA2128sPublicKey:
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.slhdsa_supported():
            raise UnsupportedAlgorithm(
                "SLH-DSA-SHA2-128s is not supported by this backend.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )

        return rust_openssl.slhdsa.from_slhdsa_sha2_128s_public_bytes(data)

    @abc.abstractmethod
    def public_bytes(
        self,
        encoding: _serialization.Encoding,
        format: _serialization.PublicFormat,
    ) -> bytes:
        """
        The serialized bytes of the public key.
        """

    @abc.abstractmethod
    def public_bytes_raw(self) -> bytes:
        """
        The raw bytes of the public key.
        Equivalent to public_bytes(Raw, Raw).

        The public key is 32 bytes (PK.seed || PK.root).
        """

    @abc.abstractmethod
    def verify(
        self,
        signature: Buffer,
        data: Buffer,
        context: Buffer | None = None,
    ) -> None:
        """
        Verify the signature.
        """

    @abc.abstractmethod
    def __eq__(self, other: object) -> bool:
        """
        Checks equality.
        """

    @abc.abstractmethod
    def __copy__(self) -> SLHDSASHA2128sPublicKey:
        """
        Returns a copy.
        """

    @abc.abstractmethod
    def __deepcopy__(self, memo: dict) -> SLHDSASHA2128sPublicKey:
        """
        Returns a deep copy.
        """


if hasattr(rust_openssl, "slhdsa"):
    SLHDSASHA2128sPublicKey.register(
        rust_openssl.slhdsa.SLHDSASHA2128sPublicKey
    )


class SLHDSASHA2128sPrivateKey(metaclass=abc.ABCMeta):
    @classmethod
    def generate(cls) -> SLHDSASHA2128sPrivateKey:
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.slhdsa_supported():
            raise UnsupportedAlgorithm(
                "SLH-DSA-SHA2-128s is not supported by this backend.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )

        return rust_openssl.slhdsa.generate_slhdsa_sha2_128s_key()

    @classmethod
    def from_private_bytes(cls, data: Buffer) -> SLHDSASHA2128sPrivateKey:
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.slhdsa_supported():
            raise UnsupportedAlgorithm(
                "SLH-DSA-SHA2-128s is not supported by this backend.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )

        return rust_openssl.slhdsa.from_slhdsa_sha2_128s_private_bytes(data)

    @abc.abstractmethod
    def public_key(self) -> SLHDSASHA2128sPublicKey:
        """
        The SLHDSASHA2128sPublicKey derived from the private key.
        """

    @abc.abstractmethod
    def private_bytes(
        self,
        encoding: _serialization.Encoding,
        format: _serialization.PrivateFormat,
        encryption_algorithm: _serialization.KeySerializationEncryption,
    ) -> bytes:
        """
        The serialized bytes of the private key.
        """

    @abc.abstractmethod
    def private_bytes_raw(self) -> bytes:
        """
        The raw bytes of the private key.
        Equivalent to private_bytes(Raw, Raw, NoEncryption()).

        The private key is 64 bytes (SK.seed || SK.prf || PK.seed || PK.root).
        """

    @abc.abstractmethod
    def sign(self, data: Buffer, context: Buffer | None = None) -> bytes:
        """
        Signs the data.
        """

    @abc.abstractmethod
    def __copy__(self) -> SLHDSASHA2128sPrivateKey:
        """
        Returns a copy.
        """

    @abc.abstractmethod
    def __deepcopy__(self, memo: dict) -> SLHDSASHA2128sPrivateKey:
        """
        Returns a deep copy.
        """


if hasattr(rust_openssl, "slhdsa"):
    SLHDSASHA2128sPrivateKey.register(
        rust_openssl.slhdsa.SLHDSASHA2128sPrivateKey
    )
