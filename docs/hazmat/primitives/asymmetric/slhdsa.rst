.. hazmat::

SLH-DSA signing
===============

.. currentmodule:: cryptography.hazmat.primitives.asymmetric.slhdsa

SLH-DSA is a stateless, hash-based post-quantum digital signature algorithm,
standardized in `FIPS 205`_. Its security rests only on the properties of its
underlying hash function, which makes it a conservative choice. In exchange,
its signatures are large and signing is slow.

``cryptography`` supports the SLH-DSA-SHA2-128s parameter set, which has small
signatures (for SLH-DSA) and fast verification, at the cost of slow signing.
It is supported with OpenSSL 3.5 and later, and with BoringSSL.

SLH-DSA signs the whole message: there is no way to sign or verify a message
incrementally, so the message must fit in memory.

Signing & Verification
~~~~~~~~~~~~~~~~~~~~~~

.. doctest::
    :skipif: not _backend.slhdsa_supported()

    >>> from cryptography.hazmat.primitives.asymmetric.slhdsa import SLHDSASHA2128sPrivateKey
    >>> private_key = SLHDSASHA2128sPrivateKey.generate()
    >>> signature = private_key.sign(b"my authenticated message")
    >>> public_key = private_key.public_key()
    >>> public_key.verify(signature, b"my authenticated message")

Context-based Signing & Verification
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

SLH-DSA supports context strings to bind additional information to
signatures. The context can be up to 255 bytes and is used to differentiate
signatures in different contexts or protocols.

.. doctest::
    :skipif: not _backend.slhdsa_supported()

    >>> from cryptography.hazmat.primitives.asymmetric.slhdsa import SLHDSASHA2128sPrivateKey
    >>> private_key = SLHDSASHA2128sPrivateKey.generate()
    >>> context = b"firmware-signature-v1"
    >>> signature = private_key.sign(b"my authenticated message", context)
    >>> public_key = private_key.public_key()
    >>> # Verification requires the same context
    >>> public_key.verify(signature, b"my authenticated message", context)

Checking for support
~~~~~~~~~~~~~~~~~~~~

.. function:: is_supported()

    .. versionadded:: 52.0.0

    Check whether SLH-DSA-SHA2-128s is supported by the backend
    ``cryptography`` is using.

    :returns: ``True`` if SLH-DSA-SHA2-128s is supported, ``False``
        otherwise.
    :rtype: bool

Key interfaces
~~~~~~~~~~~~~~

.. class:: SLHDSASHA2128sPrivateKey

    .. versionadded:: 52.0.0

    .. classmethod:: generate()

        Generate an SLH-DSA-SHA2-128s private key.

        :returns: :class:`SLHDSASHA2128sPrivateKey`

        :raises cryptography.exceptions.UnsupportedAlgorithm: If
            SLH-DSA-SHA2-128s is not supported by the backend
            ``cryptography`` is using.

    .. classmethod:: from_private_bytes(data)

        Load an SLH-DSA-SHA2-128s private key from its raw `FIPS 205`_
        encoding, ``SK.seed || SK.prf || PK.seed || PK.root``.

        The private key includes the public key (``PK.seed || PK.root``).
        Loading checks that ``PK.root`` matches the rest of the private key,
        which takes about as long as generating a key.

        :param data: 64 byte private key.
        :type data: :term:`bytes-like`

        :returns: :class:`SLHDSASHA2128sPrivateKey`

        :raises ValueError: If the private key is not 64 bytes, or if its
            ``PK.root`` does not match the rest of the key.

        :raises cryptography.exceptions.UnsupportedAlgorithm: If
            SLH-DSA-SHA2-128s is not supported by the backend
            ``cryptography`` is using.

        .. doctest::
            :skipif: not _backend.slhdsa_supported()

            >>> from cryptography.hazmat.primitives.asymmetric import slhdsa
            >>> private_key = slhdsa.SLHDSASHA2128sPrivateKey.generate()
            >>> private_bytes = private_key.private_bytes_raw()
            >>> same_key = slhdsa.SLHDSASHA2128sPrivateKey.from_private_bytes(private_bytes)

    .. method:: public_key()

        :returns: :class:`SLHDSASHA2128sPublicKey`

    .. method:: sign(data, context=None)

        Sign the data using SLH-DSA-SHA2-128s. An optional context string can
        be provided. Signing is randomized (the "hedged" variant from
        `FIPS 205`_), so signing the same data twice gives different
        signatures.

        Signing is slow, so the GIL is released while it runs.

        :param data: The data to sign.
        :type data: :term:`bytes-like`

        :param context: An optional context string (up to 255 bytes).
        :type context: :term:`bytes-like` or ``None``

        :returns bytes: The signature (7856 bytes).

        :raises ValueError: If the context is longer than 255 bytes.

    .. method:: private_bytes(encoding, format, encryption_algorithm)

        Allows serialization of the key to bytes. Encoding (
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.PEM`,
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.DER`, or
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.Raw`) and
        format (
        :attr:`~cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8`
        or
        :attr:`~cryptography.hazmat.primitives.serialization.PrivateFormat.Raw`
        ) are chosen to define the exact serialization. PKCS#8 serialization
        follows :rfc:`9909`.

        :param encoding: A value from the
            :class:`~cryptography.hazmat.primitives.serialization.Encoding` enum.

        :param format: A value from the
            :class:`~cryptography.hazmat.primitives.serialization.PrivateFormat`
            enum. If the ``encoding`` is
            :attr:`~cryptography.hazmat.primitives.serialization.Encoding.Raw`
            then ``format`` must be
            :attr:`~cryptography.hazmat.primitives.serialization.PrivateFormat.Raw`
            , otherwise it must be
            :attr:`~cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8`.

        :param encryption_algorithm: An instance of an object conforming to the
            :class:`~cryptography.hazmat.primitives.serialization.KeySerializationEncryption`
            interface.

        :return bytes: Serialized key.

    .. method:: private_bytes_raw()

        Allows serialization of the key to raw bytes. This method is a
        convenience shortcut for calling :meth:`private_bytes` with
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.Raw`
        encoding,
        :attr:`~cryptography.hazmat.primitives.serialization.PrivateFormat.Raw`
        format, and
        :class:`~cryptography.hazmat.primitives.serialization.NoEncryption`.

        :return bytes: Raw key (64 bytes,
            ``SK.seed || SK.prf || PK.seed || PK.root``).

.. class:: SLHDSASHA2128sPublicKey

    .. versionadded:: 52.0.0

    .. classmethod:: from_public_bytes(data)

        Load an SLH-DSA-SHA2-128s public key from its raw `FIPS 205`_
        encoding, ``PK.seed || PK.root``.

        :param data: 32 byte public key.
        :type data: :term:`bytes-like`

        :returns: :class:`SLHDSASHA2128sPublicKey`

        :raises ValueError: If the public key is not 32 bytes.

        :raises cryptography.exceptions.UnsupportedAlgorithm: If
            SLH-DSA-SHA2-128s is not supported by the backend
            ``cryptography`` is using.

        .. doctest::
            :skipif: not _backend.slhdsa_supported()

            >>> from cryptography.hazmat.primitives import serialization
            >>> from cryptography.hazmat.primitives.asymmetric import slhdsa
            >>> private_key = slhdsa.SLHDSASHA2128sPrivateKey.generate()
            >>> public_key = private_key.public_key()
            >>> public_bytes = public_key.public_bytes(
            ...     encoding=serialization.Encoding.Raw,
            ...     format=serialization.PublicFormat.Raw
            ... )
            >>> loaded_public_key = slhdsa.SLHDSASHA2128sPublicKey.from_public_bytes(public_bytes)

    .. method:: public_bytes(encoding, format)

        Allows serialization of the key to bytes. Encoding (
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.PEM`,
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.DER`, or
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.Raw`) and
        format (
        :attr:`~cryptography.hazmat.primitives.serialization.PublicFormat.SubjectPublicKeyInfo`
        or
        :attr:`~cryptography.hazmat.primitives.serialization.PublicFormat.Raw`
        ) are chosen to define the exact serialization.
        SubjectPublicKeyInfo serialization follows :rfc:`9909`.

        :param encoding: A value from the
            :class:`~cryptography.hazmat.primitives.serialization.Encoding` enum.

        :param format: A value from the
            :class:`~cryptography.hazmat.primitives.serialization.PublicFormat`
            enum. If the ``encoding`` is
            :attr:`~cryptography.hazmat.primitives.serialization.Encoding.Raw`
            then ``format`` must be
            :attr:`~cryptography.hazmat.primitives.serialization.PublicFormat.Raw`
            , otherwise it must be
            :attr:`~cryptography.hazmat.primitives.serialization.PublicFormat.SubjectPublicKeyInfo`.

        :returns bytes: The public key bytes.

    .. method:: public_bytes_raw()

        Allows serialization of the key to raw bytes. This method is a
        convenience shortcut for calling :meth:`public_bytes` with
        :attr:`~cryptography.hazmat.primitives.serialization.Encoding.Raw`
        encoding and
        :attr:`~cryptography.hazmat.primitives.serialization.PublicFormat.Raw`
        format.

        :return bytes: 32-byte raw public key (``PK.seed || PK.root``).

    .. method:: verify(signature, data, context=None)

        Verify a signature using SLH-DSA-SHA2-128s. If a context string was
        used during signing, the same context must be provided for
        verification to succeed.

        :param signature: The signature to verify.
        :type signature: :term:`bytes-like`

        :param data: The data to verify.
        :type data: :term:`bytes-like`

        :param context: An optional context string (up to 255 bytes) that was
            used during signing.
        :type context: :term:`bytes-like` or ``None``

        :returns: None

        :raises cryptography.exceptions.InvalidSignature: Raised when the
            signature cannot be verified.

        :raises ValueError: If the context is longer than 255 bytes.


.. _`FIPS 205`: https://csrc.nist.gov/pubs/fips/205/final
