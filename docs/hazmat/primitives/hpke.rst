.. hazmat::

HPKE (Hybrid Public Key Encryption)
===================================

.. module:: cryptography.hazmat.primitives.hpke

HPKE is a standard for public key encryption that combines a Key Encapsulation
Mechanism (KEM), a Key Derivation Function (KDF), and an Authenticated
Encryption with Associated Data (AEAD) scheme. It is defined in :rfc:`9180`.

HPKE provides authenticated encryption: the recipient can be certain that the
message was encrypted by someone who knows the recipient's public key, but
the sender is anonymous. Each call to :meth:`Suite.encrypt` generates a fresh
ephemeral key pair, so encrypting the same plaintext twice will produce
different ciphertext.

The ``info`` parameter should be used to bind the encryption to a specific
context (e.g., "MyApp-v1-UserMessages"). Per :rfc:`9180#section-8.1`,
applications using single-shot APIs should use the ``info`` parameter for
specifying auxiliary authenticated information.

.. versionadded:: 47.0.0

.. code-block:: python

    from cryptography.hazmat.primitives.hpke import (
        AEAD, KDF, KEM, MLKEM768X25519PrivateKey, Suite
    )
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    suite = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)

    # Generate recipient key pair
    private_key = MLKEM768X25519PrivateKey(
        mlkem.MLKEM768PrivateKey.generate(),
        x25519.X25519PrivateKey.generate(),
    )
    public_key = private_key.public_key()

    # Encrypt
    ciphertext = suite.encrypt(b"secret message", public_key, info=b"app info")

    # Decrypt
    plaintext = suite.decrypt(ciphertext, private_key, info=b"app info")

To send several messages after a single key encapsulation, set up a
:class:`EncryptionContext` and a :class:`DecryptionContext`. Each message may
carry its own associated data (``aad``), which is authenticated but not
encrypted. Messages must be decrypted in the order they were encrypted.

.. code-block:: python

    from cryptography.hazmat.primitives.hpke import (
        AEAD, KDF, KEM, MLKEM768X25519PrivateKey, Suite
    )
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    suite = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)

    private_key = MLKEM768X25519PrivateKey(
        mlkem.MLKEM768PrivateKey.generate(),
        x25519.X25519PrivateKey.generate(),
    )
    public_key = private_key.public_key()

    # Sender
    enc, encryptor = suite.setup_encryptor(public_key, info=b"app info")
    ct1 = encryptor.encrypt(b"first message", aad=b"header 1")
    ct2 = encryptor.encrypt(b"second message", aad=b"header 2")

    # Recipient, given enc
    decryptor = suite.setup_decryptor(enc, private_key, info=b"app info")
    assert decryptor.decrypt(ct1, aad=b"header 1") == b"first message"
    assert decryptor.decrypt(ct2, aad=b"header 2") == b"second message"

.. class:: Suite(kem, kdf, aead)

    An HPKE cipher suite combining a KEM, KDF, and AEAD.

    :param kem: The key encapsulation mechanism.
    :type kem: :class:`KEM`
    :param kdf: The key derivation function.
    :type kdf: :class:`KDF`
    :param aead: The authenticated encryption algorithm.
    :type aead: :class:`AEAD`

    .. method:: encrypt(plaintext, public_key, info=b"")

        Encrypt a message using HPKE.

        :param bytes plaintext: The message to encrypt.
        :param public_key: The recipient's public key. The type must match the
            :class:`KEM` chosen for the suite:
            :class:`~cryptography.hazmat.primitives.asymmetric.x25519.X25519PublicKey`
            for :attr:`KEM.X25519`;
            :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey`
            on the corresponding curve for :attr:`KEM.P256`,
            :attr:`KEM.P384`, and :attr:`KEM.P521`;
            :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PublicKey`
            for :attr:`KEM.MLKEM768`;
            :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM1024PublicKey`
            for :attr:`KEM.MLKEM1024`;
            :class:`MLKEM768X25519PublicKey` for :attr:`KEM.MLKEM768_X25519`;
            and :class:`MLKEM1024P384PublicKey` for :attr:`KEM.MLKEM1024_P384`.
        :param bytes info: Application-specific context string for binding the
            encryption to a specific application or protocol.
        :returns: The encapsulated key concatenated with ciphertext (enc || ct).
        :rtype: bytes

    .. method:: decrypt(ciphertext, private_key, info=b"")

        Decrypt a message using HPKE.

        :param bytes ciphertext: The enc || ct value from :meth:`encrypt`.
        :param private_key: The recipient's private key. The type must match the
            :class:`KEM` chosen for the suite:
            :class:`~cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey`
            for :attr:`KEM.X25519`;
            :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey`
            on the corresponding curve for :attr:`KEM.P256`,
            :attr:`KEM.P384`, and :attr:`KEM.P521`;
            :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey`
            for :attr:`KEM.MLKEM768`;
            :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM1024PrivateKey`
            for :attr:`KEM.MLKEM1024`;
            :class:`MLKEM768X25519PrivateKey` for :attr:`KEM.MLKEM768_X25519`;
            and :class:`MLKEM1024P384PrivateKey` for :attr:`KEM.MLKEM1024_P384`.
        :param bytes info: Application-specific context string (must match the
            value used during encryption).
        :returns: The decrypted plaintext.
        :rtype: bytes
        :raises cryptography.exceptions.InvalidTag: If decryption fails.

    .. method:: setup_encryptor(public_key, info=b"")

        .. versionadded:: 52.0.0

        Encapsulate a fresh shared secret to the recipient's public key and
        set up a context for encrypting messages to it.

        :param public_key: The recipient's public key, of the same type as for
            :meth:`encrypt`.
        :param bytes info: Application-specific context string for binding the
            context to a specific application or protocol.
        :returns: A tuple of the encapsulated key (``enc``), which the
            recipient needs to set up its context, and a
            :class:`EncryptionContext`.
        :rtype: tuple[bytes, :class:`EncryptionContext`]

    .. method:: setup_decryptor(enc, private_key, info=b"")

        .. versionadded:: 52.0.0

        Decapsulate the shared secret from ``enc`` and set up a context for
        decrypting the sender's messages.

        :param bytes enc: The encapsulated key returned by
            :meth:`setup_encryptor`.
        :param private_key: The recipient's private key, of the same type as
            for :meth:`decrypt`.
        :param bytes info: Application-specific context string (must match the
            value used by the sender).
        :returns: A :class:`DecryptionContext`.
        :raises cryptography.exceptions.InvalidTag: If ``enc`` has the wrong
            length or is rejected by the KEM, such as an invalid point for the
            elliptic curve KEMs. ML-KEM does not reject ``enc`` here: a
            corrupted ``enc`` makes every :meth:`DecryptionContext.decrypt`
            fail instead.
        :raises TypeError: If ``private_key`` is not of the type the KEM
            expects.

.. class:: EncryptionContext

    .. versionadded:: 52.0.0

    An HPKE context for encrypting messages, returned by
    :meth:`Suite.setup_encryptor`.

    .. method:: encrypt(plaintext, aad=b"")

        Encrypt the next message. Each call uses a fresh nonce, derived from
        the number of messages encrypted so far.

        :param bytes plaintext: The message to encrypt.
        :param bytes aad: Associated data, which is authenticated but not
            encrypted.
        :returns: The ciphertext.
        :rtype: bytes
        :raises ValueError: If the context has reached its message limit.

.. class:: DecryptionContext

    .. versionadded:: 52.0.0

    An HPKE context for decrypting messages, returned by
    :meth:`Suite.setup_decryptor`.

    .. method:: decrypt(ciphertext, aad=b"")

        Decrypt the next message. Messages must be decrypted in the order
        they were encrypted. A message which fails to decrypt does not count,
        so the next call expects the same message again.

        :param bytes ciphertext: The ciphertext returned by
            :meth:`EncryptionContext.encrypt`.
        :param bytes aad: Associated data (must match the value used by the
            sender).
        :returns: The decrypted plaintext.
        :rtype: bytes
        :raises cryptography.exceptions.InvalidTag: If decryption fails.
        :raises ValueError: If the context has reached its message limit.

.. class:: KEM

    An enumeration of key encapsulation mechanisms.

    .. method:: enc_length()

        .. versionadded:: 49.0.0

        :returns: The length in bytes of the encapsulated key (``enc``)
            produced by this KEM. The ``enc`` is the prefix of the value
            returned by :meth:`Suite.encrypt`, so this can be used to split
            the result into ``enc`` and the AEAD ciphertext::

                ciphertext = suite.encrypt(plaintext, public_key)
                enc_len = KEM.MLKEM768_X25519.enc_length()
                enc, ct = ciphertext[:enc_len], ciphertext[enc_len:]

        :rtype: int

    .. attribute:: X25519

        DHKEM(X25519, HKDF-SHA256)

    .. attribute:: P256

        DHKEM(P-256, HKDF-SHA256)

    .. attribute:: P384

        DHKEM(P-384, HKDF-SHA384)

    .. attribute:: P521

        DHKEM(P-521, HKDF-SHA512)

    .. attribute:: MLKEM768

        ML-KEM-768. Post-quantum secure. Only available on backends that
        support ML-KEM.

    .. attribute:: MLKEM1024

        ML-KEM-1024. Post-quantum secure. Only available on backends that
        support ML-KEM.

    .. attribute:: MLKEM768_X25519

        A hybrid KEM combining ML-KEM-768 with X25519 (also known as X-Wing).
        Post-quantum secure. Only available on backends that support ML-KEM.
        Public and private keys are :class:`MLKEM768X25519PublicKey` and
        :class:`MLKEM768X25519PrivateKey`.

    .. attribute:: MLKEM1024_P384

        A hybrid KEM combining ML-KEM-1024 with P-384. Post-quantum secure.
        Only available on backends that support ML-KEM. Public and private
        keys are :class:`MLKEM1024P384PublicKey` and
        :class:`MLKEM1024P384PrivateKey`.

.. class:: MLKEM768X25519PrivateKey(mlkem_key, x25519_key)

    A hybrid ML-KEM-768 / X25519 private key for use with
    :attr:`KEM.MLKEM768_X25519`. Combines an
    :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey`
    and an
    :class:`~cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey`
    into a single recipient key.

    :param mlkem_key: The ML-KEM-768 private key component.
    :type mlkem_key: :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey`

    :param x25519_key: The X25519 private key component.
    :type x25519_key: :class:`~cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey`

    .. method:: public_key()

        :returns: :class:`MLKEM768X25519PublicKey`

.. class:: MLKEM768X25519PublicKey(mlkem_key, x25519_key)

    A hybrid ML-KEM-768 / X25519 public key for use with
    :attr:`KEM.MLKEM768_X25519`. Combines an
    :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PublicKey`
    and an
    :class:`~cryptography.hazmat.primitives.asymmetric.x25519.X25519PublicKey`
    into a single recipient key.

    :param mlkem_key: The ML-KEM-768 public key component.
    :type mlkem_key: :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PublicKey`

    :param x25519_key: The X25519 public key component.
    :type x25519_key: :class:`~cryptography.hazmat.primitives.asymmetric.x25519.X25519PublicKey`

.. class:: MLKEM1024P384PrivateKey(mlkem_key, p384_key)

    A hybrid ML-KEM-1024 / P-384 private key for use with
    :attr:`KEM.MLKEM1024_P384`. Combines an
    :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM1024PrivateKey`
    and an
    :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey`
    on the SECP384R1 curve into a single recipient key.

    :param mlkem_key: The ML-KEM-1024 private key component.
    :type mlkem_key: :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM1024PrivateKey`

    :param p384_key: The P-384 private key component.
    :type p384_key: :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePrivateKey`

    .. method:: public_key()

        :returns: :class:`MLKEM1024P384PublicKey`

.. class:: MLKEM1024P384PublicKey(mlkem_key, p384_key)

    A hybrid ML-KEM-1024 / P-384 public key for use with
    :attr:`KEM.MLKEM1024_P384`. Combines an
    :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM1024PublicKey`
    and an
    :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey`
    on the SECP384R1 curve into a single recipient key.

    :param mlkem_key: The ML-KEM-1024 public key component.
    :type mlkem_key: :class:`~cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM1024PublicKey`

    :param p384_key: The P-384 public key component.
    :type p384_key: :class:`~cryptography.hazmat.primitives.asymmetric.ec.EllipticCurvePublicKey`

.. class:: KDF

    An enumeration of key derivation functions.

    .. attribute:: HKDF_SHA256

        HKDF-SHA256

    .. attribute:: HKDF_SHA384

        HKDF-SHA384

    .. attribute:: HKDF_SHA512

        HKDF-SHA512

    .. attribute:: SHAKE128

        SHAKE-128

    .. attribute:: SHAKE256

        SHAKE-256

.. class:: AEAD

    An enumeration of authenticated encryption algorithms.

    .. attribute:: AES_128_GCM

        AES-128-GCM

    .. attribute:: AES_256_GCM

        AES-256-GCM

    .. attribute:: CHACHA20_POLY1305

        ChaCha20Poly1305
