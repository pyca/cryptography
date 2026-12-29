# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

from cryptography import utils
from cryptography.hazmat.primitives._serialization import (
    BestAvailableEncryption,
    Encoding,
    KeySerializationEncryption,
    NoEncryption,
    ParameterFormat,
    PrivateFormat,
    PublicFormat,
    _KeySerializationEncryption,
)
from cryptography.hazmat.primitives.serialization.base import (
    load_der_parameters,
    load_der_private_key,
    load_der_public_key,
    load_pem_parameters,
    load_pem_private_key,
    load_pem_public_key,
)
from cryptography.hazmat.primitives.serialization.ssh import (
    MLDSA44Ed25519PrivateKey,
    MLDSA44Ed25519PublicKey,
    MLDSA87P384PrivateKey,
    MLDSA87P384PublicKey,
    SSHCertificate,
    SSHCertificateBuilder,
    SSHCertificateType,
    SSHCertPrivateKeyTypes,
    SSHCertPublicKeyTypes,
    SSHPrivateKeyTypes,
    SSHPublicKeyTypes,
    load_ssh_private_key,
    load_ssh_public_identity,
    load_ssh_public_key,
    ssh_key_fingerprint,
)

__all__ = [
    "BestAvailableEncryption",
    "Encoding",
    "KeySerializationEncryption",
    "MLDSA44Ed25519PrivateKey",
    "MLDSA44Ed25519PublicKey",
    "MLDSA87P384PrivateKey",
    "MLDSA87P384PublicKey",
    "NoEncryption",
    "ParameterFormat",
    "PrivateFormat",
    "PublicFormat",
    "SSHCertPrivateKeyTypes",
    "SSHCertPublicKeyTypes",
    "SSHCertificate",
    "SSHCertificateBuilder",
    "SSHCertificateType",
    "SSHPrivateKeyTypes",
    "SSHPublicKeyTypes",
    "_KeySerializationEncryption",
    "load_der_parameters",
    "load_der_private_key",
    "load_der_public_key",
    "load_pem_parameters",
    "load_pem_private_key",
    "load_pem_public_key",
    "load_ssh_private_key",
    "load_ssh_public_identity",
    "load_ssh_public_key",
    "ssh_key_fingerprint",
]

# These can only load FFDH parameters, so they have moved to the decrepit
# module alongside the rest of FFDH.
utils.deprecated(
    load_pem_parameters,
    __name__,
    "load_pem_parameters has been moved to "
    "cryptography.hazmat.decrepit.asymmetric.dh.load_pem_parameters and "
    "will be removed from "
    "cryptography.hazmat.primitives.serialization in 54.0.0.",
    utils.DeprecatedIn52,
    name="load_pem_parameters",
)

utils.deprecated(
    load_der_parameters,
    __name__,
    "load_der_parameters has been moved to "
    "cryptography.hazmat.decrepit.asymmetric.dh.load_der_parameters and "
    "will be removed from "
    "cryptography.hazmat.primitives.serialization in 54.0.0.",
    utils.DeprecatedIn52,
    name="load_der_parameters",
)
