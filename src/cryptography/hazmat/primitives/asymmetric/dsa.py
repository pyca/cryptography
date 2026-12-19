# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

from cryptography import utils
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    DSAParameterNumbers as DSAParameterNumbers,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    DSAParameters as DSAParameters,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    DSAPrivateKey as DSAPrivateKey,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    DSAPrivateNumbers as DSAPrivateNumbers,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    DSAPublicKey as DSAPublicKey,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    DSAPublicNumbers as DSAPublicNumbers,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    generate_parameters as generate_parameters,
)
from cryptography.hazmat.decrepit.asymmetric.dsa import (
    generate_private_key as generate_private_key,
)

DSAParametersWithNumbers = DSAParameters
DSAPrivateKeyWithSerialization = DSAPrivateKey
DSAPublicKeyWithSerialization = DSAPublicKey

_DSA_DEPRECATION_MSG = (
    "DSA is deprecated and has been moved to "
    "cryptography.hazmat.decrepit.asymmetric.dsa. It will be removed from "
    "this module in a future release."
)

utils.deprecated(
    generate_parameters,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="generate_parameters",
)

utils.deprecated(
    generate_private_key,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="generate_private_key",
)

utils.deprecated(
    DSAPrivateNumbers,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAPrivateNumbers",
)

utils.deprecated(
    DSAPublicNumbers,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAPublicNumbers",
)

utils.deprecated(
    DSAParameterNumbers,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAParameterNumbers",
)

utils.deprecated(
    DSAParameters,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAParameters",
)

utils.deprecated(
    DSAParameters,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAParametersWithNumbers",
)

utils.deprecated(
    DSAPrivateKey,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAPrivateKey",
)

utils.deprecated(
    DSAPrivateKey,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAPrivateKeyWithSerialization",
)

utils.deprecated(
    DSAPublicKey,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAPublicKey",
)

utils.deprecated(
    DSAPublicKey,
    __name__,
    _DSA_DEPRECATION_MSG,
    utils.DeprecatedIn51,
    name="DSAPublicKeyWithSerialization",
)
