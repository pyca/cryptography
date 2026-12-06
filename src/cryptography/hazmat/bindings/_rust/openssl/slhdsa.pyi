# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from cryptography.hazmat.primitives.asymmetric import slhdsa
from cryptography.utils import Buffer

class SLHDSASHA2128sPrivateKey: ...
class SLHDSASHA2128sPublicKey: ...

def generate_slhdsa_sha2_128s_key() -> slhdsa.SLHDSASHA2128sPrivateKey: ...
def from_slhdsa_sha2_128s_public_bytes(
    data: Buffer,
) -> slhdsa.SLHDSASHA2128sPublicKey: ...
def from_slhdsa_sha2_128s_private_bytes(
    data: Buffer,
) -> slhdsa.SLHDSASHA2128sPrivateKey: ...
