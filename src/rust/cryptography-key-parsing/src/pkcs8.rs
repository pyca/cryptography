// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use cryptography_x509::common::{
    AlgorithmIdentifier, AlgorithmParameters, PbeParams, Pkcs12PbeParams, SubjectPublicKeyInfo,
};
use cryptography_x509::csr::Attributes;
use cryptography_x509::pkcs8::EncryptedPrivateKeyInfo;

#[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
use crate::MIN_DH_MODULUS_SIZE;
use crate::{
    ec, pbe, rsa, KeyParsingError, KeyParsingResult, ParsedPrivateKey, ParsedPublicKey,
    MAX_DSA_MODULUS_SIZE,
};

// RFC 5208 Section 5 (PrivateKeyInfo), extended by RFC 5958 Section 2
// (OneAsymmetricKey), which adds version v2 and an optional public key.
#[derive(asn1::Asn1Read, asn1::Asn1Write)]
pub struct PrivateKeyInfo<'a> {
    pub version: u8,
    pub algorithm: AlgorithmIdentifier<'a>,
    pub private_key: &'a [u8],
    #[implicit(0)]
    pub attributes: Option<Attributes<'a>>,
    #[implicit(1)]
    pub public_key: Option<asn1::BitString<'a>>,
}

const PKCS8_VERSION_V1: u8 = 0;
const PKCS8_VERSION_V2: u8 = 1;

// RFC 9935 Section 6
#[cfg(any(
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC,
    CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
))]
// NO-COVERAGE-START
#[derive(asn1::Asn1Read, asn1::Asn1Write)]
// NO-COVERAGE-END
pub enum MlKemPrivateKey {
    #[implicit(0)]
    Seed([u8; 64]),
}

// RFC 9881 Section 6.5
#[cfg(any(
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC,
    CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
))]
// NO-COVERAGE-START
#[derive(asn1::Asn1Read, asn1::Asn1Write)]
// NO-COVERAGE-END
pub enum MlDsaPrivateKey {
    #[implicit(0)]
    Seed([u8; 32]),
}

pub fn parse_private_key(data: &[u8]) -> KeyParsingResult<ParsedPrivateKey> {
    let k = asn1::parse_single::<PrivateKeyInfo<'_>>(data)?;
    // RFC 5958 Section 2: v1 is used for keys with no public key, v2 is used
    // when a public key is present (but the public key remains optional).
    match (k.version, &k.public_key) {
        (PKCS8_VERSION_V1, None) | (PKCS8_VERSION_V2, _) => {}
        _ => return Err(crate::KeyParsingError::InvalidKey),
    }
    let key = parse_private_key_inner(&k)?;
    if let Some(public_key) = k.public_key {
        // The key is always constructed from the private key. If a public
        // key is also present, decode it (its encoding is the same as the
        // subjectPublicKey of a SubjectPublicKeyInfo for the same algorithm)
        // and verify that it corresponds to the private key, so that an
        // inconsistent key is rejected rather than silently loaded.
        let ParsedPublicKey::Pkey(public_pkey) =
            crate::spki::parse_public_key_info(SubjectPublicKeyInfo {
                algorithm: k.algorithm.clone(),
                subject_public_key: public_key,
            })?;
        let ParsedPrivateKey::Pkey(pkey) = &key;
        if !pkey.public_eq(&public_pkey) {
            return Err(KeyParsingError::InvalidKey);
        }
    }
    Ok(key)
}

fn parse_private_key_inner(k: &PrivateKeyInfo<'_>) -> KeyParsingResult<ParsedPrivateKey> {
    match &k.algorithm.params {
        AlgorithmParameters::Rsa(_) | AlgorithmParameters::RsaPss(_) => {
            rsa::parse_pkcs1_private_key(k.private_key).map(ParsedPrivateKey::Pkey)
        }
        AlgorithmParameters::Ec(ec_params) => {
            ec::parse_pkcs1_private_key(k.private_key, Some(ec_params.clone()))
                .map(ParsedPrivateKey::Pkey)
        }

        AlgorithmParameters::Dsa(dsa_params) => {
            let private_key_bytes =
                asn1::parse_single::<asn1::BigUint<'_>>(k.private_key)?.as_bytes();
            let dsa_private_key = openssl::bn::BigNum::from_slice(private_key_bytes)?;
            let p = openssl::bn::BigNum::from_slice(dsa_params.p.as_bytes())?;
            let q = openssl::bn::BigNum::from_slice(dsa_params.q.as_bytes())?;
            let g = openssl::bn::BigNum::from_slice(dsa_params.g.as_bytes())?;

            // The modular exponentiation below is super-linear in the
            // size of the parameters, which are not yet validated at
            // this point, so reject oversized parameters before
            // performing it on attacker-controlled input. 4096 bits is
            // the largest DSA modulus supported elsewhere in this
            // library (see `check_dsa_parameters`), and in a valid key
            // both `g` and the private key are smaller than `p`.
            if p.num_bits() > MAX_DSA_MODULUS_SIZE as i32
                || g.num_bits() > p.num_bits()
                || dsa_private_key.num_bits() > p.num_bits()
            {
                return Err(KeyParsingError::InvalidKey);
            }

            let mut bn_ctx = openssl::bn::BigNumContext::new()?;
            let mut pub_key = openssl::bn::BigNum::new()?;
            // This can fail with malformed parameters (e.g. p == 0), in which
            // case the key data is invalid.
            pub_key
                .mod_exp(&g, &dsa_private_key, &p, &mut bn_ctx)
                .map_err(|_| KeyParsingError::InvalidKey)?;

            let dsa =
                openssl::dsa::Dsa::from_private_components(p, q, g, dsa_private_key, pub_key)?;
            Ok(ParsedPrivateKey::Pkey(openssl::pkey::PKey::from_dsa(dsa)?))
        }

        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        AlgorithmParameters::Dh(dh_params) => {
            let p = openssl::bn::BigNum::from_slice(dh_params.p.as_bytes())?;
            let g = openssl::bn::BigNum::from_slice(dh_params.g.as_bytes())?;
            let q = Some(openssl::bn::BigNum::from_slice(dh_params.q.as_bytes())?);
            parse_dh_private_key(k.private_key, p, g, q).map(ParsedPrivateKey::Pkey)
        }

        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        AlgorithmParameters::DhKeyAgreement(dh_params) => {
            let p = openssl::bn::BigNum::from_slice(dh_params.p.as_bytes())?;
            let g = openssl::bn::BigNum::from_slice(dh_params.g.as_bytes())?;
            parse_dh_private_key(k.private_key, p, g, None).map(ParsedPrivateKey::Pkey)
        }

        AlgorithmParameters::X25519 => {
            let key_bytes = asn1::parse_single(k.private_key)?;
            let pkey = openssl::pkey::PKey::private_key_from_raw_bytes(
                key_bytes,
                openssl::pkey::Id::X25519,
            )
            .map_err(|_| KeyParsingError::InvalidKey)?;
            Ok(ParsedPrivateKey::Pkey(pkey))
        }
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        AlgorithmParameters::X448 => {
            let key_bytes = asn1::parse_single(k.private_key)?;
            let pkey =
                openssl::pkey::PKey::private_key_from_raw_bytes(key_bytes, openssl::pkey::Id::X448)
                    .map_err(|_| KeyParsingError::InvalidKey)?;
            Ok(ParsedPrivateKey::Pkey(pkey))
        }
        AlgorithmParameters::Ed25519 => {
            let key_bytes = asn1::parse_single(k.private_key)?;
            let pkey = openssl::pkey::PKey::private_key_from_raw_bytes(
                key_bytes,
                openssl::pkey::Id::ED25519,
            )
            .map_err(|_| KeyParsingError::InvalidKey)?;
            Ok(ParsedPrivateKey::Pkey(pkey))
        }
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        AlgorithmParameters::Ed448 => {
            let key_bytes = asn1::parse_single(k.private_key)?;
            let pkey = openssl::pkey::PKey::private_key_from_raw_bytes(
                key_bytes,
                openssl::pkey::Id::ED448,
            )
            .map_err(|_| KeyParsingError::InvalidKey)?;
            Ok(ParsedPrivateKey::Pkey(pkey))
        }

        #[cfg(any(
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC,
            CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
        ))]
        AlgorithmParameters::MlKem768 => {
            let MlKemPrivateKey::Seed(seed) = asn1::parse_single::<MlKemPrivateKey>(k.private_key)?;
            let pkey = cryptography_openssl::mlkem::new_raw_private_key(
                cryptography_openssl::mlkem::MlKemVariant::MlKem768,
                &seed,
            )?;
            Ok(ParsedPrivateKey::Pkey(pkey))
        }

        #[cfg(any(
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC,
            CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
        ))]
        AlgorithmParameters::MlKem1024 => {
            let MlKemPrivateKey::Seed(seed) = asn1::parse_single::<MlKemPrivateKey>(k.private_key)?;
            let pkey = cryptography_openssl::mlkem::new_raw_private_key(
                cryptography_openssl::mlkem::MlKemVariant::MlKem1024,
                &seed,
            )?;
            Ok(ParsedPrivateKey::Pkey(pkey))
        }
        #[cfg(any(
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC,
            CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
        ))]
        AlgorithmParameters::MlDsa44 => {
            let MlDsaPrivateKey::Seed(seed) = asn1::parse_single::<MlDsaPrivateKey>(k.private_key)?;
            Ok(ParsedPrivateKey::Pkey(
                cryptography_openssl::mldsa::new_raw_private_key(
                    cryptography_openssl::mldsa::MlDsaVariant::MlDsa44,
                    &seed,
                )?,
            ))
        }

        #[cfg(any(
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC,
            CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
        ))]
        AlgorithmParameters::MlDsa65 => {
            let MlDsaPrivateKey::Seed(seed) = asn1::parse_single::<MlDsaPrivateKey>(k.private_key)?;
            Ok(ParsedPrivateKey::Pkey(
                cryptography_openssl::mldsa::new_raw_private_key(
                    cryptography_openssl::mldsa::MlDsaVariant::MlDsa65,
                    &seed,
                )?,
            ))
        }

        #[cfg(any(
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC,
            CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
        ))]
        AlgorithmParameters::MlDsa87 => {
            let MlDsaPrivateKey::Seed(seed) = asn1::parse_single::<MlDsaPrivateKey>(k.private_key)?;
            Ok(ParsedPrivateKey::Pkey(
                cryptography_openssl::mldsa::new_raw_private_key(
                    cryptography_openssl::mldsa::MlDsaVariant::MlDsa87,
                    &seed,
                )?,
            ))
        }

        // RFC 9909: the privateKey OCTET STRING holds the raw FIPS 205
        // private key, with no further encoding.
        #[cfg(any(CRYPTOGRAPHY_IS_BORINGSSL, CRYPTOGRAPHY_OPENSSL_350_OR_GREATER))]
        AlgorithmParameters::SlhDsaSha2_128s => {
            let pkey = cryptography_openssl::slhdsa::new_raw_private_key(
                cryptography_openssl::slhdsa::SlhDsaVariant::Sha2_128s,
                k.private_key,
            )
            .map_err(|_| KeyParsingError::InvalidKey)?;
            if !cryptography_openssl::slhdsa::check_private_key(&pkey)? {
                return Err(KeyParsingError::InvalidKey);
            }
            Ok(ParsedPrivateKey::Pkey(pkey))
        }

        _ => Err(KeyParsingError::UnsupportedKeyType(
            k.algorithm.oid().clone(),
        )),
    }
}

#[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
fn parse_dh_private_key(
    private_key_data: &[u8],
    p: openssl::bn::BigNum,
    g: openssl::bn::BigNum,
    q: Option<openssl::bn::BigNum>,
) -> KeyParsingResult<openssl::pkey::PKey<openssl::pkey::Private>> {
    let private_key_bytes = asn1::parse_single::<asn1::BigUint<'_>>(private_key_data)?.as_bytes();
    let dh_private_key = openssl::bn::BigNum::from_slice(private_key_bytes)?;

    if p.num_bits() < MIN_DH_MODULUS_SIZE as i32 {
        return Err(KeyParsingError::InvalidKey);
    }

    let dh = openssl::dh::Dh::from_pqg(p, q, g)?;
    let dh = dh
        .set_private_key(dh_private_key)
        .map_err(|_| KeyParsingError::InvalidKey)?;
    Ok(openssl::pkey::PKey::from_dh(dh)?)
}

fn pkcs12_pbe_decrypt(
    data: &[u8],
    password: &[u8],
    cipher: openssl::symm::Cipher,
    hash: openssl::hash::MessageDigest,
    params: &Pkcs12PbeParams<'_>,
) -> KeyParsingResult<Vec<u8>> {
    let Ok(password) = std::str::from_utf8(password) else {
        return Err(KeyParsingError::IncorrectPassword);
    };
    let key = cryptography_crypto::pkcs12::kdf(
        password,
        params.salt,
        cryptography_crypto::pkcs12::KDF_ENCRYPTION_KEY_ID,
        params.iterations,
        cipher.key_len(),
        hash,
    )?;
    let iv = cryptography_crypto::pkcs12::kdf(
        password,
        params.salt,
        cryptography_crypto::pkcs12::KDF_IV_ID,
        params.iterations,
        cipher.block_size(),
        hash,
    )?;

    openssl::symm::decrypt(cipher, &key, Some(&iv), data)
        .map_err(|_| KeyParsingError::IncorrectPassword)
}

fn pkcs5_pbe_decrypt(
    data: &[u8],
    password: &[u8],
    cipher: openssl::symm::Cipher,
    hash: openssl::hash::MessageDigest,
    params: &PbeParams,
) -> KeyParsingResult<Vec<u8>> {
    // PKCS#5 v1.5 uses PBKDF1 with iteration count
    // For PKCS#5 PBE, we need key + IV length
    let key_iv_len = cipher.key_len() + cipher.iv_len().unwrap();
    let key_iv = cryptography_crypto::pbkdf1::pbkdf1(
        hash,
        password,
        params.salt,
        params.iterations,
        key_iv_len,
    )
    .map_err(|_| KeyParsingError::InvalidKey)?;

    let key = &key_iv[..cipher.key_len()];
    let iv = &key_iv[cipher.key_len()..];

    openssl::symm::decrypt(cipher, key, Some(iv), data)
        .map_err(|_| KeyParsingError::IncorrectPassword)
}

pub fn parse_encrypted_private_key(
    data: &[u8],
    password: Option<&[u8]>,
) -> KeyParsingResult<ParsedPrivateKey> {
    let epki = asn1::parse_single::<EncryptedPrivateKeyInfo<'_>>(data)?;
    let password = match password {
        None | Some(b"") => return Err(KeyParsingError::EncryptedKeyWithoutPassword),
        Some(p) => p,
    };

    let plaintext = match epki.encryption_algorithm.params {
        AlgorithmParameters::PbeWithMd5AndDesCbc(params) => pkcs5_pbe_decrypt(
            epki.encrypted_data,
            password,
            openssl::symm::Cipher::des_cbc(),
            openssl::hash::MessageDigest::md5(),
            &params,
        )?,
        AlgorithmParameters::PbeWithShaAnd3KeyTripleDesCbc(params) => pkcs12_pbe_decrypt(
            epki.encrypted_data,
            password,
            openssl::symm::Cipher::des_ede3_cbc(),
            openssl::hash::MessageDigest::sha1(),
            &params,
        )?,
        #[cfg(not(CRYPTOGRAPHY_OSSLCONF = "OPENSSL_NO_RC2"))]
        AlgorithmParameters::PbeWithShaAnd40BitRc2Cbc(params) => pkcs12_pbe_decrypt(
            epki.encrypted_data,
            password,
            openssl::symm::Cipher::rc2_40_cbc(),
            openssl::hash::MessageDigest::sha1(),
            &params,
        )?,
        #[cfg(not(CRYPTOGRAPHY_OSSLCONF = "OPENSSL_NO_RC4"))]
        AlgorithmParameters::PbeWithShaAnd128BitRc4(params) => pkcs12_pbe_decrypt(
            epki.encrypted_data,
            password,
            openssl::symm::Cipher::rc4(),
            openssl::hash::MessageDigest::sha1(),
            &params,
        )?,
        AlgorithmParameters::Pbes2(params) => {
            let (cipher, iv) = match params.encryption_scheme.params {
                AlgorithmParameters::DesEde3Cbc(ref iv) => {
                    (openssl::symm::Cipher::des_ede3_cbc(), &iv[..])
                }
                AlgorithmParameters::Aes128Cbc(ref iv) => {
                    (openssl::symm::Cipher::aes_128_cbc(), &iv[..])
                }
                AlgorithmParameters::Aes192Cbc(ref iv) => {
                    (openssl::symm::Cipher::aes_192_cbc(), &iv[..])
                }
                AlgorithmParameters::Aes256Cbc(ref iv) => {
                    (openssl::symm::Cipher::aes_256_cbc(), &iv[..])
                }
                #[cfg(not(CRYPTOGRAPHY_OSSLCONF = "OPENSSL_NO_RC2"))]
                AlgorithmParameters::Rc2Cbc(ref params) => {
                    // A version of 58 == 128 bits effective key length. The
                    // default is 32. See RFC 8018 B.2.3.
                    if params.version.unwrap_or(32) != 58 {
                        return Err(KeyParsingError::InvalidKey);
                    }
                    (openssl::symm::Cipher::rc2_cbc(), &params.iv[..])
                }
                _ => {
                    return Err(KeyParsingError::UnsupportedEncryptionAlgorithm(
                        params.encryption_scheme.oid().clone(),
                    ))
                }
            };

            let key = match params.key_derivation_func.params {
                AlgorithmParameters::Pbkdf2(pbkdf2_params) => {
                    let mut key = vec![0; cipher.key_len()];
                    let md = match pbkdf2_params.prf.params {
                        AlgorithmParameters::HmacWithSha1(_) => {
                            openssl::hash::MessageDigest::sha1()
                        }
                        AlgorithmParameters::HmacWithSha224(_) => {
                            openssl::hash::MessageDigest::sha224()
                        }
                        AlgorithmParameters::HmacWithSha256(_) => {
                            openssl::hash::MessageDigest::sha256()
                        }
                        AlgorithmParameters::HmacWithSha384(_) => {
                            openssl::hash::MessageDigest::sha384()
                        }
                        AlgorithmParameters::HmacWithSha512(_) => {
                            openssl::hash::MessageDigest::sha512()
                        }
                        _ => {
                            return Err(KeyParsingError::UnsupportedEncryptionAlgorithm(
                                pbkdf2_params.prf.oid().clone(),
                            ))
                        }
                    };
                    let iterations: usize = pbkdf2_params
                        .iteration_count
                        .try_into()
                        .map_err(|_| KeyParsingError::InvalidKey)?;
                    // OpenSSL takes the iteration count as a C int, and
                    // rust-openssl panics if it does not fit.
                    if !(1..=i32::MAX as usize).contains(&iterations) {
                        return Err(KeyParsingError::InvalidKey);
                    }
                    openssl::pkcs5::pbkdf2_hmac(
                        password,
                        pbkdf2_params.salt,
                        iterations,
                        md,
                        &mut key,
                    )?;
                    key
                }
                #[cfg(not(CRYPTOGRAPHY_IS_LIBRESSL))]
                AlgorithmParameters::Scrypt(scrypt_params) => {
                    let mut key = vec![0; cipher.key_len()];
                    openssl::pkcs5::scrypt(
                        password,
                        scrypt_params.salt,
                        scrypt_params.cost_parameter,
                        scrypt_params.block_size,
                        scrypt_params.parallelization_parameter,
                        (usize::MAX / 2).try_into().unwrap(),
                        &mut key,
                    )
                    .map_err(|_| KeyParsingError::InvalidKey)?;
                    key
                }
                _ => {
                    return Err(KeyParsingError::UnsupportedEncryptionAlgorithm(
                        params.key_derivation_func.oid().clone(),
                    ))
                }
            };

            openssl::symm::decrypt(cipher, &key, Some(iv), epki.encrypted_data)
                .map_err(|_| KeyParsingError::IncorrectPassword)?
        }
        _ => {
            return Err(KeyParsingError::UnsupportedEncryptionAlgorithm(
                epki.encryption_algorithm.oid().clone(),
            ))
        }
    };

    parse_private_key(&plaintext)
}

pub fn serialize_private_key(key: &ParsedPrivateKey) -> crate::KeySerializationResult<Vec<u8>> {
    let p_bytes;
    let q_bytes;
    let g_bytes;
    let q_bytes_dh;

    let (params, private_key_der) = match key {
        ParsedPrivateKey::Pkey(pkey) => match pkey.id() {
            openssl::pkey::Id::RSA => {
                let rsa = pkey.rsa()?;
                let pkcs1_der = rsa::serialize_pkcs1_private_key(&rsa)?;
                (AlgorithmParameters::Rsa(Some(())), pkcs1_der)
            }
            openssl::pkey::Id::EC => {
                let ec = pkey.ec_key()?;
                let curve_oid = ec::group_to_curve_oid(ec.group()).expect("Unknown curve");
                let pkcs1_der = ec::serialize_pkcs1_private_key(&ec, false)?;
                (
                    AlgorithmParameters::Ec(cryptography_x509::common::EcParameters::NamedCurve(
                        curve_oid,
                    )),
                    pkcs1_der,
                )
            }
            openssl::pkey::Id::ED25519 => {
                let raw_bytes = pkey.raw_private_key()?;
                let private_key_der = asn1::write_single(&raw_bytes.as_slice())?;
                (AlgorithmParameters::Ed25519, private_key_der)
            }
            openssl::pkey::Id::X25519 => {
                let raw_bytes = pkey.raw_private_key()?;
                let private_key_der = asn1::write_single(&raw_bytes.as_slice())?;
                (AlgorithmParameters::X25519, private_key_der)
            }
            #[cfg(not(any(
                CRYPTOGRAPHY_IS_LIBRESSL,
                CRYPTOGRAPHY_IS_BORINGSSL,
                CRYPTOGRAPHY_IS_AWSLC
            )))]
            openssl::pkey::Id::ED448 => {
                let raw_bytes = pkey.raw_private_key()?;
                let private_key_der = asn1::write_single(&raw_bytes.as_slice())?;
                (AlgorithmParameters::Ed448, private_key_der)
            }
            #[cfg(not(any(
                CRYPTOGRAPHY_IS_LIBRESSL,
                CRYPTOGRAPHY_IS_BORINGSSL,
                CRYPTOGRAPHY_IS_AWSLC
            )))]
            openssl::pkey::Id::X448 => {
                let raw_bytes = pkey.raw_private_key()?;
                let private_key_der = asn1::write_single(&raw_bytes.as_slice())?;
                (AlgorithmParameters::X448, private_key_der)
            }
            openssl::pkey::Id::DSA => {
                let dsa = pkey.dsa()?;
                p_bytes = cryptography_openssl::utils::bn_to_big_endian_bytes(dsa.p())?;
                q_bytes = cryptography_openssl::utils::bn_to_big_endian_bytes(dsa.q())?;
                g_bytes = cryptography_openssl::utils::bn_to_big_endian_bytes(dsa.g())?;

                let priv_key_bytes =
                    cryptography_openssl::utils::bn_to_big_endian_bytes(dsa.priv_key())?;
                let priv_key_int = asn1::BigUint::new(&priv_key_bytes).unwrap();
                let private_key_der = asn1::write_single(&priv_key_int)?;

                let dsa_params = cryptography_x509::common::DssParams {
                    p: asn1::BigUint::new(&p_bytes).unwrap(),
                    q: asn1::BigUint::new(&q_bytes).unwrap(),
                    g: asn1::BigUint::new(&g_bytes).unwrap(),
                };

                (AlgorithmParameters::Dsa(dsa_params), private_key_der)
            }
            id if crate::utils::is_dh(id) => {
                let dh = pkey.dh()?;
                p_bytes = cryptography_openssl::utils::bn_to_big_endian_bytes(dh.prime_p())?;
                g_bytes = cryptography_openssl::utils::bn_to_big_endian_bytes(dh.generator())?;
                q_bytes_dh = dh
                    .prime_q()
                    .map(cryptography_openssl::utils::bn_to_big_endian_bytes)
                    .transpose()?;

                let priv_key_bytes =
                    cryptography_openssl::utils::bn_to_big_endian_bytes(dh.private_key())?;
                let priv_key_int = asn1::BigUint::new(&priv_key_bytes).unwrap();
                let private_key_der = asn1::write_single(&priv_key_int)?;

                let params = if let Some(ref q_bytes) = q_bytes_dh {
                    let dhx_params = cryptography_x509::common::DHXParams {
                        p: asn1::BigUint::new(&p_bytes).unwrap(),
                        g: asn1::BigUint::new(&g_bytes).unwrap(),
                        q: asn1::BigUint::new(q_bytes).unwrap(),
                        j: None,
                        validation_params: None,
                    };
                    AlgorithmParameters::Dh(dhx_params)
                } else {
                    let basic_params = cryptography_x509::common::BasicDHParams {
                        p: asn1::BigUint::new(&p_bytes).unwrap(),
                        g: asn1::BigUint::new(&g_bytes).unwrap(),
                        private_value_length: None,
                    };
                    AlgorithmParameters::DhKeyAgreement(basic_params)
                };

                (params, private_key_der)
            }
            #[cfg(any(
                CRYPTOGRAPHY_IS_BORINGSSL,
                CRYPTOGRAPHY_IS_AWSLC,
                CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
            ))]
            _ if cryptography_openssl::mlkem::is_mlkem_pkey(pkey) => {
                let seed = cryptography_openssl::mlkem::mlkem_seed_raw(pkey)?;
                let private_key_der = asn1::write_single(&MlKemPrivateKey::Seed(seed))?;
                let params = match cryptography_openssl::mlkem::MlKemVariant::from_pkey(pkey) {
                    cryptography_openssl::mlkem::MlKemVariant::MlKem768 => {
                        AlgorithmParameters::MlKem768
                    }
                    cryptography_openssl::mlkem::MlKemVariant::MlKem1024 => {
                        AlgorithmParameters::MlKem1024
                    }
                };
                (params, private_key_der)
            }
            #[cfg(any(
                CRYPTOGRAPHY_IS_BORINGSSL,
                CRYPTOGRAPHY_IS_AWSLC,
                CRYPTOGRAPHY_OPENSSL_350_OR_GREATER
            ))]
            _ if cryptography_openssl::mldsa::is_mldsa_pkey(pkey) => {
                let seed = cryptography_openssl::mldsa::mldsa_seed_raw(pkey)?;
                let private_key_der = asn1::write_single(&MlDsaPrivateKey::Seed(seed))?;
                let params = match cryptography_openssl::mldsa::MlDsaVariant::from_pkey(pkey) {
                    cryptography_openssl::mldsa::MlDsaVariant::MlDsa44 => {
                        AlgorithmParameters::MlDsa44
                    }
                    cryptography_openssl::mldsa::MlDsaVariant::MlDsa65 => {
                        AlgorithmParameters::MlDsa65
                    }
                    cryptography_openssl::mldsa::MlDsaVariant::MlDsa87 => {
                        AlgorithmParameters::MlDsa87
                    }
                };
                (params, private_key_der)
            }
            #[cfg(any(CRYPTOGRAPHY_IS_BORINGSSL, CRYPTOGRAPHY_OPENSSL_350_OR_GREATER))]
            _ if cryptography_openssl::slhdsa::is_slhdsa_pkey(pkey) => {
                let params = match cryptography_openssl::slhdsa::SlhDsaVariant::from_pkey(pkey) {
                    cryptography_openssl::slhdsa::SlhDsaVariant::Sha2_128s => {
                        AlgorithmParameters::SlhDsaSha2_128s
                    }
                };
                (params, pkey.raw_private_key()?)
            }
            _ => {
                unimplemented!("Unknown key type");
            }
        },
    };

    let pki = PrivateKeyInfo {
        version: PKCS8_VERSION_V1,
        algorithm: AlgorithmIdentifier {
            oid: asn1::DefinedByMarker::marker(),
            params,
        },
        private_key: &private_key_der,
        attributes: None,
        public_key: None,
    };
    Ok(asn1::write_single(&pki)?)
}

const KDF_ITERATION_COUNT: u64 = 2048;

pub fn serialize_encrypted_private_key(
    key: &ParsedPrivateKey,
    password: &[u8],
) -> crate::KeySerializationResult<Vec<u8>> {
    let plaintext_der = serialize_private_key(key)?;

    let e = pbe::EncryptionAlgorithm::PBESv2SHA256AndAES256CBC;

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    cryptography_openssl::rand::rand_bytes(&mut salt)?;
    cryptography_openssl::rand::rand_bytes(&mut iv)?;

    let encrypted_data = e.encrypt(password, KDF_ITERATION_COUNT, &salt, &iv, &plaintext_der)?;
    let encryption_alg = e.algorithm_identifier(KDF_ITERATION_COUNT, &salt, &iv);

    let epki = cryptography_x509::pkcs8::EncryptedPrivateKeyInfo {
        encryption_algorithm: encryption_alg,
        encrypted_data: &encrypted_data,
    };

    Ok(asn1::write_single(&epki)?)
}

#[cfg(test)]
mod tests {
    use super::serialize_private_key;
    use crate::ParsedPrivateKey;

    #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
    #[test]
    #[should_panic(expected = "Unknown key type")]
    fn test_serialize_private_key_unknown_key_type() {
        let pkey = openssl::pkey::PKey::hmac(&[0u8; 16]).unwrap();
        let parsed = ParsedPrivateKey::Pkey(pkey);
        // Expected to panic
        _ = serialize_private_key(&parsed);
    }
}
