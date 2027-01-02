// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use std::collections::HashMap;
use std::sync::LazyLock;

// X.509v3 extensions
pub const EXTENSION_REQUEST_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 9, 14);
pub const CHALLENGE_PASSWORD_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 9, 7);
pub const MS_EXTENSION_REQUEST: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 311, 2, 1, 14);
pub const MS_CERTIFICATE_TEMPLATE: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 311, 21, 7);
pub const PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 11129, 2, 4, 2);
pub const PRECERT_POISON_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 4, 1, 11129, 2, 4, 3);
pub const SIGNED_CERTIFICATE_TIMESTAMPS_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 11129, 2, 4, 5);
pub const AUTHORITY_INFORMATION_ACCESS_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 5, 5, 7, 1, 1);
pub const SUBJECT_INFORMATION_ACCESS_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 5, 5, 7, 1, 11);
pub const TLS_FEATURE_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 1, 24);
pub const CP_CPS_URI_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 2, 1);
pub const OCSP_BASIC_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 1);
pub const CP_USER_NOTICE_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 2, 2);
pub const NONCE_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 2);
pub const OCSP_NO_CHECK_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 5);
pub const SUBJECT_DIRECTORY_ATTRIBUTES_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 9);
pub const SUBJECT_KEY_IDENTIFIER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 14);
pub const KEY_USAGE_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 15);
pub const SUBJECT_ALTERNATIVE_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 17);
pub const ISSUER_ALTERNATIVE_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 18);
pub const BASIC_CONSTRAINTS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 19);
pub const CRL_NUMBER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 20);
pub const CRL_REASON_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 21);
pub const INVALIDITY_DATE_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 24);
pub const DELTA_CRL_INDICATOR_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 27);
pub const ISSUING_DISTRIBUTION_POINT_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 28);
pub const CERTIFICATE_ISSUER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 29);
pub const NAME_CONSTRAINTS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 30);
pub const CRL_DISTRIBUTION_POINTS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 31);
pub const CERTIFICATE_POLICIES_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 32);
pub const AUTHORITY_KEY_IDENTIFIER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 35);
pub const POLICY_CONSTRAINTS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 36);
pub const EXTENDED_KEY_USAGE_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 37);
pub const FRESHEST_CRL_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 46);
pub const INHIBIT_ANY_POLICY_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 54);
pub const ACCEPTABLE_RESPONSES_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1, 4);
pub const ADMISSIONS_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 36, 8, 3, 3);
pub const SUBJECT_SIGN_TOOL_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 100, 111);
pub const ISSUER_SIGN_TOOL_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 100, 112);
pub const PRIVATE_KEY_USAGE_PERIOD_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 16);
pub const POLICY_MAPPINGS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 33);

// Access methods
pub const AIA_OCSP_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1);
pub const AIA_CA_ISSUERS_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 2);
pub const SIA_CA_REPOSITORY_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 48, 5);

// Name attributes
pub const COMMON_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 3);
pub const COUNTRY_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 6);
pub const LOCALITY_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 7);
pub const STATE_OR_PROVINCE_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 8);
pub const STREET_ADDRESS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 9);
pub const ORGANIZATION_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 10);
pub const ORGANIZATIONAL_UNIT_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 11);
pub const SERIAL_NUMBER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 5);
pub const SURNAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 4);
pub const GIVEN_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 42);
pub const TITLE_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 12);
pub const GENERATION_QUALIFIER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 44);
pub const X500_UNIQUE_IDENTIFIER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 45);
pub const DN_QUALIFIER_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 46);
pub const PSEUDONYM_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 65);
pub const USER_ID_OID: asn1::ObjectIdentifier = asn1::oid!(0, 9, 2342, 19200300, 100, 1, 1);
pub const DOMAIN_COMPONENT_OID: asn1::ObjectIdentifier =
    asn1::oid!(0, 9, 2342, 19200300, 100, 1, 25);
pub const EMAIL_ADDRESS_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 9, 1);
pub const JURISDICTION_COUNTRY_NAME_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3);
pub const JURISDICTION_LOCALITY_NAME_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 1);
pub const JURISDICTION_STATE_OR_PROVINCE_NAME_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 2);
pub const BUSINESS_CATEGORY_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 15);
pub const POSTAL_ADDRESS_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 16);
pub const POSTAL_CODE_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 4, 17);
pub const INN_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 3, 131, 1, 1);
pub const OGRN_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 100, 1);
pub const SNILS_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 100, 3);
pub const INNLE_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 100, 4);
pub const OGRNIP_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 100, 5);
pub const UNSTRUCTURED_NAME_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 9, 2);

// Public key identifiers
pub const EC_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 2, 1);

pub const EC_SECP192R1: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 3, 1, 1);
pub const EC_SECP224R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 132, 0, 33);
pub const EC_SECP256R1: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 3, 1, 7);
pub const EC_SECP384R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 132, 0, 34);
pub const EC_SECP521R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 132, 0, 35);

pub const EC_SECP256K1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 132, 0, 10);

pub const EC_BRAINPOOLP224R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 36, 3, 3, 2, 8, 1, 1, 5);
pub const EC_BRAINPOOLP256R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 36, 3, 3, 2, 8, 1, 1, 7);
pub const EC_BRAINPOOLP320R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 36, 3, 3, 2, 8, 1, 1, 9);
pub const EC_BRAINPOOLP384R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 36, 3, 3, 2, 8, 1, 1, 11);
pub const EC_BRAINPOOLP512R1: asn1::ObjectIdentifier = asn1::oid!(1, 3, 36, 3, 3, 2, 8, 1, 1, 13);

pub const RSA_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 1);

pub const GOSTR3410_2012_256_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 7, 1, 1, 1, 1);
pub const GOSTR3410_2012_512_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 7, 1, 1, 1, 2);

// Signing methods
pub const ECDSA_WITH_SHA1_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 4, 1);
pub const ECDSA_WITH_SHA224_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 4, 3, 1);
pub const ECDSA_WITH_SHA256_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 4, 3, 2);
pub const ECDSA_WITH_SHA384_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 4, 3, 3);
pub const ECDSA_WITH_SHA512_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 4, 3, 4);
pub const ECDSA_WITH_SHA3_224_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 9);
pub const ECDSA_WITH_SHA3_256_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 10);
pub const ECDSA_WITH_SHA3_384_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 11);
pub const ECDSA_WITH_SHA3_512_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 12);

pub const RSA_WITH_MD5_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 4);
pub const RSA_WITH_SHA1_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 5);
pub const RSA_WITH_SHA1_ALT_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 14, 3, 2, 29);
pub const RSA_WITH_SHA224_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 14);
pub const RSA_WITH_SHA256_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 11);
pub const RSA_WITH_SHA384_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 12);
pub const RSA_WITH_SHA512_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 13);
pub const RSA_WITH_SHA3_224_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 13);
pub const RSA_WITH_SHA3_256_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 14);
pub const RSA_WITH_SHA3_384_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 15);
pub const RSA_WITH_SHA3_512_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 16);

pub const DSA_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10040, 4, 1);
pub const DSA_WITH_SHA1_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10040, 4, 3);
pub const DSA_WITH_SHA224_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 1);
pub const DSA_WITH_SHA256_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 2);
pub const DSA_WITH_SHA384_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 3);
pub const DSA_WITH_SHA512_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 4);

pub const GOSTR3411_94_WITH_3410_2001_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 643, 2, 2, 3);
pub const GOSTR3410_2012_WITH_3411_2012_256_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 2, 643, 7, 1, 1, 3, 2);
pub const GOSTR3410_2012_WITH_3411_2012_512_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 2, 643, 7, 1, 1, 3, 3);

pub const DH_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10046, 2, 1);
pub const DH_KEY_AGREEMENT_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 3, 1);

pub const X25519_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 101, 110);
pub const X448_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 101, 111);

pub const ED25519_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 101, 112);
pub const ED448_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 101, 113);

pub const ML_DSA_44_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 17);
pub const ML_DSA_65_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 18);
pub const ML_DSA_87_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 19);

pub const SLH_DSA_SHA2_128S_OID: asn1::ObjectIdentifier =
    asn1::oid!(2, 16, 840, 1, 101, 3, 4, 3, 20);

pub const ML_KEM_768_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 4, 2);
pub const ML_KEM_1024_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 4, 3);

pub const UNSIGNED_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 6, 36);

// Hashes
pub const SHA1_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 14, 3, 2, 26);
pub const SHA224_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 4);
pub const SHA256_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 1);
pub const SHA384_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2);
pub const SHA512_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 3);
pub const SHA3_224_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 37476, 3, 2, 1, 99, 7, 224);
pub const SHA3_256_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 37476, 3, 2, 1, 99, 7, 256);
pub const SHA3_384_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 37476, 3, 2, 1, 99, 7, 384);
pub const SHA3_512_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 37476, 3, 2, 1, 99, 7, 512);

// NIST SHA3 OIDs (standard values)
pub const SHA3_224_NIST_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 7);
pub const SHA3_256_NIST_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 8);
pub const SHA3_384_NIST_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 9);
pub const SHA3_512_NIST_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 10);

pub const MGF1_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 8);
pub const RSASSA_PSS_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 1, 10);

// Extended key usages
pub const EKU_SERVER_AUTH_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 1);
pub const EKU_CLIENT_AUTH_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 2);
pub const EKU_CODE_SIGNING_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 3);
pub const EKU_EMAIL_PROTECTION_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 4);
pub const EKU_TIME_STAMPING_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 8);
pub const EKU_OCSP_SIGNING_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 9);
pub const EKU_ANY_KEY_USAGE_OID: asn1::ObjectIdentifier = asn1::oid!(2, 5, 29, 37, 0);
pub const EKU_CERTIFICATE_TRANSPARENCY_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 11129, 2, 4, 4);
pub const EKU_SMARTCARD_LOGON_OID: asn1::ObjectIdentifier =
    asn1::oid!(1, 3, 6, 1, 4, 1, 311, 20, 2, 2);
pub const EKU_KERBEROS_PKINIT_KDC_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 2, 3, 5);
pub const EKU_IPSEC_IKE_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 17);
pub const EKU_BUNDLE_SECURITY_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 5, 5, 7, 3, 35);

pub const PBES2_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 5, 13);
pub const PBKDF2_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 5, 12);
pub const PBE_WITH_MD5_AND_DES_CBC: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 5, 3);
pub const SCRYPT_OID: asn1::ObjectIdentifier = asn1::oid!(1, 3, 6, 1, 4, 1, 11591, 4, 11);

pub const PBE_WITH_SHA_AND_128_BIT_RC4: asn1::ObjectIdentifier =
    asn1::oid!(1, 2, 840, 113549, 1, 12, 1, 1);
pub const PBE_WITH_SHA_AND_3KEY_TRIPLEDES_CBC: asn1::ObjectIdentifier =
    asn1::oid!(1, 2, 840, 113549, 1, 12, 1, 3);
pub const PBE_WITH_SHA_AND_40_BIT_RC2_CBC: asn1::ObjectIdentifier =
    asn1::oid!(1, 2, 840, 113549, 1, 12, 1, 6);

pub const AES_128_CBC_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 1, 2);
pub const AES_192_CBC_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 1, 22);
pub const AES_256_CBC_OID: asn1::ObjectIdentifier = asn1::oid!(2, 16, 840, 1, 101, 3, 4, 1, 42);

pub const DES_EDE3_CBC_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 3, 7);

pub const RC2_CBC: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 3, 2);

pub const HMAC_WITH_SHA1_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 2, 7);
pub const HMAC_WITH_SHA224_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 2, 8);
pub const HMAC_WITH_SHA256_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 2, 9);
pub const HMAC_WITH_SHA384_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 2, 10);
pub const HMAC_WITH_SHA512_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 2, 11);

pub const PRIME_FIELD_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 1, 1);
pub const CHARACTERISTIC_TWO_FIELD_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 10045, 1, 2);

/// The names of well-known OIDs.
pub static OID_NAMES: LazyLock<HashMap<asn1::ObjectIdentifier, &str>> = LazyLock::new(|| {
    HashMap::from([
        (COMMON_NAME_OID, "commonName"),
        (COUNTRY_NAME_OID, "countryName"),
        (LOCALITY_NAME_OID, "localityName"),
        (STATE_OR_PROVINCE_NAME_OID, "stateOrProvinceName"),
        (STREET_ADDRESS_OID, "streetAddress"),
        (ORGANIZATION_NAME_OID, "organizationName"),
        (ORGANIZATIONAL_UNIT_NAME_OID, "organizationalUnitName"),
        (SERIAL_NUMBER_OID, "serialNumber"),
        (SURNAME_OID, "surname"),
        (GIVEN_NAME_OID, "givenName"),
        (TITLE_OID, "title"),
        (GENERATION_QUALIFIER_OID, "generationQualifier"),
        (X500_UNIQUE_IDENTIFIER_OID, "x500UniqueIdentifier"),
        (DN_QUALIFIER_OID, "dnQualifier"),
        (PSEUDONYM_OID, "pseudonym"),
        (USER_ID_OID, "userID"),
        (DOMAIN_COMPONENT_OID, "domainComponent"),
        (EMAIL_ADDRESS_OID, "emailAddress"),
        (JURISDICTION_COUNTRY_NAME_OID, "jurisdictionCountryName"),
        (JURISDICTION_LOCALITY_NAME_OID, "jurisdictionLocalityName"),
        (
            JURISDICTION_STATE_OR_PROVINCE_NAME_OID,
            "jurisdictionStateOrProvinceName",
        ),
        (BUSINESS_CATEGORY_OID, "businessCategory"),
        (POSTAL_ADDRESS_OID, "postalAddress"),
        (POSTAL_CODE_OID, "postalCode"),
        (INN_OID, "INN"),
        (OGRN_OID, "OGRN"),
        (SNILS_OID, "SNILS"),
        (INNLE_OID, "INNLE"),
        (OGRNIP_OID, "OGRNIP"),
        (UNSTRUCTURED_NAME_OID, "unstructuredName"),
        (RSA_WITH_MD5_OID, "md5WithRSAEncryption"),
        (RSA_WITH_SHA1_OID, "sha1WithRSAEncryption"),
        (RSA_WITH_SHA224_OID, "sha224WithRSAEncryption"),
        (RSA_WITH_SHA256_OID, "sha256WithRSAEncryption"),
        (RSA_WITH_SHA384_OID, "sha384WithRSAEncryption"),
        (RSA_WITH_SHA512_OID, "sha512WithRSAEncryption"),
        (RSASSA_PSS_OID, "rsassaPss"),
        (ECDSA_WITH_SHA1_OID, "ecdsa-with-SHA1"),
        (ECDSA_WITH_SHA224_OID, "ecdsa-with-SHA224"),
        (ECDSA_WITH_SHA256_OID, "ecdsa-with-SHA256"),
        (ECDSA_WITH_SHA384_OID, "ecdsa-with-SHA384"),
        (ECDSA_WITH_SHA512_OID, "ecdsa-with-SHA512"),
        (DSA_WITH_SHA1_OID, "dsa-with-sha1"),
        (DSA_WITH_SHA224_OID, "dsa-with-sha224"),
        (DSA_WITH_SHA256_OID, "dsa-with-sha256"),
        (ED25519_OID, "ed25519"),
        (ED448_OID, "ed448"),
        (ML_DSA_44_OID, "ML-DSA-44"),
        (ML_DSA_65_OID, "ML-DSA-65"),
        (ML_DSA_87_OID, "ML-DSA-87"),
        (
            GOSTR3411_94_WITH_3410_2001_OID,
            "GOST R 34.11-94 with GOST R 34.10-2001",
        ),
        (
            GOSTR3410_2012_WITH_3411_2012_256_OID,
            "GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)",
        ),
        (
            GOSTR3410_2012_WITH_3411_2012_512_OID,
            "GOST R 34.10-2012 with GOST R 34.11-2012 (512 bit)",
        ),
        (SHA1_OID, "sha1"),
        (SHA224_OID, "sha224"),
        (SHA256_OID, "sha256"),
        (SHA384_OID, "sha384"),
        (SHA512_OID, "sha512"),
        (SHA3_224_OID, "sha3_224"),
        (SHA3_256_OID, "sha3_256"),
        (SHA3_384_OID, "sha3_384"),
        (SHA3_512_OID, "sha3_512"),
        (SHA3_224_NIST_OID, "sha3_224"),
        (SHA3_256_NIST_OID, "sha3_256"),
        (SHA3_384_NIST_OID, "sha3_384"),
        (SHA3_512_NIST_OID, "sha3_512"),
        (DSA_OID, "dsaEncryption"),
        (EC_OID, "id-ecPublicKey"),
        (RSA_OID, "rsaEncryption"),
        (GOSTR3410_2012_256_OID, "GOST R 34.10-2012 (256 bit)"),
        (GOSTR3410_2012_512_OID, "GOST R 34.10-2012 (512 bit)"),
        (X25519_OID, "X25519"),
        (X448_OID, "X448"),
        (EKU_SERVER_AUTH_OID, "serverAuth"),
        (EKU_CLIENT_AUTH_OID, "clientAuth"),
        (EKU_CODE_SIGNING_OID, "codeSigning"),
        (EKU_EMAIL_PROTECTION_OID, "emailProtection"),
        (EKU_TIME_STAMPING_OID, "timeStamping"),
        (EKU_OCSP_SIGNING_OID, "OCSPSigning"),
        (EKU_SMARTCARD_LOGON_OID, "msSmartcardLogin"),
        (EKU_KERBEROS_PKINIT_KDC_OID, "pkInitKDC"),
        (EKU_ANY_KEY_USAGE_OID, "anyExtendedKeyUsage"),
        (EKU_IPSEC_IKE_OID, "ipsecIKE"),
        (EKU_BUNDLE_SECURITY_OID, "bundleSecurity"),
        (EKU_CERTIFICATE_TRANSPARENCY_OID, "certificateTransparency"),
        (
            SUBJECT_DIRECTORY_ATTRIBUTES_OID,
            "subjectDirectoryAttributes",
        ),
        (SUBJECT_KEY_IDENTIFIER_OID, "subjectKeyIdentifier"),
        (KEY_USAGE_OID, "keyUsage"),
        (PRIVATE_KEY_USAGE_PERIOD_OID, "privateKeyUsagePeriod"),
        (SUBJECT_ALTERNATIVE_NAME_OID, "subjectAltName"),
        (ISSUER_ALTERNATIVE_NAME_OID, "issuerAltName"),
        (BASIC_CONSTRAINTS_OID, "basicConstraints"),
        (
            PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS_OID,
            "signedCertificateTimestampList",
        ),
        (
            SIGNED_CERTIFICATE_TIMESTAMPS_OID,
            "signedCertificateTimestampList",
        ),
        (PRECERT_POISON_OID, "ctPoison"),
        (MS_CERTIFICATE_TEMPLATE, "msCertificateTemplate"),
        (ADMISSIONS_OID, "Admissions"),
        (SUBJECT_SIGN_TOOL_OID, "subjectSignTool"),
        (ISSUER_SIGN_TOOL_OID, "issuerSignTool"),
        (CRL_REASON_OID, "cRLReason"),
        (INVALIDITY_DATE_OID, "invalidityDate"),
        (CERTIFICATE_ISSUER_OID, "certificateIssuer"),
        (NAME_CONSTRAINTS_OID, "nameConstraints"),
        (CRL_DISTRIBUTION_POINTS_OID, "cRLDistributionPoints"),
        (CERTIFICATE_POLICIES_OID, "certificatePolicies"),
        (POLICY_MAPPINGS_OID, "policyMappings"),
        (AUTHORITY_KEY_IDENTIFIER_OID, "authorityKeyIdentifier"),
        (POLICY_CONSTRAINTS_OID, "policyConstraints"),
        (EXTENDED_KEY_USAGE_OID, "extendedKeyUsage"),
        (FRESHEST_CRL_OID, "freshestCRL"),
        (INHIBIT_ANY_POLICY_OID, "inhibitAnyPolicy"),
        (ISSUING_DISTRIBUTION_POINT_OID, "issuingDistributionPoint"),
        (AUTHORITY_INFORMATION_ACCESS_OID, "authorityInfoAccess"),
        (SUBJECT_INFORMATION_ACCESS_OID, "subjectInfoAccess"),
        (OCSP_NO_CHECK_OID, "OCSPNoCheck"),
        (CRL_NUMBER_OID, "cRLNumber"),
        (DELTA_CRL_INDICATOR_OID, "deltaCRLIndicator"),
        (TLS_FEATURE_OID, "TLSFeature"),
        (AIA_OCSP_OID, "OCSP"),
        (AIA_CA_ISSUERS_OID, "caIssuers"),
        (SIA_CA_REPOSITORY_OID, "caRepository"),
        (CP_CPS_URI_OID, "id-qt-cps"),
        (CP_USER_NOTICE_OID, "id-qt-unotice"),
        (NONCE_OID, "OCSPNonce"),
        (CHALLENGE_PASSWORD_OID, "challengePassword"),
    ])
});
