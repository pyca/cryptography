// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use crate::{certificate, common, csr, name};

pub const PKCS7_DATA_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 7, 1);
pub const PKCS7_SIGNED_DATA_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 7, 2);
pub const PKCS7_ENVELOPED_DATA_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 7, 3);
pub const PKCS7_ENCRYPTED_DATA_OID: asn1::ObjectIdentifier = asn1::oid!(1, 2, 840, 113549, 1, 7, 6);

// RFC 2315 section 7
//
// ContentInfo ::= SEQUENCE {
//   contentType ContentType,
//   content [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
pub struct ContentInfo<'a> {
    pub _content_type: asn1::DefinedByMarker<asn1::ObjectIdentifier>,

    #[defined_by(_content_type)]
    pub content: Content<'a>,
}

#[allow(clippy::large_enum_variant)]
#[derive(asn1::Asn1DefinedByWrite, asn1::Asn1DefinedByRead)]
pub enum Content<'a> {
    #[defined_by(PKCS7_ENVELOPED_DATA_OID)]
    EnvelopedData(asn1::Explicit<Box<EnvelopedData<'a>>, 0>),
    #[defined_by(PKCS7_SIGNED_DATA_OID)]
    SignedData(asn1::Explicit<Box<SignedData<'a>>, 0>),
    #[defined_by(PKCS7_DATA_OID)]
    Data(Option<asn1::Explicit<&'a [u8], 0>>),
    #[defined_by(PKCS7_ENCRYPTED_DATA_OID)]
    EncryptedData(asn1::Explicit<EncryptedData<'a>, 0>),

    #[default]
    Unknown(
        asn1::ObjectIdentifier,
        Option<asn1::Explicit<asn1::Tlv<'a>, 0>>,
    ),
}

// RFC 2315 section 9.1
//
// SignedData ::= SEQUENCE {
//   version Version,
//   digestAlgorithms DigestAlgorithmIdentifiers,
//   contentInfo ContentInfo,
//   certificates [0] IMPLICIT ExtendedCertificatesAndCertificates OPTIONAL,
//   crls [1] IMPLICIT CertificateRevocationLists OPTIONAL,
//   signerInfos SignerInfos }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct SignedData<'a> {
    pub version: u8,
    pub digest_algorithms: common::Asn1ReadableOrWritable<
        asn1::SetOf<'a, common::AlgorithmIdentifier<'a>>,
        asn1::SetOfWriter<'a, common::AlgorithmIdentifier<'a>>,
    >,
    pub content_info: ContentInfo<'a>,
    #[implicit(0)]
    pub certificates: Option<
        common::Asn1ReadableOrWritable<
            asn1::SetOf<'a, certificate::Certificate<'a>>,
            asn1::SetOfWriter<'a, certificate::Certificate<'a>>,
        >,
    >,

    // We don't ever supply any of these, so for now, don't fill out the fields.
    #[implicit(1)]
    pub crls: Option<
        common::Asn1ReadableOrWritable<
            asn1::SetOf<'a, asn1::Sequence<'a>>,
            asn1::SetOfWriter<'a, asn1::Sequence<'a>>,
        >,
    >,

    pub signer_infos: common::Asn1ReadableOrWritable<
        asn1::SetOf<'a, SignerInfo<'a>>,
        asn1::SetOfWriter<'a, SignerInfo<'a>>,
    >,
}

// RFC 2315 section 9.2
//
// SignerInfo ::= SEQUENCE {
//   version Version,
//   issuerAndSerialNumber IssuerAndSerialNumber,
//   digestAlgorithm DigestAlgorithmIdentifier,
//   authenticatedAttributes [0] IMPLICIT Attributes OPTIONAL,
//   digestEncryptionAlgorithm DigestEncryptionAlgorithmIdentifier,
//   encryptedDigest EncryptedDigest,
//   unauthenticatedAttributes [1] IMPLICIT Attributes OPTIONAL }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct SignerInfo<'a> {
    pub version: u8,
    pub issuer_and_serial_number: IssuerAndSerialNumber<'a>,
    pub digest_algorithm: common::AlgorithmIdentifier<'a>,
    #[implicit(0)]
    pub authenticated_attributes: Option<csr::Attributes<'a>>,

    pub digest_encryption_algorithm: common::AlgorithmIdentifier<'a>,
    pub encrypted_digest: &'a [u8],

    #[implicit(1)]
    pub unauthenticated_attributes: Option<csr::Attributes<'a>>,
}

// RFC 2315 section 10.1
//
// EnvelopedData ::= SEQUENCE {
//   version Version,
//   recipientInfos RecipientInfos,
//   encryptedContentInfo EncryptedContentInfo }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct EnvelopedData<'a> {
    pub version: u8,
    pub recipient_infos: common::Asn1ReadableOrWritable<
        asn1::SetOf<'a, RecipientInfo<'a>>,
        asn1::SetOfWriter<'a, RecipientInfo<'a>>,
    >,
    pub encrypted_content_info: EncryptedContentInfo<'a>,
}

// RFC 5652 section 6.2
//
// RecipientInfo ::= CHOICE {
//   ktri KeyTransRecipientInfo,
//   kari [1] KeyAgreeRecipientInfo,
//   kekri [2] KEKRecipientInfo,
//   pwri [3] PasswordRecipientInfo,
//   ori [4] OtherRecipientInfo }
//
// Only ktri is supported. The contents of the other alternatives are not
// parsed, so that they don't prevent the other recipients from being used.
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub enum RecipientInfo<'a> {
    KeyTrans(KeyTransRecipientInfo<'a>),
    #[implicit(1)]
    KeyAgree(asn1::Sequence<'a>),
    #[implicit(2)]
    Kek(asn1::Sequence<'a>),
    #[implicit(3)]
    Password(asn1::Sequence<'a>),
    #[implicit(4)]
    Other(asn1::Sequence<'a>),
}

// RFC 5652 section 6.2.1
//
// KeyTransRecipientInfo ::= SEQUENCE {
//   version CMSVersion,
//   rid RecipientIdentifier,
//   keyEncryptionAlgorithm KeyEncryptionAlgorithmIdentifier,
//   encryptedKey EncryptedKey }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct KeyTransRecipientInfo<'a> {
    pub version: u8,
    pub rid: RecipientIdentifier<'a>,
    pub key_encryption_algorithm: common::AlgorithmIdentifier<'a>,
    pub encrypted_key: &'a [u8],
}

// RFC 5652 section 6.2.1
//
// RecipientIdentifier ::= CHOICE {
//   issuerAndSerialNumber IssuerAndSerialNumber,
//   subjectKeyIdentifier [0] SubjectKeyIdentifier }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub enum RecipientIdentifier<'a> {
    IssuerAndSerialNumber(IssuerAndSerialNumber<'a>),
    #[implicit(0)]
    SubjectKeyIdentifier(&'a [u8]),
}

// RFC 2315 section 6.7
//
// IssuerAndSerialNumber ::= SEQUENCE {
//   issuer Name,
//   serialNumber CertificateSerialNumber }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct IssuerAndSerialNumber<'a> {
    pub issuer: name::Name<'a>,
    pub serial_number: asn1::BigInt<'a>,
}

// RFC 2315 section 13
//
// EncryptedData ::= SEQUENCE {
//   version Version,
//   encryptedContentInfo EncryptedContentInfo }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct EncryptedData<'a> {
    pub version: u8,
    pub encrypted_content_info: EncryptedContentInfo<'a>,
}

// RFC 2315 section 10.1
//
// EncryptedContentInfo ::= SEQUENCE {
//   contentType ContentType,
//   contentEncryptionAlgorithm ContentEncryptionAlgorithmIdentifier,
//   encryptedContent [0] IMPLICIT EncryptedContent OPTIONAL }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct EncryptedContentInfo<'a> {
    pub content_type: asn1::ObjectIdentifier,
    pub content_encryption_algorithm: common::AlgorithmIdentifier<'a>,
    #[implicit(0)]
    pub encrypted_content: Option<&'a [u8]>,
}

// RFC 2315 section 9.4
//
// DigestInfo ::= SEQUENCE {
//   digestAlgorithm DigestAlgorithmIdentifier,
//   digest Digest }
// NO-COVERAGE-START
#[derive(asn1::Asn1Write, asn1::Asn1Read)]
// NO-COVERAGE-END
pub struct DigestInfo<'a> {
    pub algorithm: common::AlgorithmIdentifier<'a>,
    pub digest: &'a [u8],
}
