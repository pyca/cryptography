# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


import re

import pytest

from cryptography.x509 import (
    Name,
    NameAttribute,
    NameOID,
    ObjectIdentifier,
    RelativeDistinguishedName,
)
from cryptography.x509.name import _ASN1Type


class TestRFC4514:
    def test_invalid(self, subtests):
        for value, match in [
            (
                "C=US,CN=Joe , Smith,DC=example",
                "expected ',' at position 11, found ' '",
            ),
            (
                ",C=US,CN=Joe , Smith,DC=example",
                "expected an attribute type at position 0, found ','",
            ),
            (
                "C=US,UNKNOWN=Joe , Smith,DC=example",
                "Unknown attribute type in RFC 4514 string: 'UNKNOWN'",
            ),
            (
                "C=US,CN,DC=example",
                "expected '=' at position 7, found ','",
            ),
            (
                "C=US,FOOBAR=example",
                "Unknown attribute type in RFC 4514 string: 'FOOBAR'",
            ),
            ("CN=Lu\\C4\\8Di\\C4partial character", "can't decode"),
            ("CN=a,", "expected an attribute type at position 5, found end"),
            ("CN = a", "expected '=' at position 2, found ' '"),
            ("CN=#", "expected a hex string at position 3, found '#'"),
            ("CN=#616263", "error parsing asn1 value"),
            ("CN=#0C0361626300", "error parsing asn1 value"),
            ("CN=#0C02C328", "error parsing asn1 value"),
            ("CN=#020101", "error parsing asn1 value"),
            ("CN=#1F2100", "Long-form tags are not supported"),
            ("CN=#03020001", "oid must be X500_UNIQUE_IDENTIFIER"),
            ("C=#1303555341", "Attribute's length must be"),
        ]:
            with subtests.test():
                with pytest.raises(ValueError, match=re.escape(match)):
                    Name.from_rfc4514_string(value)

    def test_valid(self, subtests):
        for value, expected in [
            (
                r"CN=James \"Jim\" Smith\, III",
                Name(
                    [
                        NameAttribute(
                            NameOID.COMMON_NAME, 'James "Jim" Smith, III'
                        )
                    ]
                ),
            ),
            (
                r"UID=\# escape\+\,\;\00this\ ",
                Name([NameAttribute(NameOID.USER_ID, "# escape+,;\0this ")]),
            ),
            (
                r"2.5.4.3=James \"Jim\" Smith\, III",
                Name(
                    [
                        NameAttribute(
                            NameOID.COMMON_NAME, 'James "Jim" Smith, III'
                        )
                    ]
                ),
            ),
            ("ST=", Name([NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "")])),
            (
                "OU=Sales+cN=J.  Smith,dc=example,DC=net",
                Name(
                    [
                        RelativeDistinguishedName(
                            [NameAttribute(NameOID.DOMAIN_COMPONENT, "net")]
                        ),
                        RelativeDistinguishedName(
                            [
                                NameAttribute(
                                    NameOID.DOMAIN_COMPONENT, "example"
                                )
                            ]
                        ),
                        RelativeDistinguishedName(
                            [
                                NameAttribute(
                                    NameOID.ORGANIZATIONAL_UNIT_NAME, "Sales"
                                ),
                                NameAttribute(
                                    NameOID.COMMON_NAME, "J.  Smith"
                                ),
                            ]
                        ),
                    ]
                ),
            ),
            (
                "CN=cryptography.io,O=PyCA,L=,ST=,C=US",
                Name(
                    [
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                        NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, ""),
                        NameAttribute(NameOID.LOCALITY_NAME, ""),
                        NameAttribute(NameOID.ORGANIZATION_NAME, "PyCA"),
                        NameAttribute(NameOID.COMMON_NAME, "cryptography.io"),
                    ]
                ),
            ),
            (
                r"C=US,CN=Joe \, Smith,DC=example",
                Name(
                    [
                        NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
                        NameAttribute(NameOID.COMMON_NAME, "Joe , Smith"),
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    ]
                ),
            ),
            (
                r"C=US,CN=Jane \"J\,S\" Smith,DC=example",
                Name(
                    [
                        NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
                        NameAttribute(NameOID.COMMON_NAME, 'Jane "J,S" Smith'),
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    ]
                ),
            ),
            (
                'C=US,CN=\\"Jane J\\,S Smith\\",DC=example',
                Name(
                    [
                        NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
                        NameAttribute(NameOID.COMMON_NAME, '"Jane J,S Smith"'),
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    ]
                ),
            ),
            (
                'C=US,CN=\\"Jane \\"J\\,S\\" Smith\\",DC=example',
                Name(
                    [
                        NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
                        NameAttribute(
                            NameOID.COMMON_NAME, '"Jane "J,S" Smith"'
                        ),
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    ]
                ),
            ),
            (
                r"C=US,CN=Jane=Smith,DC=example",
                Name(
                    [
                        NameAttribute(NameOID.DOMAIN_COMPONENT, "example"),
                        NameAttribute(NameOID.COMMON_NAME, "Jane=Smith"),
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    ]
                ),
            ),
            (
                r"CN=#0C03616263",
                Name([NameAttribute(NameOID.COMMON_NAME, "abc")]),
            ),
            (
                "1.3.6.1.4.1.1466.0=#04024869,CN=#0c044cc48d69,O=#1E040048010D",
                Name(
                    [
                        NameAttribute(NameOID.ORGANIZATION_NAME, "Hč"),
                        NameAttribute(NameOID.COMMON_NAME, "Lči"),
                        NameAttribute(
                            ObjectIdentifier("1.3.6.1.4.1.1466.0"), "Hi"
                        ),
                    ]
                ),
            ),
            (r"CN=👍", Name([NameAttribute(NameOID.COMMON_NAME, "👍")])),
            (
                "CN=\\\\123",
                Name([NameAttribute(NameOID.COMMON_NAME, "\\123")]),
            ),
            ("CN=\\\\\\;", Name([NameAttribute(NameOID.COMMON_NAME, "\\;")])),
            (
                "CN=\\\\#123",
                Name([NameAttribute(NameOID.COMMON_NAME, "\\#123")]),
            ),
            (
                "2.5.4.10=abc",
                Name([NameAttribute(NameOID.ORGANIZATION_NAME, "abc")]),
            ),
            ("", Name([])),
            (
                r"CN=Lu\C4\8Di\C4\87",
                Name([NameAttribute(NameOID.COMMON_NAME, "Lučić")]),
            ),
            (
                r"CN=Lu\C4\8D\=i\C4\87\#,C=\55\53",
                Name(
                    [
                        NameAttribute(NameOID.COUNTRY_NAME, "US"),
                        NameAttribute(NameOID.COMMON_NAME, "Luč=ić#"),
                    ]
                ),
            ),
        ]:
            with subtests.test():
                result = Name.from_rfc4514_string(value)
                assert result == expected

    def test_hex_value_keeps_type(self):
        name = Name(
            [
                NameAttribute(NameOID.COMMON_NAME, "ab", _ASN1Type.T61String),
                NameAttribute(
                    NameOID.X500_UNIQUE_IDENTIFIER,
                    b"\x00\xff",
                    _ASN1Type.BitString,
                ),
            ]
        )
        parsed = Name.from_rfc4514_string("2.5.4.45=#030200FF,CN=#14026162")
        assert parsed == name
        assert parsed.public_bytes() == name.public_bytes()

    def test_attr_name_override(self):
        assert Name.from_rfc4514_string(
            "CN=Santa Claus,E=santa@north.pole", {"E": NameOID.EMAIL_ADDRESS}
        ) == Name(
            [
                NameAttribute(NameOID.EMAIL_ADDRESS, "santa@north.pole"),
                NameAttribute(NameOID.COMMON_NAME, "Santa Claus"),
            ]
        )

        assert Name.from_rfc4514_string(
            "cN=Santa Claus", {"Cn": NameOID.EMAIL_ADDRESS}
        ) == Name(
            [
                NameAttribute(NameOID.EMAIL_ADDRESS, "Santa Claus"),
            ]
        )

    def test_generate_parse(self):
        name_value = Name(
            [
                NameAttribute(NameOID.COMMON_NAME, "Common Name 1"),
                NameAttribute(NameOID.LOCALITY_NAME, "City for Name 1"),
                NameAttribute(
                    NameOID.ORGANIZATION_NAME, "Name 1 Organization"
                ),
            ]
        )

        assert (
            Name.from_rfc4514_string(name_value.rfc4514_string()) == name_value
        )

        name_string = "O=Organization,L=City,CN=Common Name"
        assert (
            Name.from_rfc4514_string(name_string).rfc4514_string()
            == name_string
        )

    def test_single_space_escaping(self):
        # Test that a single space is escaped correctly (not double-escaped)
        name = Name([NameAttribute(NameOID.ORGANIZATION_NAME, " ")])
        s = name.rfc4514_string()
        # Should be "O=\ " not "O=\\ "
        assert s == r"O=\ "
        # Verify round-trip parsing works
        assert Name.from_rfc4514_string(s) == name
