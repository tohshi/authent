"""Generates the signed SAML responses in this directory.

They are signed by signxml, whose canonicalization is libxml2's, so that
the tests check authent's verifier against an independent implementation.
Run with signxml 5.3.1 and lxml 6.2.1:

    python3 -m venv /tmp/venv && /tmp/venv/bin/pip install signxml==5.3.1 lxml==6.2.1
    /tmp/venv/bin/python internal/saml/testdata/generate.py

Every run makes new keys and signatures.
"""

import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, XMLVerifier, SignatureConfiguration
from signxml.algorithms import SignatureMethod

HERE = os.path.dirname(os.path.abspath(__file__))
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"

# The exchange that the tests verify, at 2026-12-01T00:00:00Z.
IDP = "https://idp.example.com/metadata"
SP = "https://sp.example.com/saml"
ACS = "https://sp.example.com/auth/sso/saml/acs"
REQUEST = "_request1"


def certificate(key, name):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def assertion(aid="_assertion1", ns=' xmlns:saml="%s"' % SAML, name_id="alice@example.com", extra=""):
    return (
        '<saml:Assertion%s ID="%s" Version="2.0" IssueInstant="2026-11-30T23:59:30Z">'
        "<saml:Issuer>%s</saml:Issuer>"
        '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"></ds:Signature>'
        "<saml:Subject>"
        '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">%s</saml:NameID>'
        '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        '<saml:SubjectConfirmationData InResponseTo="%s" NotOnOrAfter="2026-12-01T00:05:00Z" Recipient="%s"/>'
        "</saml:SubjectConfirmation>"
        "</saml:Subject>"
        '<saml:Conditions NotBefore="2026-11-30T23:55:00Z" NotOnOrAfter="2026-12-01T00:05:00Z">'
        "<saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>"
        "</saml:Conditions>"
        '<saml:AuthnStatement AuthnInstant="2026-11-30T23:59:30Z" SessionIndex="_session1">'
        "<saml:AuthnContext><saml:AuthnContextClassRef>"
        "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        "</saml:AuthnContextClassRef></saml:AuthnContext>"
        "</saml:AuthnStatement>"
        "%s"
        "</saml:Assertion>"
    ) % (ns, aid, IDP, name_id, REQUEST, ACS, SP, extra)


def response(inner, sig=True, rns=' xmlns:saml="%s"' % SAML):
    placeholder = (
        '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"></ds:Signature>' if sig else ""
    )
    return (
        '<samlp:Response xmlns:samlp="%s"%s ID="_response1" Version="2.0" IssueInstant="2026-11-30T23:59:30Z" '
        'Destination="%s" InResponseTo="%s">'
        "<saml:Issuer>%s</saml:Issuer>"
        "%s"
        '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
        "%s"
        "</samlp:Response>"
    ) % (SAMLP, rns, ACS, REQUEST, IDP, placeholder, inner)


def strip_placeholder(xml):
    return xml.replace(
        '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="placeholder"></ds:Signature>', ""
    )


def sign(xml, key, cert, ref, alg="rsa-sha256", digest="sha256", prefixes=None):
    root = etree.fromstring(xml.encode())
    signed = XMLSigner(signature_algorithm=alg, digest_algorithm=digest, c14n_algorithm=EXC).sign(
        root, key=key, cert=[cert], reference_uri=ref, inclusive_ns_prefixes=prefixes
    )
    return etree.tostring(signed).decode()


def sign_inclusive(xml, key, cert, ref, prefixes):
    """Signs like sign, with a PrefixList in both the canonicalization
    method and the reference's transform. signxml leaves the latter out
    but digests the reference with it, so this uses lxml's exclusive
    canonicalization directly."""
    import base64
    import hashlib

    from cryptography.hazmat.primitives.asymmetric import padding

    ds = "http://www.w3.org/2000/09/xmldsig#"
    root = etree.fromstring(xml.encode())
    target = root if root.get("ID") == ref else root.find(".//*[@ID='%s']" % ref)
    placeholder = target.find("{%s}Signature" % ds)
    index = list(target).index(placeholder)
    target.remove(placeholder)
    digest = hashlib.sha256(
        etree.tostring(target, method="c14n", exclusive=True, inclusive_ns_prefixes=prefixes)
    ).digest()
    inclusive = '<ec:InclusiveNamespaces xmlns:ec="%s" PrefixList="%s"/>' % (EXC, " ".join(prefixes))
    sig = etree.fromstring(
        (
            '<ds:Signature xmlns:ds="%s"><ds:SignedInfo>'
            '<ds:CanonicalizationMethod Algorithm="%s">%s</ds:CanonicalizationMethod>'
            '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
            '<ds:Reference URI="#%s"><ds:Transforms>'
            '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
            '<ds:Transform Algorithm="%s">%s</ds:Transform>'
            "</ds:Transforms>"
            '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
            "<ds:DigestValue>%s</ds:DigestValue>"
            "</ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"
        )
        % (ds, EXC, inclusive, ref, EXC, inclusive, base64.b64encode(digest).decode())
    )
    target.insert(index, sig)
    signed_info = sig.find("{%s}SignedInfo" % ds)
    c14n = etree.tostring(signed_info, method="c14n", exclusive=True, inclusive_ns_prefixes=prefixes)
    value = key.sign(c14n, padding.PKCS1v15(), hashes.SHA256())
    sig.find("{%s}SignatureValue" % ds).text = base64.b64encode(value).decode()
    return etree.tostring(root).decode()


def check(xml, cert, count):
    """Verifies the signatures with signxml too."""
    config = SignatureConfiguration(
        signature_methods=frozenset(SignatureMethod),
        expect_references=count,
    )
    XMLVerifier().verify(
        xml.encode(), x509_cert=pem(cert), id_attribute="ID", expect_config=config, validate_schema=False
    )


def write(name, xml):
    with open(os.path.join(HERE, name), "w") as f:
        f.write(xml)


def main():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_cert = certificate(rsa_key, "idp.example.com")
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_cert = certificate(ec_key, "idp.example.com ec")
    write("idp-rsa.pem", pem(rsa_cert))
    write("idp-ec.pem", pem(ec_cert))

    # Okta's shape: the assertion is signed, the response is not.
    signed = sign(assertion(), rsa_key, rsa_cert, "_assertion1")
    doc = response(signed, sig=False)
    check(doc, rsa_cert, 1)
    write("assertion-signed.xml", doc)

    # The response is signed, the assertion is not.
    doc = response(strip_placeholder(assertion(ns="")))
    doc = sign(doc, rsa_key, rsa_cert, "_response1", digest="sha512", alg="rsa-sha512")
    check(doc, rsa_cert, 1)
    write("response-signed.xml", doc)

    # Both, and the assertion takes its prefix from the response: the
    # assertion is signed alone and the declaration moved afterwards,
    # which exclusive canonicalization does not see.
    signed = sign(assertion(), rsa_key, rsa_cert, "_assertion1")
    signed = signed.replace(' xmlns:saml="%s"' % SAML, "", 1)
    doc = sign(response(signed), rsa_key, rsa_cert, "_response1")
    write("both-signed.xml", doc)

    # ECDSA P-256 with SHA-256.
    signed = sign(assertion(), ec_key, ec_cert, "_assertion1", alg="ecdsa-sha256")
    doc = response(signed, sig=False)
    check(doc, ec_cert, 1)
    write("ecdsa.xml", doc)

    # Canonicalization corner cases: a default namespace, an inclusive
    # prefix used only in a QName value, escaped characters, a CDATA
    # section and a character reference.
    attrs = (
        '<saml:AttributeStatement xmlns:xs="http://www.w3.org/2001/XMLSchema" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        '<saml:Attribute Name="mail"><saml:AttributeValue xsi:type="xs:string">alice@example.com</saml:AttributeValue></saml:Attribute>'
        '<saml:Attribute Name="groups">'
        '<saml:AttributeValue xsi:type="xs:string">R&amp;D &lt;core&gt; "q"</saml:AttributeValue>'
        "<saml:AttributeValue><![CDATA[a<b & c]]></saml:AttributeValue>"
        '<saml:AttributeValue xsi:nil="true"/>'
        "</saml:Attribute>"
        '<saml:Attribute Name="note" xmlns="urn:example:default" NameFormat="a&#10;b &amp; &quot;c&quot;">'
        "<saml:AttributeValue>line1&#13;\nline2\tend</saml:AttributeValue>"
        "<x:Extra xmlns:x=\"urn:example:x\" xmlns:unused=\"urn:example:unused\"/>"
        '<Plain xml:lang="en">t<Inner xmlns=""/></Plain>'
        "</saml:Attribute>"
        "</saml:AttributeStatement>"
    )
    signed = sign_inclusive(assertion(name_id="bob@example.com", extra=attrs), rsa_key, rsa_cert, "_assertion1", ["xs"])
    # lxml writes CDATA sections as text, and comments are not signed.
    signed = signed.replace("a&lt;b &amp; c", "<![CDATA[a<b & c]]>", 1)
    signed = signed.replace(">bob@example.com<", ">bob@<!-- comment -->example.com<", 1)
    doc = response(signed, sig=False)
    check(doc, rsa_cert, 1)
    write("c14n.xml", doc)


if __name__ == "__main__":
    main()
