# Test vectors

[← authent README](../README.md)

`internal/jwt/testdata/gen_openssl_vectors.py` generates
`internal/jwt/testdata/openssl_vectors.json`, and
`internal/jwt/testdata/gen_openssl_x5c.py` generates the certificate chain in
`internal/jwt/testdata/openssl_x5c.json` with OpenSSL.

`internal/webauthn/testdata/extract_spec_vectors.py` extracts
`internal/webauthn/testdata/spec_vectors.json` from the WebAuthn Level 3 test vectors.
`internal/webauthn/testdata/extract_py_webauthn_samples.py` extracts
`internal/webauthn/testdata/py_webauthn_samples.json`, registrations captured from real
TPMs, Android phones and an iPhone, from the
[py_webauthn](https://github.com/duo-labs/py_webauthn) test suite.

The TOTP tests use the RFC 4226 and RFC 6238 vectors. These vectors come from
sources independent of this library.
