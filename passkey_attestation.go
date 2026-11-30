package authent

import (
	"crypto/x509"
	"fmt"

	"github.com/tohshi/authent/internal/webauthn"
)

// PasskeyAttestation requires trusted direct attestation for new passkeys.
// Metadata is preferred for known authenticators. Roots, if supplied,
// also admit authenticators outside the metadata.
type PasskeyAttestation struct {
	Roots    *x509.CertPool
	Metadata PasskeyMetadataSource
}

// PasskeyMetadataSource looks up authenticator trust information by AAGUID.
// Implementations must be safe for concurrent use.
type PasskeyMetadataSource = webauthn.MetadataSource

// PasskeyMetadataEntry holds trust information for one authenticator model.
type PasskeyMetadataEntry = webauthn.MetadataEntry

// PasskeyMetadata is a verified FIDO MDS3 BLOB.
type PasskeyMetadata = webauthn.Metadata

// ParsePasskeyMetadata verifies an MDS3 BLOB against roots and its
// signing chain's certificate revocation lists.
func ParsePasskeyMetadata(blob []byte, roots *x509.CertPool, crls ...*x509.RevocationList) (*PasskeyMetadata, error) {
	return webauthn.ParseMetadata(blob, roots, webauthn.WithCRLs(crls...))
}

func cloneAttestation(profiles map[string]PasskeyAttestation) (map[string]PasskeyAttestation, error) {
	out := make(map[string]PasskeyAttestation, len(profiles))
	for name, p := range profiles {
		if !validTenantID(name) || p.Roots == nil && p.Metadata == nil {
			return nil, fmt.Errorf("authent: invalid passkey attestation profile %q", name)
		}
		if p.Roots != nil {
			p.Roots = p.Roots.Clone()
		}
		out[name] = p
	}
	return out, nil
}
