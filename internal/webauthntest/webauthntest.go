// Package webauthntest provides a software authenticator for tests of
// the flows built on package webauthn. It produces "none" attestation and
// ES256 assertions, with user presence and verification.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"slices"
	"testing"

	"github.com/tohshi/authent/internal/webauthn"
)

// Authenticator is a discoverable ES256 credential for one relying party.
type Authenticator struct {
	key        *ecdsa.PrivateKey
	id         []byte
	rpID       string
	origin     string
	userHandle []byte
	signCount  uint32
	// SkipUserVerification produces responses with user presence only.
	SkipUserVerification bool
}

// New returns an authenticator for rpID that reports origin.
func New(t testing.TB, rpID, origin string) *Authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &Authenticator{key: key, id: id, rpID: rpID, origin: origin}
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

var b64 = base64.RawURLEncoding

// Create returns the JSON of a registration response to opts and keeps
// the user handle of opts for later assertions.
func (a *Authenticator) Create(opts webauthn.CreationOptions) []byte {
	a.userHandle = slices.Clone(opts.User.ID)
	pt, err := a.key.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	cose := cborMap(
		cborInt(1), cborInt(2), // kty: EC2
		cborInt(3), cborInt(-7), // alg: ES256
		cborInt(-1), cborInt(1), // crv: P-256
		cborInt(-2), cborBytes(pt[1:33]),
		cborInt(-3), cborBytes(pt[33:]),
	)
	ad := a.authData(a.presenceFlags() | flagAT)
	ad = append(ad, make([]byte, 16)...) // AAGUID
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(a.id)))
	ad = append(ad, a.id...)
	ad = append(ad, cose...)
	att := cborMap(
		cborText("fmt"), cborText("none"),
		cborText("attStmt"), cborMap(),
		cborText("authData"), cborBytes(ad),
	)
	return a.marshal(map[string]any{
		"clientDataJSON":    b64.EncodeToString(a.clientData("webauthn.create", opts.Challenge)),
		"attestationObject": b64.EncodeToString(att),
		"transports":        []string{"internal"},
	})
}

func (a *Authenticator) presenceFlags() byte {
	if a.SkipUserVerification {
		return flagUP
	}
	return flagUP | flagUV
}

// Get returns the JSON of an assertion response to opts.
func (a *Authenticator) Get(opts webauthn.RequestOptions) []byte {
	a.signCount++
	cd := a.clientData("webauthn.get", opts.Challenge)
	ad := a.authData(a.presenceFlags())
	cdh := sha256.Sum256(cd)
	h := sha256.Sum256(slices.Concat(ad, cdh[:]))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, h[:])
	if err != nil {
		panic(err)
	}
	return a.marshal(map[string]any{
		"clientDataJSON":    b64.EncodeToString(cd),
		"authenticatorData": b64.EncodeToString(ad),
		"signature":         b64.EncodeToString(sig),
		"userHandle":        b64.EncodeToString(a.userHandle),
	})
}

func (a *Authenticator) clientData(typ string, challenge []byte) []byte {
	b, err := json.Marshal(map[string]any{"type": typ, "challenge": b64.EncodeToString(challenge), "origin": a.origin, "crossOrigin": false})
	if err != nil {
		panic(err)
	}
	return b
}

func (a *Authenticator) authData(flags byte) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	out := append(h[:], flags)
	return binary.BigEndian.AppendUint32(out, a.signCount)
}

func (a *Authenticator) marshal(response map[string]any) []byte {
	b, err := json.Marshal(map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"response": response, "clientExtensionResults": map[string]any{},
	})
	if err != nil {
		panic(err)
	}
	return b
}

func cborHead(major byte, n int) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n <= 0xff:
		return []byte{major<<5 | 24, byte(n)}
	default:
		return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
	}
}

func cborInt(n int) []byte {
	if n < 0 {
		return cborHead(1, -1-n)
	}
	return cborHead(0, n)
}

func cborBytes(b []byte) []byte { return append(cborHead(2, len(b)), b...) }
func cborText(s string) []byte  { return append(cborHead(3, len(s)), s...) }

// cborMap encodes alternating keys and values.
func cborMap(kv ...[]byte) []byte {
	return slices.Concat(append([][]byte{cborHead(5, len(kv)/2)}, kv...)...)
}
