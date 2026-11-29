package authent

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
)

// Secrets encrypts the secrets that authent stores, such as the TOTP keys
// of users, so that a copy of the database alone does not reveal them.
//
// authent passes additional data that names the tenant and the purpose
// of each secret, so that a ciphertext copied to another tenant, user or
// purpose fails to open. Implementations must authenticate it, as an
// AEAD does. Use AESGCM, or adapt a key management service.
type Secrets interface {
	// Seal encrypts plaintext and binds it to additionalData.
	Seal(plaintext, additionalData []byte) ([]byte, error)
	// Open decrypts a ciphertext of Seal. It fails if the ciphertext or
	// the additional data differs from what Seal was given.
	Open(ciphertext, additionalData []byte) ([]byte, error)
}

// Key is a key for AESGCM.
type Key struct {
	// ID is recorded in every ciphertext so that the key can be rotated.
	// It is 1 to 16 ASCII letters or digits.
	ID string
	// Bytes is the 32-byte AES-256 key. Keep it outside the database.
	Bytes []byte
}

// AESGCM returns Secrets that seal with AES-256-GCM under current, and
// open what current or one of retired sealed. To rotate keys, make the
// new key current and keep the old one in retired for as long as values
// sealed with it are stored.
func AESGCM(current Key, retired ...Key) (Secrets, error) {
	s := &aesGCM{keys: map[string]cipher.AEAD{}}
	for i, k := range append([]Key{current}, retired...) {
		if !validKeyID(k.ID) {
			return nil, fmt.Errorf("authent: invalid key ID %q", k.ID)
		}
		if len(k.Bytes) != 32 {
			return nil, fmt.Errorf("authent: key %q is %d bytes, not 32", k.ID, len(k.Bytes))
		}
		if _, dup := s.keys[k.ID]; dup {
			return nil, fmt.Errorf("authent: key ID %q is used twice", k.ID)
		}
		block, err := aes.NewCipher(k.Bytes)
		if err != nil {
			return nil, fmt.Errorf("authent: %w", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("authent: %w", err)
		}
		s.keys[k.ID] = aead
		if i == 0 {
			s.current = k.ID
		}
	}
	return s, nil
}

func validKeyID(id string) bool {
	if len(id) == 0 || len(id) > 16 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
			return false
		}
	}
	return true
}

type aesGCM struct {
	current string
	keys    map[string]cipher.AEAD
}

// A ciphertext is a version byte, the length and bytes of the key ID, a
// random nonce, and the sealed plaintext. The header is authenticated
// together with the caller's additional data.
const aesGCMVersion = 1

var errBadCiphertext = errors.New("authent: malformed or tampered ciphertext")

func (s *aesGCM) Seal(plaintext, additionalData []byte) ([]byte, error) {
	aead := s.keys[s.current]
	out := append([]byte{aesGCMVersion, byte(len(s.current))}, s.current...)
	header := len(out)
	out = append(out, make([]byte, aead.NonceSize())...)
	if _, err := rand.Read(out[header:]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[header:], plaintext, gcmAAD(out[:header], additionalData)), nil
}

func (s *aesGCM) Open(ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext) < 2 || ciphertext[0] != aesGCMVersion {
		return nil, errBadCiphertext
	}
	header := 2 + int(ciphertext[1])
	if len(ciphertext) < header {
		return nil, errBadCiphertext
	}
	aead, ok := s.keys[string(ciphertext[2:header])]
	if !ok {
		return nil, fmt.Errorf("authent: ciphertext sealed with unknown key %q", ciphertext[2:header])
	}
	if len(ciphertext) < header+aead.NonceSize()+aead.Overhead() {
		return nil, errBadCiphertext
	}
	nonce := ciphertext[header : header+aead.NonceSize()]
	plaintext, err := aead.Open(nil, nonce, ciphertext[header+aead.NonceSize():], gcmAAD(ciphertext[:header], additionalData))
	if err != nil {
		return nil, errBadCiphertext
	}
	return plaintext, nil
}

func gcmAAD(header, additionalData []byte) []byte {
	return append(append([]byte(nil), header...), additionalData...)
}

// secretAAD returns the additional data for a secret of purpose that
// belongs to tenant and is identified further by parts. Each field is
// prefixed with its length, so that no two lists of fields share an
// encoding.
func secretAAD(purpose, tenant string, parts ...string) []byte {
	var b []byte
	for _, f := range append([]string{"authent", purpose, tenant}, parts...) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}
