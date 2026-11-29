package totp

import (
	"encoding/json"
	"time"
)

// keyRecord is the private storage representation of a TOTP key. It is
// serialized only into server-side storage, never into an HTTP response.
type keyRecord struct {
	KeyBytes  []byte
	Algorithm Algorithm
	Digits    int
	Period    time.Duration
}

// EncodeKey serializes a key for trusted server-side storage.
func EncodeKey(k Key) ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(keyRecord{KeyBytes: k.Secret, Algorithm: k.Algorithm, Digits: k.Digits, Period: k.Period})
}

// DecodeKey reads a stored key and validates its parameters.
func DecodeKey(raw []byte) (Key, error) {
	var r keyRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return Key{}, err
	}
	k := Key{Secret: r.KeyBytes, Algorithm: r.Algorithm, Digits: r.Digits, Period: r.Period}
	if err := k.Validate(); err != nil {
		return Key{}, err
	}
	return k, nil
}
