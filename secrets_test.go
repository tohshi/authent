package authent

import (
	"bytes"
	"testing"
)

func key(id string, b byte) Key { return Key{ID: id, Bytes: bytes.Repeat([]byte{b}, 32)} }

func TestAESGCM(t *testing.T) {
	s, err := AESGCM(key("k1", 1))
	if err != nil {
		t.Fatal(err)
	}
	aad := secretAAD("totp", "tenant-a", "alice")
	sealed, err := s.Seal([]byte("secret"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("secret")) {
		t.Error("ciphertext contains the plaintext")
	}
	again, err := s.Seal([]byte("secret"), aad)
	if err != nil || bytes.Equal(again, sealed) {
		t.Errorf("two seals are equal: %v", err)
	}
	if got, err := s.Open(sealed, aad); err != nil || string(got) != "secret" {
		t.Fatalf("Open = %q, %v", got, err)
	}

	// The ciphertext opens only for the tenant, purpose and record it was
	// sealed for.
	for name, other := range map[string][]byte{
		"other tenant":  secretAAD("totp", "tenant-b", "alice"),
		"other purpose": secretAAD("totp_enrollment", "tenant-a", "alice"),
		"other user":    secretAAD("totp", "tenant-a", "bob"),
		"shifted field": secretAAD("totp", "tenant-aalice"),
		"none":          nil,
	} {
		if _, err := s.Open(sealed, other); err == nil {
			t.Errorf("Open with the additional data of %s succeeded", name)
		}
	}
	for i := range sealed {
		tampered := bytes.Clone(sealed)
		tampered[i] ^= 1
		if _, err := s.Open(tampered, aad); err == nil {
			t.Errorf("Open succeeded after flipping a bit of byte %d", i)
		}
	}
	for n := range len(sealed) {
		if _, err := s.Open(sealed[:n], aad); err == nil {
			t.Errorf("Open succeeded on the first %d bytes", n)
		}
	}
}

func TestAESGCMRotation(t *testing.T) {
	old, err := AESGCM(key("k1", 1))
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := old.Seal([]byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := AESGCM(key("k2", 2), key("k1", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := rotated.Open(sealed, nil); err != nil || string(got) != "secret" {
		t.Fatalf("Open with the retired key = %q, %v", got, err)
	}
	fresh, err := rotated.Seal([]byte("secret"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Open(fresh, nil); err == nil {
		t.Error("a value sealed with the new key opened with the old one alone")
	}
	// A key with the right ID but other bytes does not open it.
	impostor, err := AESGCM(key("k1", 9))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := impostor.Open(sealed, nil); err == nil {
		t.Error("Open with another key of the same ID succeeded")
	}
}

func TestAESGCMRejectsBadKeys(t *testing.T) {
	for name, keys := range map[string][]Key{
		"short key":    {{ID: "k1", Bytes: make([]byte, 16)}},
		"empty ID":     {{ID: "", Bytes: make([]byte, 32)}},
		"long ID":      {{ID: "abcdefghijklmnopq", Bytes: make([]byte, 32)}},
		"bad ID":       {{ID: "k-1", Bytes: make([]byte, 32)}},
		"duplicate ID": {key("k1", 1), key("k1", 2)},
	} {
		if _, err := AESGCM(keys[0], keys[1:]...); err == nil {
			t.Errorf("%s: AESGCM succeeded", name)
		}
	}
}
