package password

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// testParams keeps the tests fast; production code uses DefaultParams.
var testParams = Params{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}

func newTestHasher(t *testing.T) *Hasher {
	t.Helper()
	h, err := NewHasher(testParams)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHashAndVerify(t *testing.T) {
	h := newTestHasher(t)
	encoded, err := h.Hash(t.Context(), "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("unexpected encoding: %s", encoded)
	}
	if err := h.Verify(t.Context(), "correct horse", encoded); err != nil {
		t.Fatalf("Verify(correct) = %v", err)
	}
	if err := h.Verify(t.Context(), "wrong horse", encoded); !errors.Is(err, ErrMismatch) {
		t.Fatalf("Verify(wrong) = %v, want ErrMismatch", err)
	}
}

func TestHashUsesRandomSalt(t *testing.T) {
	h := newTestHasher(t)
	a, _ := h.Hash(t.Context(), "pw")
	b, _ := h.Hash(t.Context(), "pw")
	if a == b {
		t.Fatal("two hashes of the same password are identical")
	}
}

// Independent vector computed with OpenSSL's Argon2 implementation:
//
//	openssl kdf -keylen 32 -kdfopt pass:password -kdfopt salt:somesalt \
//	  -kdfopt iter:2 -kdfopt memcost:65536 -kdfopt lanes:4 -binary ARGON2ID
const referenceHash = "$argon2id$v=19$m=65536,t=2,p=4$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo"

func TestVerifyReferenceVector(t *testing.T) {
	h := newTestHasher(t)
	if err := h.Verify(t.Context(), "password", referenceHash); err != nil {
		t.Fatalf("Verify(reference) = %v", err)
	}
}

func TestVerifyMalformed(t *testing.T) {
	h := newTestHasher(t)
	for _, encoded := range []string{
		"",
		"plain",
		"$argon2i$v=19$m=64,t=1,p=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=16$m=64,t=1,p=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=0,p=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=0$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=99999999999,t=1,p=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ=$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$",
		"$argon2id$v=19$m=64,t=1,p=1$$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=1,x=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$t=1,m=64,p=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=1,norm=none$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=1$c29tZX\nNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo",
		"$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV\r\n56G/64Zo/8GaUw434IimaPqxwCo",
	} {
		if err := h.Verify(t.Context(), "password", encoded); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("Verify(%q) = %v, want ErrMalformedHash", encoded, err)
		}
	}
}

func TestNeedsRehash(t *testing.T) {
	h := newTestHasher(t)
	current, _ := h.Hash(t.Context(), "pw")
	if needs, err := h.NeedsRehash(current); err != nil || needs {
		t.Fatalf("NeedsRehash(current) = %v, %v", needs, err)
	}
	if needs, err := h.NeedsRehash(referenceHash); err != nil || !needs {
		t.Fatalf("NeedsRehash(reference) = %v, %v", needs, err)
	}
	if _, err := h.NeedsRehash("junk"); !errors.Is(err, ErrMalformedHash) {
		t.Fatalf("NeedsRehash(junk) err = %v", err)
	}
}

func TestNewHasherRejectsWeakParams(t *testing.T) {
	for _, p := range []Params{
		{Memory: 0, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		{Memory: 64, Iterations: 0, Parallelism: 1, SaltLength: 16, KeyLength: 32},
		{Memory: 64, Iterations: 1, Parallelism: 0, SaltLength: 16, KeyLength: 32},
		{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 4, KeyLength: 32},
		{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 8},
		{Memory: 4, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, // m < 8*p
	} {
		if _, err := NewHasher(p); err == nil {
			t.Errorf("NewHasher(%+v) succeeded", p)
		}
	}
	if _, err := NewHasher(DefaultParams); err != nil {
		t.Errorf("NewHasher(DefaultParams) = %v", err)
	}
}

func TestUpgrade(t *testing.T) {
	old, err := NewHasher(Params{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	if err != nil {
		t.Fatal(err)
	}
	cur, err := NewHasher(Params{Memory: 64, Iterations: 2, Parallelism: 1, SaltLength: 16, KeyLength: 32})
	if err != nil {
		t.Fatal(err)
	}
	const pw = "correct horse battery staple"
	raw, _ := old.Hash(t.Context(), pw)
	nfc, err := (&Policy{minLength: 1, maxLength: 100, checker: noBreach{}}).Hash(context.Background(), old, pw)
	if err != nil {
		t.Fatal(err)
	}
	for name, encoded := range map[string]string{"raw": raw, "nfc": nfc} {
		if _, err := cur.Upgrade(t.Context(), "wrong", encoded); !errors.Is(err, ErrMismatch) {
			t.Errorf("%s: Upgrade(wrong) err = %v, want ErrMismatch", name, err)
		}
		up, err := cur.Upgrade(t.Context(), pw, encoded)
		if err != nil || up == "" {
			t.Fatalf("%s: Upgrade = %q, %v", name, up, err)
		}
		if err := cur.Verify(t.Context(), pw, up); err != nil {
			t.Errorf("%s: upgraded hash does not verify: %v", name, err)
		}
		if strings.Contains(up, "norm=nfc") != strings.Contains(encoded, "norm=nfc") {
			t.Errorf("%s: Upgrade changed the normalization: %s", name, up)
		}
		if again, err := cur.Upgrade(t.Context(), pw, up); again != "" || err != nil {
			t.Errorf("%s: Upgrade of a current hash = %q, %v", name, again, err)
		}
	}
	if _, err := cur.Upgrade(t.Context(), pw, "$2b$nope"); !errors.Is(err, ErrMalformedHash) {
		t.Errorf("Upgrade(malformed) err = %v", err)
	}
}

type noBreach struct{}

func (noBreach) Breached(context.Context, string) (bool, error) { return false, nil }

func TestWithConcurrency(t *testing.T) {
	if _, err := NewHasher(DefaultParams, WithConcurrency(0)); err == nil {
		t.Error("WithConcurrency(0) accepted")
	}
	h, err := NewHasher(Params{Memory: 64, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, WithConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	enc, _ := h.Hash(t.Context(), "pw")
	// The slot is released after each hash, also on a mismatch.
	done := make(chan error, 8)
	for i := range 8 {
		go func() {
			pw := "pw"
			if i%2 == 1 {
				pw = "wrong"
			}
			done <- h.Verify(t.Context(), pw, enc)
		}()
	}
	for i := range 8 {
		if err := <-done; err != nil && !errors.Is(err, ErrMismatch) {
			t.Fatalf("Verify %d: %v", i, err)
		}
	}
	if len(h.slots) != 0 {
		t.Errorf("%d slots still held", len(h.slots))
	}
}

func TestHasherHonorsContext(t *testing.T) {
	h, err := NewHasher(testParams, WithConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := h.Hash(t.Context(), "pw")
	if err != nil {
		t.Fatal(err)
	}

	// A request that is already gone is not hashed.
	done, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.Hash(done, "pw"); !errors.Is(err, context.Canceled) {
		t.Errorf("Hash with a done context = %v, want context.Canceled", err)
	}
	if err := h.Verify(done, "pw", enc); !errors.Is(err, context.Canceled) {
		t.Errorf("Verify with a done context = %v, want context.Canceled", err)
	}
	if _, err := h.Upgrade(done, "pw", enc); !errors.Is(err, context.Canceled) {
		t.Errorf("Upgrade with a done context = %v, want context.Canceled", err)
	}

	// A request waiting for the only slot gives up when it is abandoned.
	h.slots <- struct{}{}
	waiting, cancelWaiting := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() { result <- h.Verify(waiting, "pw", enc) }()
	cancelWaiting()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Errorf("Verify abandoned while waiting = %v, want context.Canceled", err)
	}
	<-h.slots
	if len(h.slots) != 0 {
		t.Errorf("%d slots still held", len(h.slots))
	}
	if err := h.Verify(t.Context(), "pw", enc); err != nil {
		t.Errorf("Verify after the slot is free: %v", err)
	}
}

func TestArgon2idCostBounds(t *testing.T) {
	const tail = "$c29tZXNhbHQ$GpZ3sK/oH9p7VIiV56G/64Zo/8GaUw434IimaPqxwCo"
	h := newTestHasher(t)
	for costs, ok := range map[string]bool{
		"m=1048576,t=4,p=4": true, // 1 GiB, 4 passes
		"m=131072,t=32,p=4": true, // 128 MiB, 32 passes
		"m=7168,t=5,p=1":    true, // Keycloak
		"m=19456,t=2,p=1":   true, // OWASP
		"m=1048577,t=1,p=4": false,
		"m=2097152,t=1,p=4": false, // RFC 9106 first option
		"m=64,t=33,p=1":     false,
		"m=1048576,t=5,p=4": false, // memory times passes
		"m=131073,t=32,p=4": false,
	} {
		encoded := "$argon2id$v=19$" + costs + tail
		_, err := h.NeedsRehash(encoded)
		if ok && err != nil {
			t.Errorf("%s rejected: %v", costs, err)
		}
		if !ok && !errors.Is(err, ErrMalformedHash) {
			t.Errorf("%s: NeedsRehash = %v, want ErrMalformedHash", costs, err)
		}
	}
	if _, err := NewHasher(Params{Memory: 1048576, Iterations: 5, Parallelism: 4, SaltLength: 16, KeyLength: 32}); err == nil {
		t.Error("NewHasher accepted 1 GiB and 5 passes")
	}
}
