package authent

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerifyPKCE(t *testing.T) {
	// RFC 7636 appendix B.
	const verifier, challenge = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if !verifyPKCE(verifier, challenge) {
		t.Fatal("RFC 7636 vector rejected")
	}
	longest := strings.Repeat("-._~", 32)
	sum := sha256.Sum256([]byte(longest))
	if !verifyPKCE(longest, base64.RawURLEncoding.EncodeToString(sum[:])) {
		t.Fatal("128-character verifier rejected")
	}
	for name, v := range map[string]string{
		"wrong verifier": "eBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
		"too short":      verifier[:42],
		"too long":       strings.Repeat("a", 129),
		"bad character":  verifier[:42] + "+",
		"empty":          "",
	} {
		if verifyPKCE(v, challenge) {
			t.Errorf("%s accepted", name)
		}
	}
	if verifyPKCE(verifier, "") {
		t.Error("empty challenge accepted")
	}
}
