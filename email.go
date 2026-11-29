package authent

import (
	"strings"

	"golang.org/x/net/idna"
)

// maxEmailLength is the longest normalized email address, in bytes.
const maxEmailLength = 254

// NormalizeEmail returns the normal form of an email address, which
// authent uses to store, look up and compare addresses. Two addresses are
// the same account exactly when their normal forms are equal.
//
// It accepts the "valid email address" of the WHATWG HTML standard, the
// syntax of <input type=email>: no display names, quoted local parts or
// comments, and no surrounding spaces. The local part must be ASCII;
// internationalized local parts (RFC 6531) are rejected. An
// internationalized domain is converted to its A-labels ("xn--"). The
// result is lowercase and at most 254 bytes long. Provider-specific rules,
// such as ignoring dots in Gmail addresses, are not applied.
//
// Use it in migrations that bring an existing users table into normal
// form; authent assumes the email column holds only normal forms.
func NormalizeEmail(email string) (string, error) {
	invalid := reject(ErrInvalidInput, CodeInvalidEmail)
	if len(email) > 4*maxEmailLength {
		return "", invalid
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || strings.ContainsRune(domain, '@') {
		return "", invalid
	}
	for i := 0; i < len(local); i++ {
		if !isEmailAtext(local[i]) {
			return "", invalid
		}
	}
	if !isASCII(domain) {
		a, err := idna.Lookup.ToASCII(domain)
		if err != nil {
			return "", invalid
		}
		domain = a
	}
	domain = strings.ToLower(domain)
	for label := range strings.SplitSeq(domain, ".") {
		if !isDomainLabel(label) {
			return "", invalid
		}
	}
	normal := strings.ToLower(local) + "@" + domain
	if len(normal) > maxEmailLength {
		return "", invalid
	}
	return normal, nil
}

// isEmailAtext reports whether c may appear in the local part of a valid
// email address, as the WHATWG standard defines it.
func isEmailAtext(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte(".!#$%&'*+/=?^_`{|}~-", c) >= 0
}

// isDomainLabel reports whether s is a lowercase LDH label of 1 to 63
// bytes that neither starts nor ends with a hyphen.
func isDomainLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
