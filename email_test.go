package authent

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeEmail(t *testing.T) {
	long := strings.Repeat("a", 63)
	for in, want := range map[string]string{
		"alice@example.com":                     "alice@example.com",
		"Alice.Smith@Example.COM":               "alice.smith@example.com",
		"a+tag@example.com":                     "a+tag@example.com",
		"first.last@gmail.com":                  "first.last@gmail.com",
		"!#$%&'*+/=?^_`{|}~-@x.y":               "!#$%&'*+/=?^_`{|}~-@x.y",
		".a..b.@example.com":                    ".a..b.@example.com",
		"a@localhost":                           "a@localhost",
		"a@123.example":                         "a@123.example",
		"a@xn--bcher-kva.de":                    "a@xn--bcher-kva.de",
		"a@Bücher.de":                           "a@xn--bcher-kva.de",
		"a@BÜCHER.DE":                           "a@xn--bcher-kva.de",
		"a@例え.テスト":                              "a@xn--r8jz45g.xn--zckzah",
		"a@ｅｘａｍｐｌｅ.com":                         "a@example.com",
		"a@" + long + ".com":                    "a@" + long + ".com",
		"a@a-b.c":                               "a@a-b.c",
		strings.Repeat("a", 244) + "@example.c": strings.Repeat("a", 244) + "@example.c", // 254 bytes
	} {
		got, err := NormalizeEmail(in)
		if err != nil || got != want {
			t.Errorf("NormalizeEmail(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
}

func TestNormalizeEmailRejects(t *testing.T) {
	for _, in := range []string{
		"",
		"alice",
		"@example.com",
		"alice@",
		"alice@@example.com",
		"a@b@example.com",
		" alice@example.com",
		"alice@example.com ",
		"Alice <alice@example.com>",
		`"alice"@example.com`,
		"alice(comment)@example.com",
		"al ice@example.com",
		"ålice@example.com",
		"алиса@example.com",
		"alice@example..com",
		"alice@.example.com",
		"alice@example.com.",
		"alice@-example.com",
		"alice@example-.com",
		"alice@exa_mple.com",
		"alice@[192.0.2.1]",
		"alice@" + strings.Repeat("a", 64) + ".com",
		strings.Repeat("a", 245) + "@example.c",
		"alice@example.com\x00",
		"alice@exam\nple.com",
		"a@xn--.com",
		strings.Repeat("a", 2000) + "@example.com",
	} {
		got, err := NormalizeEmail(in)
		if !errors.Is(err, ErrInvalidInput) || CodeOf(err) != CodeInvalidEmail || got != "" {
			t.Errorf("NormalizeEmail(%q) = %q, %v, want CodeInvalidEmail", in, got, err)
		}
	}
}

func FuzzNormalizeEmail(f *testing.F) {
	for _, s := range []string{"alice@example.com", "A@Bücher.de", "a@ｅｘａｍｐｌｅ.com", ".a@b", "a@xn--bcher-kva.de"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := NormalizeEmail(in)
		if err != nil {
			return
		}
		// The normal form is its own normal form, short enough to store,
		// lowercase ASCII, and has exactly one @.
		again, err := NormalizeEmail(out)
		if err != nil || again != out {
			t.Fatalf("NormalizeEmail(%q) = %q, but NormalizeEmail(%q) = %q, %v", in, out, out, again, err)
		}
		if len(out) > maxEmailLength || !isASCII(out) || strings.ToLower(out) != out || strings.Count(out, "@") != 1 {
			t.Fatalf("NormalizeEmail(%q) = %q", in, out)
		}
	})
}
