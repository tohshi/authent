package authent

import (
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestClientMetadataAddressPolicy(t *testing.T) {
	for _, s := range []string{"10.0.0.5", "169.254.169.254", "127.0.0.1", "::1", "::ffff:192.168.1.1", "fc00::1", "fe80::1", "64:ff9b::a00:1", "2001:db8::1", "100.64.1.1"} {
		if publicMetadataIP(netip.MustParseAddr(s)) {
			t.Errorf("special-use address allowed: %s", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicMetadataIP(netip.MustParseAddr(s)) {
			t.Errorf("public address rejected: %s", s)
		}
	}
	for _, s := range []string{"http://client.example/test", "https://client.example/", "https://client.example/a/%2e%2e/client", "https://u@client.example/test", "https://[::1]/client", "https://localhost./client"} {
		if validMetadataURL(s) {
			t.Errorf("invalid metadata URL allowed: %s", s)
		}
	}
}

func TestMetadataFreshness(t *testing.T) {
	for _, tc := range []struct {
		control, age string
		want         time.Duration
	}{
		{"max-age=200", "50", 150 * time.Second},
		{"max-age=200,no-store", "0", 0},
		{"max-age=7200", "0", time.Hour},
		{"max-age=20", "21", 0},
		{"private", "0", 0},
		{"", "0", time.Minute},
	} {
		h := http.Header{"Cache-Control": {tc.control}, "Age": {tc.age}}
		if got := metadataFreshness(h, time.Now()); got != tc.want {
			t.Errorf("Cache-Control %q, Age %q: got %v, want %v", tc.control, tc.age, got, tc.want)
		}
	}
}
