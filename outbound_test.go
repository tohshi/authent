package authent

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/socialtest"
)

func TestDefaultProviderClientRefusesSpecialAddresses(t *testing.T) {
	for _, target := range []string{
		"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "192.168.1.1:443", "172.16.0.1:443",
		"169.254.169.254:80", "[fe80::1]:443", "0.0.0.0:443", "[::]:443", "100.64.0.1:443",
		"[fc00::1]:443", "localhost:443",
	} {
		conn, err := dialPublic(t.Context(), "tcp", target)
		if err == nil {
			conn.Close()
			t.Errorf("dialPublic(%s) connected", target)
		}
	}

	// A tenant's issuer on a loopback address is never fetched when the
	// operator has not supplied a client.
	idp := socialtest.NewOIDC(t)
	f := newFixture(t, func(c *Config) {
		c.Tenant = &TenantSettings{Providers: []Provider{idpProvider(idp, false)}}
	})
	_, err := f.t.StartSocial(ctx, "idp", SocialStart{})
	if err == nil || errors.Is(err, ErrUnauthenticated) || !strings.Contains(err.Error(), "special-use IP address") {
		t.Fatalf("StartSocial with a loopback issuer = %v, want a refused address", err)
	}
	if n := idp.Requests("/.well-known/openid-configuration"); n != 0 {
		t.Errorf("loopback issuer got %d discovery requests", n)
	}
}

func TestDefaultProviderClientRedirects(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed a redirect to another origin")
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, other.URL+"/", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer srv.Close()
	// The transport of the test server trusts its certificate; the
	// redirect policy is that of the default client.
	c := &http.Client{Transport: srv.Client().Transport, CheckRedirect: newProviderClient().CheckRedirect}
	if resp, err := c.Get(srv.URL + "/here"); err != nil {
		t.Errorf("same-origin redirect: %v", err)
	} else {
		resp.Body.Close()
	}
	for _, path := range []string{"/away", "/loop"} {
		if resp, err := c.Get(srv.URL + path); err == nil {
			resp.Body.Close()
			t.Errorf("GET %s followed the redirect", path)
		}
	}
}

func TestDiscoveryFailureIsCached(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	f := newFixture(t, func(c *Config) {
		c.HTTPClient = srv.Client()
		c.Tenant = &TenantSettings{Providers: []Provider{{
			ID: "broken", Kind: ProviderOIDC, Issuer: srv.URL, ClientID: "client",
			RedirectURL: appOrigin + "/auth/social/broken/callback",
		}}}
	})
	for range 3 {
		if _, err := f.t.StartSocial(ctx, "broken", SocialStart{}); err == nil || CodeOf(err) != "" {
			t.Fatalf("StartSocial with a broken issuer = %v, want a server error", err)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("broken issuer fetched %d times, want 1", n)
	}
	f.clock.advance(connectorFailureTTL + time.Second)
	if _, err := f.t.StartSocial(ctx, "broken", SocialStart{}); err == nil {
		t.Fatal("StartSocial succeeded")
	}
	if n := hits.Load(); n != 2 {
		t.Errorf("broken issuer fetched %d times after the failure expired, want 2", n)
	}
}
