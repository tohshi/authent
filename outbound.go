package authent

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// providerTimeout bounds each request to a social login provider made by
// the default client.
const providerTimeout = 10 * time.Second

// newProviderClient returns the client for social login providers when
// Config.HTTPClient is not set. The issuers of OpenID Providers are
// tenant data, and tenant administrators may be less trusted than the
// operator, so the client connects only to public IP addresses, without
// a proxy, and follows a redirect only within the origin of the request.
func newProviderClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = dialPublic
	return &http.Client{Timeout: providerTimeout, Transport: t, CheckRedirect: sameOriginRedirect}
}

// newLogoutClient delivers only to public addresses, independently of
// the provider client and process-wide transport configuration.
func newLogoutClient() *http.Client {
	return &http.Client{
		Timeout: logoutTimeout,
		Transport: &http.Transport{
			DialContext:       dialPublic,
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   90 * time.Second,
		},
	}
}

// sameOriginRedirect refuses a redirect to another scheme, host or port
// than the first request, and more than five redirects.
func sameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("authent: provider redirected too many times")
	}
	first := via[0].URL
	if req.URL.Scheme != first.Scheme || req.URL.Host != first.Host {
		return errors.New("authent: provider redirected to another origin")
	}
	return nil
}

// dialPublic connects to target only if every address of its host is a
// public unicast address, so that a provider URL cannot reach loopback,
// private, link-local or other special-use addresses. The connection is
// made to a checked address, not resolved again.
func dialPublic(ctx context.Context, network, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("authent: provider host has no IP address")
	}
	for _, ip := range addresses {
		if !publicMetadataIP(ip) {
			return nil, errors.New("authent: provider host resolved to a special-use IP address")
		}
	}
	var dialer net.Dialer
	var last error
	for _, ip := range addresses {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		last = err
	}
	return nil, last
}
