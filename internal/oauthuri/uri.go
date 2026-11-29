// Package oauthuri checks externally configured OAuth identifiers.
package oauthuri

import (
	"net/url"
	"strings"
)

// HTTPS parses an HTTPS identifier or an HTTP loopback development
// identifier. Identifiers carry no credentials or fragment.
func HTTPS(raw string) (*url.URL, bool) {
	if raw == "" || len(raw) > 2048 || strings.ContainsFunc(raw, func(r rune) bool {
		return r <= ' ' || r >= 127 || r == '\\' || r == '#'
	}) {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return nil, false
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback(strings.ToLower(u.Hostname()))) {
		return nil, false
	}
	return u, true
}

func loopback(host string) bool { return host == "127.0.0.1" || host == "::1" || host == "localhost" }

// Resource normalizes only the URI scheme and host for MCP audiences.
func Resource(raw string) (string, bool) {
	u, ok := HTTPS(raw)
	if !ok || u.RawQuery != "" || u.ForceQuery {
		return "", false
	}
	if strings.Contains(u.Host, "%") {
		return "", false
	}
	u.Host = strings.ToLower(u.Host)
	return u.String(), true
}

// WellKnown inserts a well-known suffix before the path of a server or resource.
func WellKnown(u *url.URL, suffix string) string {
	return u.Scheme + "://" + u.Host + "/.well-known/" + suffix + strings.TrimSuffix(u.EscapedPath(), "/")
}
