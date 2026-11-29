package authent

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	metadataTimeout = 5 * time.Second
	metadataBodyMax = 32 << 10
)

type metadataClients struct {
	http    *http.Client
	slots   chan struct{}
	mu      sync.Mutex
	entries map[string]metadataEntry
}

type metadataEntry struct {
	client  registeredClient
	expires time.Time
}

type clientDocument struct {
	ID            string          `json:"client_id"`
	Name          string          `json:"client_name"`
	Redirects     []string        `json:"redirect_uris"`
	Method        string          `json:"token_endpoint_auth_method"`
	Methods       []string        `json:"token_endpoint_auth_methods_supported"`
	GrantTypes    []string        `json:"grant_types"`
	ResponseTypes []string        `json:"response_types"`
	Scope         string          `json:"scope"`
	Secret        json.RawMessage `json:"client_secret"`
	SecretExpiry  json.RawMessage `json:"client_secret_expires_at"`
	JWKS          json.RawMessage `json:"jwks"`
	JWKSURI       string          `json:"jwks_uri"`
}

func newMetadataClients(custom *http.Client) *metadataClients {
	c := http.Client{Timeout: metadataTimeout}
	if custom != nil {
		c = *custom
		if c.Timeout <= 0 || c.Timeout > metadataTimeout {
			c.Timeout = metadataTimeout
		}
	}
	c.Jar = nil
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	switch tr := c.Transport.(type) {
	case nil:
		c.Transport = metadataTransport(&http.Transport{ForceAttemptHTTP2: true})
	case *http.Transport:
		c.Transport = metadataTransport(tr.Clone())
	}
	return &metadataClients{http: &c, slots: make(chan struct{}, 16), entries: make(map[string]metadataEntry)}
}

func metadataTransport(t *http.Transport) *http.Transport {
	t.Proxy = nil
	t.DialTLS = nil //nolint:staticcheck // Clear the legacy TLS dial hook to require public-IP dialing.
	t.DialTLSContext = nil
	t.DialContext = dialPublicMetadata
	t.TLSNextProto = nil
	if t.TLSClientConfig != nil {
		t.TLSClientConfig = t.TLSClientConfig.Clone()
		// The metadata origin must authenticate as the requested hostname.
		t.TLSClientConfig.InsecureSkipVerify = false
		t.TLSClientConfig.ServerName = ""
	}
	t.MaxResponseHeaderBytes = metadataBodyMax
	t.MaxIdleConns = 16
	t.IdleConnTimeout = time.Minute
	return t
}

func dialPublicMetadata(ctx context.Context, network, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addresses) == 0 {
		return nil, errors.New("authent: client metadata has no IP address")
	}
	for _, ip := range addresses {
		if !publicMetadataIP(ip) {
			return nil, errors.New("authent: client metadata resolved to a special-use IP address")
		}
	}
	var dialer net.Dialer
	for _, ip := range addresses {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("authent: could not connect to client metadata origin")
}

var metadataReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.175.48.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"), netip.MustParsePrefix("3fff::/20"),
}
var metadataIPv6 = netip.MustParsePrefix("2000::/3")

func publicMetadataIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && (!ip.Is6() || metadataIPv6.Contains(ip)) &&
		!slices.ContainsFunc(metadataReserved, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func validMetadataURL(raw string) bool {
	if !strings.HasPrefix(raw, "https://") || !visibleOAuth(raw, 2048) || strings.ContainsAny(raw, "\\#") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path == "" || u.Path == "/" || strings.Contains(u.Hostname(), "%") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil && !publicMetadataIP(ip) {
		return false
	}
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return true
}

func (m *metadataClients) client(ctx context.Context, id string) (registeredClient, error) {
	now := time.Now()
	m.mu.Lock()
	entry, found := m.entries[id]
	m.mu.Unlock()
	if found && now.Before(entry.expires) {
		return entry.client, nil
	}
	select {
	case m.slots <- struct{}{}:
		defer func() { <-m.slots }()
	case <-ctx.Done():
		return registeredClient{}, ctx.Err()
	default:
		return registeredClient{}, errors.New("authent: client metadata fetch limit reached")
	}
	c, ttl, err := m.fetch(ctx, id)
	if err != nil {
		return registeredClient{}, err
	}
	if ttl > 0 {
		m.mu.Lock()
		if len(m.entries) >= 256 {
			var earliest string
			for key, value := range m.entries {
				if earliest == "" || value.expires.Before(m.entries[earliest].expires) {
					earliest = key
				}
			}
			delete(m.entries, earliest)
		}
		m.entries[id] = metadataEntry{client: c, expires: time.Now().Add(ttl)}
		m.mu.Unlock()
	}
	return c, nil
}

func (m *metadataClients) fetch(ctx context.Context, id string) (registeredClient, time.Duration, error) {
	bad := oauthError(CodeInvalidClient)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return registeredClient{}, 0, bad
	}
	req.Header.Set("Accept", "application/json")
	res, err := m.http.Do(req)
	if err != nil {
		return registeredClient{}, 0, bad
	}
	defer res.Body.Close()
	mediaType, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if res.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" {
		return registeredClient{}, 0, bad
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, metadataBodyMax+1))
	var doc clientDocument
	if err != nil || len(body) > metadataBodyMax || jsonv2.Unmarshal(body, &doc) != nil || !doc.valid(id) {
		return registeredClient{}, 0, bad
	}
	c := registeredClient{
		OAuthClient: OAuthClient{ID: doc.ID, Public: true, RedirectURIs: doc.Redirects},
		Metadata:    true, Revision: pendingHash(string(body)), DisplayName: doc.Name,
		AllowRefresh: slices.Contains(doc.GrantTypes, "refresh_token"),
	}
	if doc.Scope != "" {
		c.Scopes = oauthScopes(strings.Split(doc.Scope, " "))
	}
	return c, metadataFreshness(res.Header, time.Now()), nil
}

func (d clientDocument) valid(id string) bool {
	if d.ID != id || strings.TrimSpace(d.Name) == "" || len(d.Name) > 200 || strings.ContainsFunc(d.Name, isControl) ||
		len(d.Redirects) == 0 || len(d.Redirects) > 32 ||
		d.Method != "" && d.Method != "none" || len(d.Methods) != 0 && !slices.Contains(d.Methods, "none") ||
		len(d.Secret) != 0 || len(d.SecretExpiry) != 0 || len(d.JWKS) != 0 || d.JWKSURI != "" ||
		d.GrantTypes != nil && !slices.Contains(d.GrantTypes, "authorization_code") ||
		d.ResponseTypes != nil && !slices.Contains(d.ResponseTypes, "code") || len(d.Scope) > 2048 {
		return false
	}
	for _, method := range d.Methods {
		if method != "none" {
			return false
		}
	}
	for _, redirect := range d.Redirects {
		if !validOAuthRedirect(redirect) {
			return false
		}
	}
	if d.Scope != "" {
		for scope := range strings.SplitSeq(d.Scope, " ") {
			if !validOAuthScope(scope) {
				return false
			}
		}
	}
	return true
}

func metadataFreshness(headers http.Header, now time.Time) time.Duration {
	ttl := time.Minute
	maxAge := false
	for _, line := range headers.Values("Cache-Control") {
		for directive := range strings.SplitSeq(line, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(directive), "=")
			switch strings.ToLower(k) {
			case "no-cache", "no-store", "private":
				return 0
			case "max-age", "s-maxage":
				seconds, err := strconv.ParseInt(strings.Trim(v, "\""), 10, 64)
				if err != nil || seconds < 0 {
					return 0
				}
				d := time.Duration(min(seconds, 3600)) * time.Second
				if !maxAge || d < ttl {
					ttl = d
				}
				maxAge = true
			}
		}
	}
	if !maxAge {
		if expires, err := http.ParseTime(headers.Get("Expires")); err == nil {
			return min(max(0, expires.Sub(now)), time.Hour)
		}
	}
	var age time.Duration
	if raw := headers.Get("Age"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			return 0
		}
		age = time.Duration(min(n, 3600)) * time.Second
	}
	if date, err := http.ParseTime(headers.Get("Date")); err == nil {
		age = max(age, now.Sub(date))
	}
	return max(0, ttl-age)
}
