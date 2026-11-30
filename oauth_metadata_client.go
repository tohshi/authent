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

	"golang.org/x/net/publicsuffix"
)

const (
	metadataTimeout = 5 * time.Second
	metadataBodyMax = 32 << 10
	// metadataFetches limits the fetches of the process. A fetch waits
	// up to metadataWait for one of them.
	metadataFetches = 32
	metadataWait    = 2 * time.Second
	// metadataTenantFetches and metadataSiteFetches limit the fetches
	// of one tenant and of one registrable domain, so that client IDs
	// on slow hosts, which anyone can send to /authorize, cannot take
	// every slot. A fetch beyond them fails at once.
	metadataTenantFetches = 8
	metadataSiteFetches   = 2
	// metadataFailureTTL is how long a failed fetch is remembered, so
	// that a broken or unreachable document is not fetched for every
	// request.
	metadataFailureTTL = 30 * time.Second
	metadataEntries    = 256
)

// metadataClients fetches and caches Client ID Metadata Documents.
// Concurrent requests for one document share a fetch.
type metadataClients struct {
	http    *http.Client
	now     func() time.Time
	wait    time.Duration
	slots   chan struct{}
	mu      sync.Mutex
	entries map[string]metadataEntry
	flights map[string]*metadataFlight
	tenants map[string]int
	sites   map[string]int
}

// metadataEntry is a cached client, or a cached failure if err is set.
type metadataEntry struct {
	client  registeredClient
	err     error
	expires time.Time
}

type metadataFlight struct {
	done   chan struct{}
	client registeredClient
	err    error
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
	IDTokenAlg    string          `json:"id_token_signed_response_alg"`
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
	return &metadataClients{
		http: &c, now: time.Now, wait: metadataWait, slots: make(chan struct{}, metadataFetches),
		entries: map[string]metadataEntry{}, flights: map[string]*metadataFlight{},
		tenants: map[string]int{}, sites: map[string]int{},
	}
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

// errMetadataBusy is a fetch refused because too many are running. It
// is not cached.
var errMetadataBusy = &Error{Code: CodeRateLimited, Kind: ErrRateLimited, Err: errors.New("authent: too many client metadata fetches")}

// client returns the client of the metadata document at id for tenant.
func (m *metadataClients) client(ctx context.Context, tenant, id string) (registeredClient, error) {
	m.mu.Lock()
	if e, ok := m.entries[id]; ok && m.now().Before(e.expires) {
		m.mu.Unlock()
		return e.client, e.err
	}
	f, ok := m.flights[id]
	if !ok {
		site := metadataSite(id)
		if m.tenants[tenant] >= metadataTenantFetches || m.sites[site] >= metadataSiteFetches {
			m.mu.Unlock()
			return registeredClient{}, errMetadataBusy
		}
		m.tenants[tenant]++
		m.sites[site]++
		f = &metadataFlight{done: make(chan struct{})}
		m.flights[id] = f
		// The fetch outlives a canceled request, for the others waiting.
		go m.run(context.WithoutCancel(ctx), tenant, site, id, f)
	}
	m.mu.Unlock()
	select {
	case <-f.done:
		return f.client, f.err
	case <-ctx.Done():
		return registeredClient{}, ctx.Err()
	}
}

func (m *metadataClients) run(ctx context.Context, tenant, site, id string, f *metadataFlight) {
	var ttl time.Duration
	wait := time.NewTimer(m.wait)
	select {
	case m.slots <- struct{}{}:
		wait.Stop()
		f.client, ttl, f.err = m.fetch(ctx, id)
		<-m.slots
		if f.err != nil {
			ttl = metadataFailureTTL
		}
	case <-wait.C:
		f.err = errMetadataBusy
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.flights, id)
	release(m.tenants, tenant)
	release(m.sites, site)
	if ttl > 0 {
		m.store(id, metadataEntry{client: f.client, err: f.err, expires: m.now().Add(ttl)})
	}
	close(f.done)
}

func release(counts map[string]int, key string) {
	if counts[key]--; counts[key] <= 0 {
		delete(counts, key)
	}
}

// store caches e under id, evicting the entry that expires first when
// the cache is full. m.mu must be held.
func (m *metadataClients) store(id string, e metadataEntry) {
	if _, ok := m.entries[id]; !ok && len(m.entries) >= metadataEntries {
		var earliest string
		for key, value := range m.entries {
			if earliest == "" || value.expires.Before(m.entries[earliest].expires) {
				earliest = key
			}
		}
		delete(m.entries, earliest)
	}
	m.entries[id] = e
}

// metadataSite returns the registrable domain of a metadata URL, which
// validMetadataURL has checked.
func metadataSite(id string) string {
	u, _ := url.Parse(id)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if site, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return site
	}
	return host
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
		OAuthClient: OAuthClient{ID: doc.ID, Public: true, RedirectURIs: doc.Redirects, IDTokenSigningAlg: doc.IDTokenAlg},
		Metadata:    true, DisplayName: doc.Name,
		AllowRefresh: slices.Contains(doc.GrantTypes, "refresh_token"),
	}
	if doc.Scope != "" {
		c.Scopes = oauthScopes(strings.Split(doc.Scope, " "))
	}
	c.Revision, err = c.metadataRevision()
	if err != nil {
		return registeredClient{}, 0, err
	}
	return c, metadataFreshness(res.Header, m.now()), nil
}

// metadataRevision identifies what the client may do. Grants and
// consents end when it changes. It covers only the fields that
// authorization depends on, in normal form, so that reformatting the
// document or changing its display name ends nothing.
func (c registeredClient) metadataRevision() (string, error) {
	redirects := slices.Clone(c.RedirectURIs)
	slices.Sort(redirects)
	b, err := json.Marshal(struct {
		ID         string   `json:"client_id"`
		Redirects  []string `json:"redirect_uris"`
		Refresh    bool     `json:"refresh"`
		Scopes     []string `json:"scopes"`
		IDTokenAlg string   `json:"id_token_alg"`
	}{c.ID, slices.Compact(redirects), c.AllowRefresh, c.Scopes, c.idTokenAlg()})
	if err != nil {
		return "", err
	}
	return pendingHash("client-metadata\x00" + string(b)), nil
}

func (d clientDocument) valid(id string) bool {
	if d.ID != id || strings.TrimSpace(d.Name) == "" || len(d.Name) > 200 || strings.ContainsFunc(d.Name, isControl) ||
		len(d.Redirects) == 0 || len(d.Redirects) > 32 ||
		d.Method != "" && d.Method != "none" || len(d.Methods) != 0 && !slices.Contains(d.Methods, "none") ||
		len(d.Secret) != 0 || len(d.SecretExpiry) != 0 || len(d.JWKS) != 0 || d.JWKSURI != "" ||
		d.GrantTypes != nil && !slices.Contains(d.GrantTypes, "authorization_code") ||
		d.ResponseTypes != nil && !slices.Contains(d.ResponseTypes, "code") || len(d.Scope) > 2048 ||
		!validIDTokenAlg(d.IDTokenAlg) {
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
