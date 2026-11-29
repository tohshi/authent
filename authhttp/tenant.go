package authhttp

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/tohshi/authent"
)

// TenantResolver returns the tenant of a request. An error is sent with
// the ErrorMapper, so return an *authent.Error, such as the
// CodeTenantNotFound rejection of authent.Auth.Tenant, for a request
// whose tenant does not exist.
type TenantResolver func(r *http.Request) (*authent.Tenant, error)

// Host returns a TenantResolver that finds the tenant whose
// TenantSettings.Domain is the host of the request, without its port. A
// host that no tenant has fails with CodeTenantNotFound.
//
// The host comes from the Host header, which the client chooses. Serve
// only the domains of tenants, or put the handler behind a proxy that
// does; then the Host header names a tenant the client may reach anyway.
func Host(a *authent.Auth) TenantResolver {
	return func(r *http.Request) (*authent.Tenant, error) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		return a.TenantByDomain(r.Context(), strings.TrimSuffix(host, "."))
	}
}

// PathValue returns a TenantResolver that reads the tenant ID from the
// wildcard name of the pattern that routed the request, as in
// "/t/{tenant}/auth/". An unknown ID fails with CodeTenantNotFound.
//
// The Handler serves paths relative to where it is mounted, so remove
// the prefix before it, keeping the path value:
//
//	mux.HandleFunc("/t/{tenant}/auth/", func(w http.ResponseWriter, r *http.Request) {
//		http.StripPrefix("/t/"+r.PathValue("tenant")+"/auth", h).ServeHTTP(w, r)
//	})
//
// Tenants on one host share its cookies, so the Cookie carrier names the
// session cookie of each tenant after its ID.
func PathValue(a *authent.Auth, name string) TenantResolver {
	return func(r *http.Request) (*authent.Tenant, error) {
		return a.Tenant(r.Context(), r.PathValue(name))
	}
}

type tenantKey struct{}

// TenantFrom returns the tenant of a request that the Handler, Require
// or Optional resolved. A custom Carrier or Limiter can use it to tell
// tenants apart.
func TenantFrom(ctx context.Context) (*authent.Tenant, bool) {
	t, ok := ctx.Value(tenantKey{}).(*authent.Tenant)
	return t, ok && t != nil
}
