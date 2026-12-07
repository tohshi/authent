package authent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/tohshi/authent/internal/core"
)

// Resolver looks up DNS TXT records, as *net.Resolver does.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// DomainVerificationPrefix starts the name of the TXT record that
// verifies a domain: "_authent-challenge." followed by the domain.
const DomainVerificationPrefix = "_authent-challenge."

// Domain is an email domain that an organization claims.
type Domain struct {
	// Name is the domain in lowercase A-labels.
	Name string
	// RecordName and RecordValue are the TXT record to publish to verify
	// the domain.
	RecordName  string
	RecordValue string
	CreatedAt   time.Time
	// VerifiedAt is when the domain was verified, or zero.
	VerifiedAt time.Time
}

// Verified reports whether the domain is verified.
func (d Domain) Verified() bool { return !d.VerifiedAt.IsZero() }

func domain(c core.Domain) Domain {
	return Domain{
		Name: c.Domain, RecordName: DomainVerificationPrefix + c.Domain, RecordValue: "authent-domain-verification=" + c.Token,
		CreatedAt: c.CreatedAt, VerifiedAt: c.VerifiedAt,
	}
}

// normalizeEmailDomain returns name as a domain that email addresses can
// have, in lowercase A-labels, or fails with CodeInvalidDomain.
func normalizeEmailDomain(name string) (string, error) {
	d, err := normalizeDomain(name)
	if err != nil || d == "" || !strings.Contains(d, ".") {
		return "", reject(ErrInvalidInput, CodeInvalidDomain)
	}
	return d, nil
}

// AddDomain claims an email domain for organization org. The claim
// counts once VerifyDomain finds its TXT record. Each organization
// verifies its own claim.
//
// It fails with CodeInvalidDomain for a name that is not a domain with
// at least two labels, and with CodeDomainExists if the organization
// claims it already.
func (o *Organizations) AddDomain(ctx context.Context, org, name string) (*Domain, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpAddDomain)
	d, err := o.addDomain(ctx, org, name)
	return d, obs.done(ctx, "", err)
}

func (o *Organizations) addDomain(ctx context.Context, org, name string) (*Domain, error) {
	if _, err := o.enabled(); err != nil {
		return nil, err
	}
	name, err := normalizeEmailDomain(name)
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	c := core.Domain{Organization: org, Domain: name, Token: hex.EncodeToString(raw), CreatedAt: o.t.a.now()}
	switch err := o.t.a.core.AddDomain(ctx, o.t.id, c); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeOrganizationNotFound)
	case errors.Is(err, core.ErrExists):
		return nil, reject(ErrConflict, CodeDomainExists)
	case err != nil:
		return nil, fmt.Errorf("authent: adding domain: %w", err)
	}
	d := domain(c)
	return &d, nil
}

// Domains returns the domains that organization org claims, verified or
// not, in byte order.
func (o *Organizations) Domains(ctx context.Context, org string) ([]Domain, error) {
	if _, err := o.load(ctx, org); err != nil {
		return nil, err
	}
	list, err := o.t.a.core.Domains(ctx, o.t.id, org)
	if err != nil {
		return nil, fmt.Errorf("authent: listing domains: %w", err)
	}
	out := make([]Domain, len(list))
	for i, c := range list {
		out[i] = domain(c)
	}
	return out, nil
}

// VerifyDomain looks up the TXT record of a domain that organization org
// claims, with Config.Resolver, and marks the domain verified if one of
// its values is Domain.RecordValue. A verified domain stays verified;
// the record can be removed afterwards.
//
// It fails with CodeDomainNotFound if org does not claim the domain,
// CodeDomainVerificationFailed if no record has the value. A failure of
// the DNS lookup other than a missing record is
// returned as is.
func (o *Organizations) VerifyDomain(ctx context.Context, org, name string) (*Domain, error) {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpVerifyDomain)
	d, err := o.verifyDomain(ctx, org, name)
	return d, obs.done(ctx, "", err)
}

func (o *Organizations) verifyDomain(ctx context.Context, org, name string) (*Domain, error) {
	if _, err := o.enabled(); err != nil {
		return nil, err
	}
	name, err := normalizeEmailDomain(name)
	if err != nil {
		return nil, err
	}
	list, err := o.t.a.core.Domains(ctx, o.t.id, org)
	if err != nil {
		return nil, fmt.Errorf("authent: listing domains: %w", err)
	}
	var claim *core.Domain
	for i := range list {
		if list[i].Domain == name {
			claim = &list[i]
		}
	}
	if claim == nil {
		return nil, reject(ErrNotFound, CodeDomainNotFound)
	}
	d := domain(*claim)
	if d.Verified() {
		return &d, nil
	}
	values, err := o.t.a.resolver.LookupTXT(ctx, d.RecordName)
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
	case err != nil:
		return nil, fmt.Errorf("authent: looking up %s: %w", d.RecordName, err)
	}
	found := false
	for _, v := range values {
		found = found || strings.TrimSpace(v) == d.RecordValue
	}
	if !found {
		return nil, reject(ErrForbidden, CodeDomainVerificationFailed)
	}
	now := o.t.a.now()
	switch err := o.t.a.core.VerifyDomain(ctx, o.t.id, org, name, now); {
	case errors.Is(err, core.ErrNotFound):
		return nil, reject(ErrNotFound, CodeDomainNotFound)
	case err != nil:
		return nil, fmt.Errorf("authent: verifying domain: %w", err)
	}
	d.VerifiedAt = now
	return &d, nil
}

// RemoveDomain removes the claim of organization org to a domain,
// verified or not. An unclaimed domain fails with CodeDomainNotFound.
func (o *Organizations) RemoveDomain(ctx context.Context, org, name string) error {
	ctx = adminOperation(ctx, "admin")
	obs := o.t.observe(OpRemoveDomain)
	err := o.removeDomain(ctx, org, name)
	return obs.done(ctx, "", err)
}

func (o *Organizations) removeDomain(ctx context.Context, org, name string) error {
	if _, err := o.enabled(); err != nil {
		return err
	}
	name, err := normalizeEmailDomain(name)
	if err != nil {
		return err
	}
	switch err := o.t.a.core.RemoveDomain(ctx, o.t.id, org, name); {
	case errors.Is(err, core.ErrNotFound):
		return reject(ErrNotFound, CodeDomainNotFound)
	case err != nil:
		return fmt.Errorf("authent: removing domain: %w", err)
	}
	return nil
}

// organizationByEmail returns the sole organization that has verified the
// domain of a normalized email address, if any.
func (t *Tenant) organizationByEmail(ctx context.Context, email string) (core.Organization, bool, error) {
	_, domain, ok := strings.CutLast(email, "@")
	if !ok {
		return core.Organization{}, false, nil
	}
	o, err := t.a.core.OrganizationByDomain(ctx, t.id, domain)
	switch {
	case errors.Is(err, core.ErrNotFound):
		return core.Organization{}, false, nil
	case errors.Is(err, core.ErrDomainAmbiguous):
		return core.Organization{}, false, reject(ErrInvalidInput, CodeSSOOrganizationRequired)
	case err != nil:
		return core.Organization{}, false, fmt.Errorf("authent: looking up email domain: %w", err)
	}
	return o, true, nil
}

// organizationVerifiedEmail checks the selected organization's own claim.
func (t *Tenant) organizationVerifiedEmail(ctx context.Context, org, email string) (bool, error) {
	_, name, ok := strings.CutLast(email, "@")
	if !ok {
		return false, nil
	}
	claims, err := t.a.core.Domains(ctx, t.id, org)
	if err != nil {
		return false, fmt.Errorf("authent: listing domains: %w", err)
	}
	for _, d := range claims {
		if d.Domain == name && !d.VerifiedAt.IsZero() {
			return true, nil
		}
	}
	return false, nil
}
