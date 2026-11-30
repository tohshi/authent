package coretest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/core"
)

func testDomains(t *testing.T, _ Config, s core.Store) {
	now := time.Unix(1700000000, 0)
	acme := newOrg(t, s, tenantA, "Acme")
	globex := newOrg(t, s, tenantA, "Globex")
	claim := func(org core.Organization, domain string) core.Domain {
		return core.Domain{Organization: org.ID, Domain: domain, Token: "token-" + domain, CreatedAt: now}
	}
	for _, d := range []core.Domain{claim(acme, "acme.example"), claim(acme, "a.example"), claim(globex, "acme.example")} {
		if err := s.AddDomain(ctx, tenantA, d); err != nil {
			t.Fatalf("AddDomain(%+v): %v", d, err)
		}
	}
	if err := s.AddDomain(ctx, tenantA, claim(acme, "acme.example")); !errors.Is(err, core.ErrExists) {
		t.Errorf("AddDomain(twice) = %v, want ErrExists", err)
	}
	if err := s.AddDomain(ctx, tenantB, claim(acme, "b.example")); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("AddDomain(organization of another tenant) = %v, want ErrNotFound", err)
	}
	list, err := s.Domains(ctx, tenantA, acme.ID)
	if err != nil || len(list) != 2 || list[0].Domain != "a.example" || list[1].Domain != "acme.example" ||
		list[1].Token != "token-acme.example" || !list[1].CreatedAt.Equal(now) || !list[1].VerifiedAt.IsZero() {
		t.Fatalf("Domains = %+v, %v", list, err)
	}
	if _, err := s.OrganizationByDomain(ctx, tenantA, "acme.example"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("OrganizationByDomain(unverified) = %v, want ErrNotFound", err)
	}
	if err := s.VerifyDomain(ctx, tenantA, acme.ID, "unknown.example", now); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("VerifyDomain(unclaimed) = %v, want ErrNotFound", err)
	}
	verified := now.Add(time.Minute)
	if err := s.VerifyDomain(ctx, tenantA, acme.ID, "acme.example", verified); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyDomain(ctx, tenantA, acme.ID, "acme.example", verified.Add(time.Hour)); err != nil {
		t.Errorf("VerifyDomain(again) = %v", err)
	}
	if err := s.VerifyDomain(ctx, tenantA, globex.ID, "acme.example", verified); !errors.Is(err, core.ErrExists) {
		t.Errorf("VerifyDomain(verified by another organization) = %v, want ErrExists", err)
	}
	if got, err := s.OrganizationByDomain(ctx, tenantA, "acme.example"); err != nil || !sameOrg(got, acme) {
		t.Errorf("OrganizationByDomain = %+v, %v, want %+v", got, err, acme)
	}
	if _, err := s.OrganizationByDomain(ctx, tenantB, "acme.example"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("OrganizationByDomain(other tenant) = %v, want ErrNotFound", err)
	}
	if _, err := s.OrganizationByDomain(ctx, tenantA, "ACME.example"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("OrganizationByDomain(other case) = %v, want ErrNotFound", err)
	}
	if list, err := s.Domains(ctx, tenantA, acme.ID); err != nil || !list[1].VerifiedAt.Equal(verified) {
		t.Errorf("Domains after verification = %+v, %v", list, err)
	}
	if err := s.RemoveDomain(ctx, tenantB, acme.ID, "acme.example"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveDomain(other tenant) = %v, want ErrNotFound", err)
	}
	if err := s.RemoveDomain(ctx, tenantA, acme.ID, "acme.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveDomain(ctx, tenantA, acme.ID, "acme.example"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("RemoveDomain(twice) = %v, want ErrNotFound", err)
	}
	// Once released, another organization can verify the domain.
	if err := s.VerifyDomain(ctx, tenantA, globex.ID, "acme.example", verified); err != nil {
		t.Fatalf("VerifyDomain after release = %v", err)
	}
	if got, err := s.OrganizationByDomain(ctx, tenantA, "acme.example"); err != nil || got.ID != globex.ID {
		t.Errorf("OrganizationByDomain after release = %+v, %v", got, err)
	}
	if err := s.DeleteOrganization(ctx, tenantA, globex.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OrganizationByDomain(ctx, tenantA, "acme.example"); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("OrganizationByDomain after deleting the organization = %v, want ErrNotFound", err)
	}
	if list, err := s.Domains(ctx, tenantA, globex.ID); err != nil || len(list) != 0 {
		t.Errorf("Domains of a deleted organization = %+v, %v", list, err)
	}
}

func testConcurrentDomainVerification(t *testing.T, _ Config, s core.Store) {
	now := time.Now()
	var orgs []core.Organization
	for range 4 {
		o := newOrg(t, s, tenantA, "Org")
		if err := s.AddDomain(ctx, tenantA, core.Domain{Organization: o.ID, Domain: "contested.example", Token: "t", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		orgs = append(orgs, o)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	start := make(chan struct{})
	for _, o := range orgs {
		wg.Go(func() {
			<-start
			switch err := s.VerifyDomain(ctx, tenantA, o.ID, "contested.example", now); {
			case err == nil:
				mu.Lock()
				won++
				mu.Unlock()
			case !errors.Is(err, core.ErrExists):
				t.Errorf("VerifyDomain: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	if won != 1 {
		t.Errorf("%d organizations verified one domain", won)
	}
}
