package authhttp

import (
	"cmp"
	"context"
	"net/netip"
	"time"

	"github.com/tohshi/authent/internal/httprate"
	"github.com/tohshi/authent/store"
)

// defaultLimiter applies a short burst window and a longer window for
// sustained traffic. Buckets are separate so a mail flood does not block
// a password sign-in or its second factor.
type defaultLimiter struct {
	counters store.CounterStore
	clientIP func(a Attempt) string
}

func (l defaultLimiter) Allow(ctx context.Context, a Attempt) (bool, error) {
	class, ok := httprate.Rules[a.Endpoint]
	if !ok {
		return true, nil
	}
	key, limit := a.Account, class.Account
	if key == "" {
		key, limit = "ip:"+ipBucket(l.clientIP(a)), class.IP
	}
	if t, ok := TenantFrom(ctx); ok {
		override := t.HTTPRateLimits(class.Name)
		if a.Account == "" {
			limit = cmp.Or(override.IP, limit)
		} else {
			limit = cmp.Or(override.Account, limit)
		}
	}
	key = class.Name + ":" + secretAccount("key", key)
	// Count even burst rejections towards the sustained limit. Repeated
	// bursts therefore hit the five-minute boundary.
	sustained, err := l.counters.Increment(ctx, a.Tenant, "http:5m:"+key, 5*time.Minute)
	if err != nil || sustained > 3*limit {
		return false, err
	}
	burst, err := l.counters.Increment(ctx, a.Tenant, "http:1m:"+key, time.Minute)
	return err == nil && burst <= limit, err
}

func ipBucket(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}
