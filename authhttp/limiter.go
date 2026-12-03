package authhttp

import (
	"context"
	"net/netip"
	"time"

	"github.com/tohshi/authent/store"
)

// defaultLimiter applies a short burst window and a longer window for
// sustained traffic. Buckets are separate so a mail flood does not block
// a password sign-in or its second factor.
type defaultLimiter struct {
	counters store.CounterStore
	clientIP func(a Attempt) string
}

type rateClass struct {
	scope       string
	ip, account int64
}

var rateClasses = map[string]rateClass{
	"POST /password/assess":             {"password-assess", 20, 0},
	"POST /sign-in":                     {"password", 40, 20},
	"POST /sign-up":                     {"sign-up", 20, 5},
	"POST /email/start":                 {"email-send", 20, 5},
	"POST /email/sign-in":               {"email-proof", 40, 10},
	"POST /email/sign-up":               {"email-proof", 40, 10},
	"POST /passkey/sign-up/begin":       {"email-proof", 40, 10},
	"POST /passkey/sign-up/finish":      {"passkey", 40, 10},
	"POST /passkey/options":             {"passkey", 40, 10},
	"POST /passkey/sign-in":             {"passkey", 40, 10},
	"POST /continue":                    {"mfa", 40, 10},
	"POST /step-up":                     {"mfa", 40, 10},
	"POST /passkey/step-up":             {"mfa", 40, 10},
	"POST /totp/confirm":                {"mfa", 40, 10},
	"POST /password-reset/request":      {"recovery-send", 20, 5},
	"POST /email-verification/request":  {"recovery-send", 20, 5},
	"POST /account-unlock/request":      {"unlock-send", 20, 5},
	"POST /password-reset/complete":     {"recovery-proof", 40, 10},
	"POST /email-verification/complete": {"recovery-proof", 40, 10},
	"POST /account-unlock/complete":     {"recovery-proof", 40, 10},
	"POST /password/change":             {"password-change", 40, 10},
	"POST /email/change":                {"email-change", 20, 5},
	"POST /invitations/accept":          {"invitation-proof", 40, 10},
	"POST /email/change/confirm":        {"recovery-proof", 40, 10},
	"GET /social/{provider}/start":      {"social-start", 40, 10},
	"POST /social/{provider}/start":     {"social-start", 40, 10},
	// User codes are short, so guesses are limited per address.
	"POST /device/verify": {"device-code", 20, 10},
	// Open registration writes a client for anyone who asks.
	"POST /register": {"register", 20, 10},
}

func (l defaultLimiter) Allow(ctx context.Context, a Attempt) (bool, error) {
	class, ok := rateClasses[a.Endpoint]
	if !ok {
		return true, nil
	}
	key, limit := a.Account, class.account
	if a.Tenant == "" {
		key, limit = "ip:"+ipBucket(l.clientIP(a)), class.ip
	}
	key = class.scope + ":" + secretAccount("key", key)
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
