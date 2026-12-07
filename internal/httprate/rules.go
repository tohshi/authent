package httprate

type Rule struct {
	Name        string
	IP, Account int64
}

var Rules = map[string]Rule{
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
	"GET /social/{provider}/start":      {"social-start", 40, 0},
	"POST /social/{provider}/start":     {"social-start", 40, 0},
	"GET /saml/idp/sso":                 {"saml-idp", 60, 0},
	"POST /saml/idp/sso":                {"saml-idp", 60, 0},
	// User codes are short, so guesses are limited per address.
	"POST /device/verify": {"device-code", 20, 0},
	// Open registration writes a client for anyone who asks.
	"POST /register": {"register", 20, 0},
}

// NamedRule returns the built-in rule for a policy name.
func NamedRule(name string) (Rule, bool) {
	for _, rule := range Rules {
		if rule.Name == name {
			return rule, true
		}
	}
	return Rule{}, false
}
