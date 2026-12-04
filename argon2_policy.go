package authent

import (
	"errors"

	"github.com/tohshi/authent/internal/password"
)

func (a *Auth) tenantHasher(id string, override Argon2idPolicy) (*password.Hasher, error) {
	p := override.inherit(a.argon2Defaults)
	b := a.argon2Max
	if p.Memory > b.Memory || p.Iterations > b.Iterations || p.Parallelism > b.Parallelism ||
		p.SaltLength > b.SaltLength || p.KeyLength > b.KeyLength || p.Concurrency > b.Concurrency {
		return nil, errors.New("authent: tenant Argon2id policy exceeds deployment bounds")
	}
	low := a.securityPolicy.MinArgon2id
	if p.Memory < low.Memory || p.Iterations < low.Iterations || p.Parallelism < low.Parallelism ||
		p.SaltLength < low.SaltLength || p.KeyLength < low.KeyLength || p.Concurrency < low.Concurrency || low.Concurrency < 0 {
		return nil, errors.New("authent: tenant Argon2id policy falls below deployment bounds")
	}
	return a.hasher.ForTenant(password.Params{
		Memory: p.Memory, Iterations: p.Iterations, Parallelism: p.Parallelism,
		SaltLength: p.SaltLength, KeyLength: p.KeyLength,
	}, id, p.Concurrency)
}
