package authent

import (
	"context"
	"errors"
	"time"

	"github.com/tohshi/authent/internal/core"
	"github.com/tohshi/authent/store"
)

// AccountEvent is a durable record from the SQL outbox. It carries no
// credentials, email address fields or credential hashes.
type AccountEvent = core.AccountEvent

// AccountEventType names a durable account change or sign-in result.
type AccountEventType = core.AccountEventType

const (
	AccountSignInSucceeded = core.AccountSignInSucceeded
	AccountSignInFailed    = core.AccountSignInFailed
	AccountSignedUp        = core.AccountSignedUp
	AccountPasswordChanged = core.AccountPasswordChanged
	AccountEmailChanged    = core.AccountEmailChanged
	AccountEmailVerified   = core.AccountEmailVerified
	AccountFactorsChanged  = core.AccountFactorsChanged
	AccountSessionRevoked  = core.AccountSessionRevoked
	AccountUserDisabled    = core.AccountUserDisabled
	AccountUserEnabled     = core.AccountUserEnabled
	AccountUserDeleted     = core.AccountUserDeleted
	AccountOAuthConsented  = core.AccountOAuthConsented
	AccountOAuthRevoked    = core.AccountOAuthRevoked
)

func (o *observation) signInResult(ctx context.Context, res *Result, subject string, err error) error {
	if err != nil && o.t.a.audit != nil {
		code := o.code
		if code == "" {
			code = CodeOf(err)
		}
		if auditErr := o.t.a.audit.RecordAccountEvent(ctx, o.t.id, "", core.AccountSignInFailed, string(code)); auditErr != nil {
			// Keep the same public rejection. The observer gets a
			// separate error event for the failed outbox write.
			_ = o.t.observe(OpRecordAccountEvent).done(ctx, "", auditErr)
		}
	}
	return o.result(ctx, res, subject, err)
}

// auditedSessions records authentication events for a separate ephemeral
// store after it succeeds. SQL-backed sessions record them atomically in
// sqlstore itself.
type auditedSessions struct {
	store.Store
	audit core.AccountEventStore
}

func (s auditedSessions) SaveSession(ctx context.Context, tenant, key string, r store.Session) error {
	if r.Version != 1 || core.SessionEvent(ctx) != core.AccountSignInSucceeded {
		return s.Store.SaveSession(ctx, tenant, key, r)
	}
	if err := s.Store.SaveSession(core.WithSessionEvent(ctx, ""), tenant, key, r); err != nil {
		return err
	}
	if err := s.audit.RecordAccountEvent(ctx, tenant, r.Subject, core.AccountSignInSucceeded, ""); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = s.Store.DeleteSession(cleanup, tenant, key, 0)
		return err
	}
	return nil
}

func (s auditedSessions) DeleteSession(ctx context.Context, tenant, key string, version uint64) error {
	if core.SessionEvent(ctx) != core.AccountSessionRevoked {
		return s.Store.DeleteSession(ctx, tenant, key, version)
	}
	r, err := s.Store.LoadSession(ctx, tenant, key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := s.Store.DeleteSession(core.WithSessionEvent(ctx, ""), tenant, key, version); err != nil {
		return err
	}
	if r.Subject != "" {
		return s.recordRevocation(ctx, tenant, r.Subject)
	}
	return nil
}

func (s auditedSessions) DeleteSessions(ctx context.Context, tenant, subject string) error {
	if core.SessionEvent(ctx) != core.AccountSessionRevoked {
		return s.Store.DeleteSessions(ctx, tenant, subject)
	}
	sessions, err := s.Store.ListSessions(ctx, tenant, subject)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteSessions(core.WithSessionEvent(ctx, ""), tenant, subject); err != nil {
		return err
	}
	if len(sessions) != 0 {
		return s.recordRevocation(ctx, tenant, subject)
	}
	return nil
}

func (s auditedSessions) recordRevocation(ctx context.Context, tenant, subject string) error {
	err := s.audit.RecordAccountEvent(ctx, tenant, subject, core.AccountSessionRevoked, "")
	if core.AdminOperationFrom(ctx).Origin == "support" {
		if audit, ok := s.audit.(interface {
			RecordAdminSessionRevocation(context.Context, string, string) error
		}); ok {
			return errors.Join(err, audit.RecordAdminSessionRevocation(ctx, tenant, subject))
		}
	}
	return err
}
