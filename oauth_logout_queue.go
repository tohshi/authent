package authent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tohshi/authent/internal/core"
)

const (
	logoutJobKind = "logout_job"
	logoutJobTTL  = 24 * time.Hour
)

type logoutJob struct {
	Subject string
	Parties []logoutParty
	Audit   *logoutAudit
}

type logoutAudit struct {
	OperationID string
	Actor       AdminActor
	RequestID   string
}

func (t *Tenant) prepareUserDeletion(ctx context.Context, subject string) (context.Context, []logoutTarget, error) {
	targets, err := t.userLogoutTargets(ctx, subject)
	if err != nil || len(targets) == 0 || !t.inCallerTransaction(ctx) {
		return ctx, targets, err
	}
	// The caller owns the commit. Keep the job with that transaction so
	// a rollback cannot send a notification for an account that still exists.
	record, err := t.newLogoutJob(ctx, subject, targets)
	if err != nil {
		return ctx, nil, err
	}
	return core.WithOAuthOnDelete(ctx, record), nil, nil
}

func (t *Tenant) newLogoutJob(ctx context.Context, subject string, targets []logoutTarget) (core.OAuthRecord, error) {
	job := logoutJob{Subject: subject}
	op := core.AdminOperationFrom(ctx)
	if op.Origin == "support" {
		actor, requestID := AdminActorFrom(ctx)
		job.Audit = &logoutAudit{OperationID: op.ID, Actor: actor, RequestID: requestID}
	}
	for _, target := range targets {
		job.Parties = append(job.Parties, logoutParty{Client: target.client.ID, SID: target.sid, Issuer: t.settings.Issuer})
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return core.OAuthRecord{}, err
	}
	return core.OAuthRecord{Kind: logoutJobKind, Key: core.NewUUIDv7(), ExpiresAt: t.a.now().Add(logoutJobTTL), Data: raw}, nil
}

func (t *Tenant) inCallerTransaction(ctx context.Context) bool {
	store, ok := t.a.core.(interface{ InTransaction(context.Context) bool })
	return ok && store.InTransaction(ctx)
}

// DeliverPendingLogouts attempts delivery for up to limit committed logout
// jobs. Call it outside a transaction, after committing or from a
// periodic worker. As with synchronous sign-out, delivery failures are
// reported to the Observer. Jobs expire after 24 hours.
func (t *Tenant) DeliverPendingLogouts(ctx context.Context, limit int) error {
	if err := t.usable(); err != nil {
		return err
	}
	if t.inCallerTransaction(ctx) || limit <= 0 {
		return reject(ErrInvalidInput, CodeInvalidRequest)
	}
	rows, err := t.a.core.OAuthBySubject(ctx, t.id, logoutJobKind, "")
	if err != nil {
		return fmt.Errorf("authent: listing pending logouts: %w", err)
	}
	for _, row := range rows[:min(limit, len(rows))] {
		if err := t.deliverLogoutJob(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tenant) deliverLogoutJob(ctx context.Context, row core.OAuthRecord) error {
	var job logoutJob
	var targets []logoutTarget
	if row.ExpiresAt.After(t.a.now()) {
		if err := json.Unmarshal(row.Data, &job); err != nil {
			return fmt.Errorf("authent: decoding pending logout: %w", err)
		}
		var err error
		targets, err = t.resolveLogoutTargets(ctx, job.Parties)
		if err != nil {
			return err
		}
	}
	row.Data = nil
	switch err := t.a.core.WriteOAuth(ctx, t.id, row); {
	case errors.Is(err, core.ErrOAuthChanged):
		return nil
	case err != nil:
		return fmt.Errorf("authent: claiming pending logout: %w", err)
	}
	if a := job.Audit; a != nil {
		ctx = context.WithValue(ctx, adminActorKey{}, adminAuditContext{actor: a.Actor, requestID: a.RequestID})
		ctx = core.WithAdminOperation(ctx, core.AdminOperation{ID: a.OperationID, Origin: "support", RelatedID: row.Key})
	}
	t.sendLogouts(ctx, job.Subject, targets)
	return nil
}

func (t *Tenant) sendAdminLogouts(ctx context.Context, subject string, targets []logoutTarget) error {
	if len(targets) == 0 || core.AdminOperationFrom(ctx).Origin != "support" || !t.inCallerTransaction(ctx) {
		t.sendLogouts(ctx, subject, targets)
		return nil
	}
	row, err := t.newLogoutJob(ctx, subject, targets)
	if err != nil {
		return err
	}
	return t.a.core.WriteOAuth(adminWrite(ctx, AdminQueueLogout, subject), t.id, row)
}
