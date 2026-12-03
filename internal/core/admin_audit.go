package core

import "context"

// AdminOperation carries trusted attribution across the writes of a management
// operation. Only public identifiers and configured role names belong here.
type AdminOperation struct {
	ID, Origin, Organization, ConnectionID        string
	ResourceID, Action, RelatedID, MembershipUser string
	Roles                                         []string
	PolicyFields                                  []string
	GrantsAndConsentInvalidated                   bool
}

type adminOperationKey struct{}

func WithAdminOperation(ctx context.Context, op AdminOperation) context.Context {
	return context.WithValue(ctx, adminOperationKey{}, op)
}

func AdminOperationFrom(ctx context.Context) AdminOperation {
	op, _ := ctx.Value(adminOperationKey{}).(AdminOperation)
	return op
}
