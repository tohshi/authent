package core

import (
	"context"
	"slices"
)

// PasswordHistory applies only to credential changes, not hash upgrades.
type PasswordHistory struct {
	Keep int
	// Check validates the candidate against the current and retained hashes.
	Check func(current string, previous []string) error
}

type passwordHistoryKey struct{}

func WithPasswordHistory(ctx context.Context, history PasswordHistory) context.Context {
	return context.WithValue(ctx, passwordHistoryKey{}, history)
}

func PasswordHistoryFrom(ctx context.Context) PasswordHistory {
	history, _ := ctx.Value(passwordHistoryKey{}).(PasswordHistory)
	return history
}

// Update validates a mutation and returns the hashes to retain.
func (h PasswordHistory) Update(current string, previous []string) ([]string, error) {
	previous = previous[:min(h.Keep, len(previous))]
	if h.Check != nil {
		if err := h.Check(current, previous); err != nil {
			return nil, err
		}
	}
	if current != "" {
		previous = append([]string{current}, previous...)
	}
	return slices.Clip(previous[:min(h.Keep, len(previous))]), nil
}
