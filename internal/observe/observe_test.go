package observe

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/tohshi/authent/internal/authn"
)

var (
	errGeneral  = fmt.Errorf("general: %w", authn.ErrUnauthenticated)
	errSpecific = fmt.Errorf("%w: specific", errGeneral)
	errOther    = fmt.Errorf("other: %w", authn.ErrUnauthenticated)
)

func init() {
	Register(map[error]authn.Reason{
		errGeneral:  authn.ReasonInvalidToken,
		errSpecific: authn.ReasonExpired,
		errOther:    authn.ReasonReplayed,
	})
}

type uncomparableError []string

func (uncomparableError) Error() string { return "uncomparable" }

func TestReasonOf(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want authn.Reason
	}{
		{nil, ""},
		{errors.New("store down"), ""},
		{uncomparableError{"a"}, ""},
		{authn.ErrUnauthenticated, authn.ReasonUnauthenticated},
		{fmt.Errorf("x: %w", authn.ErrUnauthenticated), authn.ReasonUnauthenticated},
		{errGeneral, authn.ReasonInvalidToken},
		{errSpecific, authn.ReasonExpired},
		{fmt.Errorf("wrapped: %w", errSpecific), authn.ReasonExpired},
		{fmt.Errorf("%w: %w", errOther, errSpecific), authn.ReasonReplayed},
		{fmt.Errorf("%w: %w", uncomparableError{"a"}, errSpecific), authn.ReasonExpired},
	} {
		if got := ReasonOf(tc.err); got != tc.want {
			t.Errorf("ReasonOf(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestResult(t *testing.T) {
	start := time.Now().Add(-time.Second)
	for _, tc := range []struct {
		err  error
		want authn.Event
	}{
		{nil, authn.Event{Outcome: authn.OutcomeSuccess, Subject: "alice"}},
		{errSpecific, authn.Event{Outcome: authn.OutcomeRejected, Reason: authn.ReasonExpired}},
		{errors.New("store down"), authn.Event{Outcome: authn.OutcomeError}},
	} {
		got := Result(authn.KindAuthentication, authn.MethodJWT, start, "alice", tc.err)
		if got.Duration < time.Second {
			t.Errorf("Duration = %v, want at least 1s", got.Duration)
		}
		got.Duration = 0
		tc.want.Kind, tc.want.Method = authn.KindAuthentication, authn.MethodJWT
		if got != tc.want {
			t.Errorf("Result(%v) = %+v, want %+v", tc.err, got, tc.want)
		}
	}
}

func TestNilObserver(t *testing.T) {
	if !Start(nil).IsZero() {
		t.Error("Start(nil) read the clock")
	}
	Done(context.Background(), nil, authn.KindAuthentication, authn.MethodJWT, time.Time{}, "", nil)
	if n := testing.AllocsPerRun(100, func() {
		Done(context.Background(), nil, authn.KindAuthentication, authn.MethodJWT, Start(nil), "", nil)
	}); n != 0 {
		t.Errorf("nil observer allocates %v times", n)
	}
}

func TestEmitRecoversPanics(t *testing.T) {
	called := false
	Emit(context.Background(), authn.ObserverFunc(func(context.Context, authn.Event) {
		called = true
		panic("observer bug")
	}), authn.Event{})
	if !called {
		t.Error("observer not called")
	}
}
