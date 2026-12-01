package authhttp_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/tohshi/authent/authhttp"
)

func TestPasswordAssessmentEndpoint(t *testing.T) {
	c := &client{t: t, h: authhttp.New(newAuth(t, nil), authhttp.Options{})}
	for _, tc := range []struct {
		input, reason string
		accepted      bool
	}{
		{`{"password":"short"}`, "password_too_short", false},
		{`{"password":"correct horse battery staple"}`, "", true},
	} {
		res := c.do(http.MethodPost, "/password/assess", tc.input)
		if res.Code != http.StatusOK || res.body["accepted"] != tc.accepted ||
			(tc.reason != "" && res.body["reason"] != tc.reason) || strings.Contains(res.Body.String(), "correct horse") {
			t.Fatalf("assessment = %d %s", res.Code, res.Body)
		}
	}
}
