package auth_test

import (
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/auth"
)

func TestAuthenticationTypeIsToken(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		authType auth.AuthenticationType
		expected bool
	}{
		{authType: auth.JWTAuthentication, expected: false},
		{authType: auth.PATAuthentication, expected: true},
		{authType: auth.APITokenAuthentication, expected: true},
		{authType: auth.OAuthAuthentication, expected: true},
		{authType: auth.OAuthAppAuthentication, expected: true},
		{authType: "", expected: false},
		{authType: "unknown", expected: false},
	}

	for _, tc := range testCases {
		t.Run(tc.authType.String(), func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(tc.authType.IsToken(), tc.expected))
		})
	}
}
