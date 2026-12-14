package auth_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/theopenlane/iam/auth"
)

func TestAuthenticationTypeIsToken(t *testing.T) {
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
			assert.Equal(t, tc.expected, tc.authType.IsToken())
		})
	}
}
