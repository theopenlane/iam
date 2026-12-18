package oauthserver

import (
	"net/http"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestOAuthErrorError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  *OAuthError
		want string
	}{
		{name: "code and description", err: &OAuthError{Code: ErrCodeInvalidGrant, Description: "code expired"}, want: "invalid_grant: code expired"},
		{name: "code only", err: &OAuthError{Code: ErrCodeAccessDenied}, want: "access_denied"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Error(tc.err, tc.want))
		})
	}
}

func TestNewError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		code        string
		description string
	}{
		{name: "with description", code: ErrCodeInvalidRequest, description: "state must not be repeated"},
		{name: "without description", code: ErrCodeServerError},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := NewError(tc.code, tc.description)

			assert.Check(t, is.Equal(got.Code, tc.code))
			assert.Check(t, is.Equal(got.Description, tc.description))
		})
	}
}

func TestOAuthErrorStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code string
		want int
	}{
		{name: "invalid client", code: ErrCodeInvalidClient, want: http.StatusUnauthorized},
		{name: "server error", code: ErrCodeServerError, want: http.StatusInternalServerError},
		{name: "invalid grant", code: ErrCodeInvalidGrant, want: http.StatusBadRequest},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(NewError(tc.code, "").Status(), tc.want))
		})
	}
}
