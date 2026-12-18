package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/auth"
)

const testJWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2F1dGguZGF0dW0ubmV0IiwiYXVkIjoiaHR0cHM6Ly9kYXR1bS5uZXQiLCJzdWIiOiJVMVdNNHVGLTNxcGRsLWRtS0lISjQiLCJpYXQiOjE0NTg3ODU3OTYsImV4cCI6MTQ1ODg3MjE5Nn0.oXIjG4PauoHXEmZRDKRE018bkMv9rdZTjn563ujUh6o" //nolint:gosec

func newRequest() *http.Request {
	return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
}

func TestBearerToken(t *testing.T) {
	tests := []struct {
		name        string
		headerValue string
		cookie      *http.Cookie
		wantTks     string
		err         error
	}{
		{
			name:        "happy path from header",
			headerValue: "Bearer " + testJWT,
			wantTks:     testJWT,
		},
		{
			name: "happy path from cookie",
			cookie: &http.Cookie{ //nolint:gosec
				Name:  auth.AccessTokenCookie,
				Value: testJWT,
			},
			wantTks: testJWT,
		},
		{
			name:        "unparsable header",
			headerValue: "NotBearer " + testJWT,
			err:         auth.ErrParseBearer,
		},
		{
			name: "no header or cookie",
			err:  auth.ErrNoAuthorization,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := newRequest()

			if tc.headerValue != "" {
				req.Header.Set(auth.Authorization, tc.headerValue)
			}

			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}

			gotTks, err := auth.BearerToken(req)
			if tc.err != nil {
				assert.Check(t, is.ErrorIs(err, tc.err))
				assert.Check(t, is.Len(gotTks, 0))

				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(gotTks, tc.wantTks))
		})
	}
}

func TestAPIKey(t *testing.T) {
	req := newRequest()
	req.Header.Set(auth.APIKeyHeader, "test_api_key")

	key, err := auth.APIKey(req)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(key, "test_api_key"))

	_, err = auth.APIKey(newRequest())
	assert.Check(t, is.ErrorIs(err, auth.ErrNoAPIKey))
}

func TestRefreshToken(t *testing.T) {
	tests := []struct {
		name    string
		cookie  *http.Cookie
		wantTks string
		err     error
	}{
		{
			name: "happy path from cookie",
			cookie: &http.Cookie{ //nolint:gosec
				Name:  auth.RefreshTokenCookie,
				Value: testJWT,
			},
			wantTks: testJWT,
		},
		{
			name: "no refresh cookie",
			cookie: &http.Cookie{ //nolint:gosec
				Name:  "another_cookie",
				Value: testJWT,
			},
			err: auth.ErrNoRefreshToken,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := newRequest()
			req.AddCookie(tc.cookie)

			gotTks, err := auth.RefreshToken(req)
			if tc.err != nil {
				assert.Check(t, is.ErrorIs(err, tc.err))
				assert.Check(t, is.Len(gotTks, 0))

				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(gotTks, tc.wantTks))
		})
	}
}

func TestImpersonationToken(t *testing.T) {
	req := newRequest()
	req.Header.Set(auth.Authorization, auth.ImpersonationScheme+" "+testJWT)

	tks, err := auth.ImpersonationToken(req)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(tks, testJWT))

	req = newRequest()
	req.Header.Set(auth.Authorization, "Bearer "+testJWT)

	_, err = auth.ImpersonationToken(req)
	assert.Check(t, is.ErrorIs(err, auth.ErrNoAuthorization))

	_, err = auth.ImpersonationToken(newRequest())
	assert.Check(t, is.ErrorIs(err, auth.ErrNoAuthorization))
}

func TestUserContextHeaders(t *testing.T) {
	req := newRequest()
	req.Header.Set(auth.UserIDHeader, "user-id")
	req.Header.Set(auth.OrganizationIDHeader, "org-id")

	userID, orgID := auth.UserContextHeaders(req)
	assert.Check(t, is.Equal(userID, "user-id"))
	assert.Check(t, is.Equal(orgID, "org-id"))

	userID, orgID = auth.UserContextHeaders(newRequest())
	assert.Check(t, is.Len(userID, 0))
	assert.Check(t, is.Len(orgID, 0))
}

func TestOrganizationContextHeader(t *testing.T) {
	req := newRequest()
	req.Header.Set(auth.OrganizationIDHeader, "org-id")

	assert.Check(t, is.Equal(auth.OrganizationContextHeader(req), "org-id"))
	assert.Check(t, is.Len(auth.OrganizationContextHeader(newRequest()), 0))
}
