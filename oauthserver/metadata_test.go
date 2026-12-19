package oauthserver

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/theopenlane/httpsling"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestNewMetadata(t *testing.T) {
	tests := []struct {
		name       string
		issuer     string
		scopes     []string
		wantIssuer string
		wantScopes []string
	}{
		{name: "sorts and dedupes scopes", issuer: "https://api.example.com", scopes: []string{"risk:read", "control:read", "risk:read"}, wantIssuer: "https://api.example.com", wantScopes: []string{"control:read", "risk:read"}},
		{name: "trims trailing slash from issuer", issuer: "https://api.example.com/", scopes: []string{"control:read"}, wantIssuer: "https://api.example.com", wantScopes: []string{"control:read"}},
		{name: "no scopes", issuer: "https://api.example.com", wantIssuer: "https://api.example.com"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMetadata(tc.issuer, tc.scopes)

			assert.Check(t, is.DeepEqual(m, Metadata{
				Issuer:                                     tc.wantIssuer,
				AuthorizationEndpoint:                      tc.wantIssuer + AuthorizePath,
				TokenEndpoint:                              tc.wantIssuer + TokenPath,
				RevocationEndpoint:                         tc.wantIssuer + RevokePath,
				ResponseTypesSupported:                     []string{ResponseTypeCode},
				GrantTypesSupported:                        []string{GrantTypeAuthorizationCode, GrantTypeRefreshToken},
				CodeChallengeMethodsSupported:              []string{MethodS256},
				TokenEndpointAuthMethodsSupported:          []string{AuthMethodNone},
				RevocationEndpointAuthMethodsSupported:     []string{AuthMethodNone},
				ScopesSupported:                            tc.wantScopes,
				ClientIDMetadataDocumentSupported:          true,
				AuthorizationResponseIssParameterSupported: true,
			}))
		})
	}
}

func TestParseScope(t *testing.T) {
	tests := []struct {
		name  string
		scope string
		want  []string
	}{
		{name: "sorts and dedupes", scope: " b a  a ", want: []string{"a", "b"}},
		{name: "single scope", scope: "control:read", want: []string{"control:read"}},
		{name: "empty", scope: "", want: []string{}},
		{name: "whitespace only", scope: "   ", want: []string{}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Check(t, is.DeepEqual(ParseScope(tc.scope), tc.want))
		})
	}
}

func TestFormatScope(t *testing.T) {
	tests := []struct {
		name   string
		scopes []string
		want   string
	}{
		{name: "joins with spaces", scopes: []string{"a", "b"}, want: "a b"},
		{name: "single scope", scopes: []string{"control:read"}, want: "control:read"},
		{name: "empty", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Check(t, is.Equal(FormatScope(tc.scopes), tc.want))
		})
	}
}

func TestSingleValued(t *testing.T) {
	form := url.Values{
		"client_id": {"https://client.example/c.json"},
		"scope":     {"a", "b"},
	}

	tests := []struct {
		name    string
		names   []string
		wantErr bool
	}{
		{name: "single value", names: []string{"client_id"}},
		{name: "absent parameter", names: []string{"state"}},
		{name: "repeated parameter", names: []string{"client_id", "scope"}, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := SingleValued(form, tc.names...)
			if !tc.wantErr {
				assert.NilError(t, err)
				return
			}

			var oauthErr *OAuthError
			assert.Assert(t, errors.As(err, &oauthErr))
			assert.Check(t, is.Equal(oauthErr.Code, ErrCodeInvalidRequest))
		})
	}
}

func TestNoStore(t *testing.T) {
	tests := []struct {
		name   string
		header http.Header
	}{
		{name: "empty headers", header: http.Header{}},
		{name: "overwrites existing cache headers", header: http.Header{httpsling.HeaderCacheControl: {"max-age=60"}, httpsling.HeaderPragma: {"cache"}}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			NoStore(tc.header)

			assert.Check(t, is.Equal(tc.header.Get(httpsling.HeaderCacheControl), cacheControlNoStore))
			assert.Check(t, is.Equal(tc.header.Get(httpsling.HeaderPragma), pragmaNoCache))
		})
	}
}

func TestParseForm(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		body        string
		wantErr     bool
		wantCode    string
	}{
		{name: "form body", contentType: httpsling.ContentTypeForm, body: "code=abc", wantCode: "abc"},
		{name: "form body with charset", contentType: httpsling.ContentTypeForm + "; charset=utf-8", body: "code=abc", wantCode: "abc"},
		{name: "json body", contentType: httpsling.ContentTypeJSON, body: `{"code":"abc"}`, wantErr: true},
		{name: "no content type", body: "code=abc", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, TokenPath, strings.NewReader(tc.body))
			req.Header.Set(httpsling.HeaderContentType, tc.contentType)

			form, oerr := ParseForm(req)
			if tc.wantErr {
				assert.Assert(t, oerr != nil)
				assert.Check(t, is.Equal(oerr.Code, ErrCodeInvalidRequest))

				return
			}

			assert.Assert(t, is.Nil(oerr))
			assert.Check(t, is.Equal(form.Get("code"), tc.wantCode))
		})
	}
}

func TestRedirectURL(t *testing.T) {
	tests := []struct {
		name        string
		redirectURI string
		params      url.Values
		want        string
		wantErr     bool
	}{
		{name: "adds params and issuer", redirectURI: "https://client.example/cb", params: url.Values{"code": {"abc"}, "state": {"xyz"}}, want: "https://client.example/cb?code=abc&iss=https%3A%2F%2Fapi.example.com&state=xyz"},
		{name: "keeps existing query", redirectURI: "https://client.example/cb?app=1", params: url.Values{"code": {"abc"}}, want: "https://client.example/cb?app=1&code=abc&iss=https%3A%2F%2Fapi.example.com"},
		{name: "skips empty params", redirectURI: "http://127.0.0.1:8080/cb", params: url.Values{"error": {ErrCodeAccessDenied}, "state": {""}}, want: "http://127.0.0.1:8080/cb?error=access_denied&iss=https%3A%2F%2Fapi.example.com"},
		{name: "unparsable redirect", redirectURI: "http://[::1", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RedirectURL(tc.redirectURI, "https://api.example.com", tc.params)
			if tc.wantErr {
				assert.Assert(t, err != nil)
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(got, tc.want))
		})
	}
}
