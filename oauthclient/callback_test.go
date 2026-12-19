package oauthclient

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/oauthserver"
)

func TestCheckCallback(t *testing.T) {
	c := &Client{Meta: oauthserver.Metadata{Issuer: "https://issuer.example"}}

	cases := []struct {
		name   string
		result url.Values
		want   error
	}{
		{name: "ok", result: url.Values{oauthserver.ParamState: {"s1"}, oauthserver.ParamIssuer: {"https://issuer.example"}, oauthserver.ParamCode: {"c"}}},
		{name: "error", result: url.Values{oauthserver.ParamError: {oauthserver.ErrCodeAccessDenied}, oauthserver.ParamState: {"s1"}}, want: ErrAuthorization},
		{name: "state mismatch", result: url.Values{oauthserver.ParamState: {"other"}, oauthserver.ParamIssuer: {"https://issuer.example"}}, want: ErrStateMismatch},
		{name: "missing state", result: url.Values{oauthserver.ParamIssuer: {"https://issuer.example"}}, want: ErrStateMismatch},
		{name: "issuer mismatch", result: url.Values{oauthserver.ParamState: {"s1"}, oauthserver.ParamIssuer: {"https://evil.example"}}, want: ErrIssuerMismatch},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := c.checkCallback(tc.result, "s1")
			if tc.want == nil {
				assert.NilError(t, err)

				return
			}

			assert.Check(t, is.ErrorIs(err, tc.want))
		})
	}
}

func TestCallbackServer(t *testing.T) {
	cb := &callbackServer{metadata: []byte(`{"client_id":"x"}`), result: make(chan url.Values, 1)}

	rec := httptest.NewRecorder()
	cb.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, clientPath, nil))
	assert.Check(t, is.Equal(rec.Code, http.StatusOK))
	assert.Check(t, is.Equal(rec.Body.String(), `{"client_id":"x"}`))

	rec = httptest.NewRecorder()
	query := url.Values{oauthserver.ParamCode: {"c1"}, oauthserver.ParamState: {"s1"}}
	cb.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, callbackPath+"?"+query.Encode(), nil))
	assert.Check(t, is.Equal(rec.Code, http.StatusOK))
	assert.Check(t, is.Equal((<-cb.result).Get(oauthserver.ParamCode), "c1"))

	rec = httptest.NewRecorder()
	cb.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/other", nil))
	assert.Check(t, is.Equal(rec.Code, http.StatusNotFound))
}
