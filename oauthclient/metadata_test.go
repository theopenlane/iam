package oauthclient

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/theopenlane/httpsling"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/oauthserver"
)

type metadataHandler struct {
	issuer           string
	status           int
	contentType      string
	exchangeEndpoint string
	trailingSlash    bool
}

func (h metadataHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != oauthserver.MetadataPath {
		http.NotFound(w, r)

		return
	}

	meta := oauthserver.NewMetadata("http://"+r.Host, nil)
	if h.issuer != "" {
		meta.Issuer = h.issuer
	}

	if h.trailingSlash {
		meta.Issuer += "/"
	}

	if h.exchangeEndpoint != "" {
		meta.TokenEndpoint = h.exchangeEndpoint
	}

	contentType := httpsling.ContentTypeJSONUTF8
	if h.contentType != "" {
		contentType = h.contentType
	}

	status := http.StatusOK
	if h.status != 0 {
		status = h.status
	}

	w.Header().Set(httpsling.HeaderContentType, contentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(meta)
}

func metadataServer(t *testing.T, h metadataHandler) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	return srv
}

func TestNewIssuerTrailingSlash(t *testing.T) {
	srv := metadataServer(t, metadataHandler{trailingSlash: true})

	_, err := New(t.Context(), srv.URL, "https://mcp.example/mcp", "test client")
	assert.NilError(t, err)
}

func TestNewMetadataErrors(t *testing.T) {
	cases := []struct {
		name    string
		handler metadataHandler
		want    error
	}{
		{name: "issuer mismatch", handler: metadataHandler{issuer: "https://evil.example"}, want: ErrIssuerMismatch},
		{name: "server error", handler: metadataHandler{status: http.StatusInternalServerError}, want: ErrMetadata},
		{name: "not json", handler: metadataHandler{contentType: httpsling.ContentTypeText}, want: ErrMetadata},
		{name: "insecure token endpoint", handler: metadataHandler{exchangeEndpoint: "http://evil.example/exchange"}, want: ErrInsecureURL},
		{name: "script token endpoint", handler: metadataHandler{exchangeEndpoint: "javascript:alert(1)"}, want: ErrInsecureURL},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := metadataServer(t, tc.handler)

			_, err := New(t.Context(), srv.URL, "https://mcp.example/mcp", "test client")
			assert.Check(t, is.ErrorIs(err, tc.want))
		})
	}
}

func TestNewInsecureIssuer(t *testing.T) {
	_, err := New(t.Context(), "http://openlane.example", "https://mcp.example/mcp", "test client")
	assert.Check(t, is.ErrorIs(err, ErrInsecureURL))
}

func TestSecureRedirect(t *testing.T) {
	cases := []struct {
		name   string
		target string
		via    int
		want   error
	}{
		{name: "https", target: "https://issuer.example/next"},
		{name: "loopback http", target: "http://127.0.0.1:8080/next"},
		{name: "downgrade", target: "http://issuer.example/next", want: ErrInsecureURL},
		{name: "too many", target: "https://issuer.example/next", via: maxRedirects, want: http.ErrUseLastResponse},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil)

			err := secureRedirect(req, make([]*http.Request, tc.via))
			if tc.want == nil {
				assert.NilError(t, err)

				return
			}

			assert.Check(t, is.ErrorIs(err, tc.want))
		})
	}
}
