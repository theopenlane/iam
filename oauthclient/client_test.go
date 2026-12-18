package oauthclient

import (
	"net/url"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/oauthserver"
)

func TestNew(t *testing.T) {
	t.Parallel()

	srv := metadataServer(t, metadataHandler{})

	c, err := New(t.Context(), srv.URL+"/", "https://mcp.example/mcp", "test client", WithListenAddr("127.0.0.1:4321"))
	assert.NilError(t, err)

	assert.Check(t, is.Equal(c.Meta.Issuer, srv.URL))
	assert.Check(t, is.Equal(c.ClientID, "http://localhost:4321"+clientPath))
	assert.Check(t, is.Equal(c.RedirectURI, "http://localhost:4321"+callbackPath))
	assert.Check(t, c.Verifier != "")
}

func TestNewBadListenAddr(t *testing.T) {
	t.Parallel()

	for _, addr := range []string{"no-port", "127.0.0.1:0", "0.0.0.0:9876", "192.168.1.10:9876"} {
		t.Run(addr, func(t *testing.T) {
			t.Parallel()

			_, err := New(t.Context(), "https://unused.example", "https://mcp.example/mcp", "test client", WithListenAddr(addr))
			assert.Check(t, is.ErrorIs(err, ErrListenAddr))
		})
	}
}

func TestCodeExchange(t *testing.T) {
	t.Parallel()

	c := &Client{ClientID: "cid", RedirectURI: "http://localhost:1/callback", Verifier: "v", Resource: "https://mcp.example/mcp"}

	form := c.CodeExchange("c1")
	assert.Check(t, is.DeepEqual(form, url.Values{
		oauthserver.ParamGrantType:    {oauthserver.GrantTypeAuthorizationCode},
		oauthserver.ParamCode:         {"c1"},
		oauthserver.ParamRedirectURI:  {"http://localhost:1/callback"},
		oauthserver.ParamClientID:     {"cid"},
		oauthserver.ParamCodeVerifier: {"v"},
		oauthserver.ParamResource:     {"https://mcp.example/mcp"},
	}))
}
