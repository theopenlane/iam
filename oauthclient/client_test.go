package oauthclient

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/theopenlane/iam/oauthserver"
)

func TestNew(t *testing.T) {
	srv := metadataServer(t, metadataHandler{})

	c, err := New(t.Context(), srv.URL+"/", "https://mcp.example/mcp", "test client", WithListenAddr("127.0.0.1:4321"))
	require.NoError(t, err)

	assert.Equal(t, srv.URL, c.Meta.Issuer)
	assert.Equal(t, "http://localhost:4321"+clientPath, c.ClientID)
	assert.Equal(t, "http://localhost:4321"+callbackPath, c.RedirectURI)
	assert.NotEmpty(t, c.Verifier)
}

func TestNewBadListenAddr(t *testing.T) {
	for _, addr := range []string{"no-port", "127.0.0.1:0", "0.0.0.0:9876", "192.168.1.10:9876"} {
		t.Run(addr, func(t *testing.T) {
			_, err := New(t.Context(), "https://unused.example", "https://mcp.example/mcp", "test client", WithListenAddr(addr))
			assert.ErrorIs(t, err, ErrListenAddr)
		})
	}
}

func TestCodeExchange(t *testing.T) {
	c := &Client{ClientID: "cid", RedirectURI: "http://localhost:1/callback", Verifier: "v", Resource: "https://mcp.example/mcp"}

	form := c.CodeExchange("c1")
	assert.Equal(t, oauthserver.GrantTypeAuthorizationCode, form.Get(oauthserver.ParamGrantType))
	assert.Equal(t, "c1", form.Get(oauthserver.ParamCode))
	assert.Equal(t, "v", form.Get(oauthserver.ParamCodeVerifier))
	assert.Equal(t, "https://mcp.example/mcp", form.Get(oauthserver.ParamResource))
}
