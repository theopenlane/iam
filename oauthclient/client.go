package oauthclient

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/theopenlane/httpsling"
	"github.com/theopenlane/httpsling/httpclient"
	"golang.org/x/oauth2"

	"github.com/theopenlane/iam/oauthserver"
)

const (
	// defaultListenAddr is where the callback server listens unless WithListenAddr changes it
	defaultListenAddr = "127.0.0.1:9876"
	// clientPath is the path the client metadata document is served at
	clientPath = "/oauth/client.json"
	// callbackPath is the path the authorization server redirects back to
	callbackPath = "/callback"

	// defaultCallbackTimeout is how long Authorize waits for the browser unless WithCallbackTimeout changes it
	defaultCallbackTimeout = 10 * time.Minute
	// requestTimeout caps each metadata and token request
	requestTimeout = 30 * time.Second
	// readHeaderTimeout caps how long the callback server waits for request headers
	readHeaderTimeout = 10 * time.Second
)

// Tokens is the token endpoint's answer
type Tokens struct {
	oauthserver.TokenResponse
	// Error is the OAuth error code when the request failed
	Error string `json:"error"`
}

// Client signs in against one authorization server for one resource
type Client struct {
	// Name is the client name shown on the consent screen
	Name string
	// Resource is the resource URL the token is issued for
	Resource string
	// Meta is the authorization server's metadata
	Meta oauthserver.Metadata
	// ClientID is the URL of this client's metadata document
	ClientID string
	// RedirectURI is where the authorization server sends the code
	RedirectURI string
	// Verifier is the PKCE code verifier for this sign-in
	Verifier string

	baseURL         string
	listenAddr      string
	callbackTimeout time.Duration
	openBrowser     func(ctx context.Context, u string) error
	out             io.Writer
	http            *http.Client
	requester       *httpsling.Requester
}

// New reads the authorization server metadata of the issuer at api
func New(ctx context.Context, api, resource, name string, opts ...Option) (*Client, error) {
	c := &Client{
		Name:            name,
		Resource:        resource,
		Verifier:        oauth2.GenerateVerifier(),
		listenAddr:      defaultListenAddr,
		callbackTimeout: defaultCallbackTimeout,
		openBrowser:     openBrowser,
		out:             os.Stdout,
	}

	for _, opt := range opts {
		opt(c)
	}

	host, port, err := net.SplitHostPort(c.listenAddr)
	if err != nil || port == "0" || !oauthserver.IsLoopbackHost(host) {
		return nil, fmt.Errorf("%w: %q", ErrListenAddr, c.listenAddr)
	}

	if c.http == nil {
		if c.http, err = httpclient.New(httpclient.Timeout(requestTimeout)); err != nil {
			return nil, err
		}
	}

	// a copy, so a caller's client keeps its own redirect policy
	httpClient := *c.http
	httpClient.CheckRedirect = secureRedirect

	c.requester, err = httpsling.New(httpsling.WithHTTPClient(&httpClient))
	if err != nil {
		return nil, err
	}

	c.baseURL = "http://localhost:" + port
	c.ClientID = c.baseURL + clientPath
	c.RedirectURI = c.baseURL + callbackPath

	c.Meta, err = c.metadata(ctx, strings.TrimRight(api, "/"))
	if err != nil {
		return nil, err
	}

	return c, nil
}

// SignIn signs in through the browser as a new client named name and returns tokens for resource with scopes
func SignIn(ctx context.Context, api, resource, name string, scopes []string, opts ...Option) (Tokens, error) {
	login, err := New(ctx, api, resource, name, opts...)
	if err != nil {
		return Tokens{}, err
	}

	return login.Login(ctx, scopes)
}

// Login opens the consent flow in the browser and exchanges the code it returns for tokens
func (c *Client) Login(ctx context.Context, scopes []string) (Tokens, error) {
	code, err := c.Authorize(ctx, scopes)
	if err != nil {
		return Tokens{}, err
	}

	status, tokens, err := c.PostForm(ctx, c.CodeExchange(code))
	if err != nil {
		return Tokens{}, err
	}

	if status != http.StatusOK || tokens.AccessToken == "" {
		return Tokens{}, fmt.Errorf("%w: %d %s", ErrTokenExchange, status, tokens.Error)
	}

	return tokens, nil
}

// Authorize opens the consent flow in the browser and returns the authorization code once state and iss check out
func (c *Client) Authorize(ctx context.Context, scopes []string) (string, error) {
	metadata, err := json.Marshal(oauthserver.Client{
		ID:                      c.ClientID,
		Name:                    c.Name,
		URI:                     c.baseURL,
		RedirectURIs:            []string{c.RedirectURI},
		TokenEndpointAuthMethod: oauthserver.AuthMethodNone,
	})
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, c.callbackTimeout)
	defer cancel()

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", c.listenAddr)
	if err != nil {
		return "", err
	}

	cb := &callbackServer{metadata: metadata, result: make(chan url.Values, 1)}
	srv := &http.Server{Handler: cb, ReadHeaderTimeout: readHeaderTimeout}

	go serve(srv, ln)

	defer srv.Close()

	state := rand.Text()
	authURL := c.authorizeURL(scopes, state)

	fmt.Fprintf(c.out, "opening the consent flow in your browser:\n    %s\n", authURL)

	if err := c.openBrowser(ctx, authURL); err != nil {
		fmt.Fprintf(c.out, "    couldn't open a browser (%v), open the URL yourself\n", err)
	}

	var result url.Values

	select {
	case result = <-cb.result:
	case <-ctx.Done():
		return "", ErrCallbackTimeout
	}

	if err := c.checkCallback(result, state); err != nil {
		return "", err
	}

	return result.Get(oauthserver.ParamCode), nil
}

// CodeExchange is the token request form that trades code for tokens
func (c *Client) CodeExchange(code string) url.Values {
	return url.Values{
		oauthserver.ParamGrantType:    {oauthserver.GrantTypeAuthorizationCode},
		oauthserver.ParamCode:         {code},
		oauthserver.ParamRedirectURI:  {c.RedirectURI},
		oauthserver.ParamClientID:     {c.ClientID},
		oauthserver.ParamCodeVerifier: {c.Verifier},
		oauthserver.ParamResource:     {c.Resource},
	}
}

// PostForm sends fields to the token endpoint and returns the status and the decoded answer
func (c *Client) PostForm(ctx context.Context, fields url.Values) (int, Tokens, error) {
	resp, err := c.requester.SendWithContext(ctx, httpsling.Post(), httpsling.URL(c.Meta.TokenEndpoint), httpsling.Form(), httpsling.Body(fields))
	if err != nil {
		return 0, Tokens{}, err
	}
	defer resp.Body.Close()

	var tokens Tokens
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil && !errors.Is(err, io.EOF) {
		return resp.StatusCode, Tokens{}, err
	}

	return resp.StatusCode, tokens, nil
}

func (c *Client) authorizeURL(scopes []string, state string) string {
	cfg := oauth2.Config{
		ClientID:    c.ClientID,
		RedirectURL: c.RedirectURI,
		Endpoint:    oauth2.Endpoint{AuthURL: c.Meta.AuthorizationEndpoint},
		Scopes:      scopes,
	}

	return cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(c.Verifier), oauth2.SetAuthURLParam(oauthserver.ParamResource, c.Resource))
}
