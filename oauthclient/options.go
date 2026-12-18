package oauthclient

import (
	"context"
	"io"
	"net/http"
	"time"
)

// Option changes how a Client signs in
type Option func(*Client)

// WithListenAddr sets the host and port the callback server listens on, its port is also used in the client ID and redirect URI
func WithListenAddr(addr string) Option {
	return func(c *Client) {
		c.listenAddr = addr
	}
}

// WithCallbackTimeout sets how long Authorize waits for the browser to come back
func WithCallbackTimeout(d time.Duration) Option {
	return func(c *Client) {
		c.callbackTimeout = d
	}
}

// WithBrowser sets how the consent URL is opened, the default uses the platform's URL handler
func WithBrowser(open func(ctx context.Context, u string) error) Option {
	return func(c *Client) {
		c.openBrowser = open
	}
}

// WithOutput sets where the consent URL and progress are printed, the default is stdout
func WithOutput(w io.Writer) Option {
	return func(c *Client) {
		c.out = w
	}
}

// WithHTTPClient sets the client used for the metadata and token requests
func WithHTTPClient(h *http.Client) Option {
	return func(c *Client) {
		c.http = h
	}
}
