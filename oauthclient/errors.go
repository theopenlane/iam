package oauthclient

import "errors"

var (
	// ErrCallbackTimeout is returned when the browser never comes back to the callback
	ErrCallbackTimeout = errors.New("timed out waiting for the callback")
	// ErrAuthorization is returned when the authorization server redirects back with an error
	ErrAuthorization = errors.New("authorization failed")
	// ErrStateMismatch is returned when the callback's state is not the one sent
	ErrStateMismatch = errors.New("state mismatch")
	// ErrIssuerMismatch is returned when the callback's or metadata's issuer is not the authorization server's
	ErrIssuerMismatch = errors.New("iss mismatch")
	// ErrTokenExchange is returned when the code can't be exchanged for tokens
	ErrTokenExchange = errors.New("token exchange failed")
	// ErrMetadata is returned when the authorization server metadata can't be read
	ErrMetadata = errors.New("authorization server metadata request failed")
	// ErrInsecureURL is returned when a URL the client sends codes or secrets to is not https or http loopback
	ErrInsecureURL = errors.New("url must be https or http on a loopback host")
	// ErrListenAddr is returned when the callback address is not a loopback host with a fixed port
	ErrListenAddr = errors.New("listen address must be a loopback host with a non-zero port")
)
