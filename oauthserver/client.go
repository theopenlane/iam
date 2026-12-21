package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Yiling-J/theine-go"
	"github.com/theopenlane/httpsling"
	"github.com/theopenlane/httpsling/httpclient"
	"github.com/theopenlane/logx"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
)

const (
	// MaxMetadataBytes caps how much of a metadata document is read
	MaxMetadataBytes = 64 << 10
	// metadataTimeout bounds each metadata fetch
	metadataTimeout = 5 * time.Second
	// metadataCacheTTL is how long a fetched document is used before it is fetched again
	metadataCacheTTL = 10 * time.Minute
	// defaultCacheSize bounds each metadata cache, since anyone can make the server fetch a client_id URL
	defaultCacheSize = 1024
	// metadataMaxStale is how long past its TTL a document is still served while its host is down
	metadataMaxStale = time.Hour
	// failedClientTTL is how long a client_id whose document failed to load is answered from cache
	failedClientTTL = 30 * time.Second
	// defaultFetchRate is how many metadata fetches per second each registrable domain is allowed
	defaultFetchRate = rate.Limit(1)
	// defaultFetchBurst is how many fetches to one registrable domain may run back to back
	defaultFetchBurst = 5
	// defaultGlobalFetchRate is how many metadata fetches per second are allowed across all domains
	defaultGlobalFetchRate = rate.Limit(20)
	// defaultGlobalFetchBurst is how many fetches across all domains may run back to back
	defaultGlobalFetchBurst = 50
	// limiterCacheSize bounds how many per-domain fetch limiters are kept
	limiterCacheSize = 10000
	// schemeHTTPS is the https URL scheme
	schemeHTTPS = "https"
	// schemeHTTP is the http URL scheme, only allowed for loopback hosts and local development
	schemeHTTP = "http"
	// localhostName is the loopback hostname accepted alongside loopback IP addresses
	localhostName = "localhost"
)

// Client is a resolved OAuth client
type Client struct {
	// ID is the client_id, the URL of its metadata document, whose host the consent screen must show
	ID string `json:"client_id"`
	// Name is shown to the user on the consent screen
	Name string `json:"client_name"`
	// URI is the client's home page
	URI string `json:"client_uri,omitempty"`
	// LogoURI is shown on the consent screen
	LogoURI string `json:"logo_uri,omitempty"`
	// RedirectURIs are the allowed redirect URIs
	RedirectURIs []string `json:"redirect_uris"`
	// TokenEndpointAuthMethod must be "none": only public clients are supported
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	// TokenEndpointAuthMethods lists every method the client can use, so a client preferring another one is public when it includes none
	TokenEndpointAuthMethods []string `json:"token_endpoint_auth_methods_supported,omitempty"`
}

// ClientResolver loads and caches client metadata documents and protected resource metadata
type ClientResolver struct {
	// requester sends metadata fetches through the injected dialer, without following redirects
	requester *httpsling.Requester
	// allowInsecure accepts http client IDs for local development
	allowInsecure bool
	// clients caches resolved clients by client_id
	clients *theine.Cache[string, *cachedEntry[*Client]]
	// failures caches recent load failures by client_id so repeats don't fetch again
	failures *theine.Cache[string, error]
	// resources caches each resource's scopes_supported
	resources *theine.Cache[string, *cachedEntry[[]string]]
	// group shares one fetch between concurrent requests for the same document
	group singleflight.Group
	// domainLimiters holds one fetch limiter per registrable domain, so one domain can't spend another's budget
	domainLimiters *theine.Cache[string, *rate.Limiter]
	// domainLimiterMu serializes creating a domain's limiter so concurrent fetches share one
	domainLimiterMu sync.Mutex
	// globalLimiter caps outbound metadata fetches across all domains
	globalLimiter *rate.Limiter
	// fetchRate is the per-domain fetch rate new limiters get
	fetchRate rate.Limit
	// fetchBurst is the per-domain burst new limiters get
	fetchBurst int
}

// cachedEntry is a fetched document and when it was fetched
type cachedEntry[T any] struct {
	// value is the fetched document
	value T
	// fetchedAt is when the document was fetched, used to decide when to fetch it again
	fetchedAt time.Time
}

// fresh reports whether the entry is still within its TTL
func (e *cachedEntry[T]) fresh() bool {
	return time.Since(e.fetchedAt) < metadataCacheTTL
}

// ResolverOption configures a ClientResolver
type ResolverOption func(*resolverOptions)

// resolverOptions holds the settings ResolverOptions apply
type resolverOptions struct {
	// allowInsecure accepts http client IDs
	allowInsecure bool
	// cacheSize bounds each metadata cache
	cacheSize int
	// fetchRate is the allowed metadata fetches per second for each registrable domain
	fetchRate rate.Limit
	// fetchBurst is how many fetches to one registrable domain may run back to back
	fetchBurst int
	// globalFetchRate is the allowed metadata fetches per second across all domains
	globalFetchRate rate.Limit
	// globalFetchBurst is how many fetches across all domains may run back to back
	globalFetchBurst int
}

// WithInsecureClientIDs accepts http client IDs for local development without changing which addresses the dialer reaches
func WithInsecureClientIDs() ResolverOption {
	return func(o *resolverOptions) { o.allowInsecure = true }
}

// WithCacheSize bounds each metadata cache to n entries (default 1024)
func WithCacheSize(n int) ResolverOption {
	return func(o *resolverOptions) { o.cacheSize = n }
}

// WithFetchRate limits metadata fetches to each registrable domain to r per second with bursts of burst (default 1/s, burst 5)
func WithFetchRate(r rate.Limit, burst int) ResolverOption {
	return func(o *resolverOptions) {
		o.fetchRate = r
		o.fetchBurst = burst
	}
}

// WithGlobalFetchRate limits metadata fetches across all domains to r per second with bursts of burst (default 20/s, burst 50)
func WithGlobalFetchRate(r rate.Limit, burst int) ResolverOption {
	return func(o *resolverOptions) {
		o.globalFetchRate = r
		o.globalFetchBurst = burst
	}
}

// DialContextFunc dials a network address, matching http.Transport.DialContext
type DialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// NewClientResolver returns a resolver whose metadata fetches connect through dial, which must refuse non-public addresses
func NewClientResolver(dial DialContextFunc, opts ...ResolverOption) (*ClientResolver, error) {
	if dial == nil {
		return nil, ErrDialerRequired
	}

	o := resolverOptions{
		cacheSize:        defaultCacheSize,
		fetchRate:        defaultFetchRate,
		fetchBurst:       defaultFetchBurst,
		globalFetchRate:  defaultGlobalFetchRate,
		globalFetchBurst: defaultGlobalFetchBurst,
	}
	for _, opt := range opts {
		opt(&o)
	}

	if o.cacheSize <= 0 {
		o.cacheSize = defaultCacheSize
	}

	requester, err := httpsling.New(
		httpsling.Client(dialThrough(dial), httpclient.NoRedirects(), httpclient.Timeout(metadataTimeout)),
		httpsling.Accept(httpsling.ContentTypeJSON),
	)
	if err != nil {
		return nil, err
	}

	clients, err := theine.NewBuilder[string, *cachedEntry[*Client]](int64(o.cacheSize)).Build()
	if err != nil {
		return nil, err
	}

	failures, err := theine.NewBuilder[string, error](int64(o.cacheSize)).Build()
	if err != nil {
		clients.Close()

		return nil, err
	}

	resources, err := theine.NewBuilder[string, *cachedEntry[[]string]](int64(o.cacheSize)).Build()
	if err != nil {
		clients.Close()
		failures.Close()

		return nil, err
	}

	domainLimiters, err := theine.NewBuilder[string, *rate.Limiter](limiterCacheSize).Build()
	if err != nil {
		clients.Close()
		failures.Close()
		resources.Close()

		return nil, err
	}

	return &ClientResolver{
		requester:      requester,
		allowInsecure:  o.allowInsecure,
		clients:        clients,
		failures:       failures,
		resources:      resources,
		domainLimiters: domainLimiters,
		globalLimiter:  rate.NewLimiter(o.globalFetchRate, o.globalFetchBurst),
		fetchRate:      o.fetchRate,
		fetchBurst:     o.fetchBurst,
	}, nil
}

// dialThrough connects through dial with no proxy, since a proxy would make the connection instead and skip dial's address checks
func dialThrough(dial DialContextFunc) httpclient.Option {
	return httpclient.TransportOption(func(t *http.Transport) error {
		t.Proxy = nil
		t.DialContext = dial

		return nil
	})
}

// Close stops the resolver's cache maintenance
func (r *ClientResolver) Close() {
	r.clients.Close()
	r.failures.Close()
	r.resources.Close()
	r.domainLimiters.Close()
}

// allowFetch spends one fetch from target's registrable domain budget and then from the global budget
func (r *ClientResolver) allowFetch(target string) bool {
	return r.domainLimiter(fetchDomain(target)).Allow() && r.globalLimiter.Allow()
}

// domainLimiter returns the fetch limiter for a registrable domain, creating it on first use
func (r *ClientResolver) domainLimiter(domain string) *rate.Limiter {
	r.domainLimiterMu.Lock()
	defer r.domainLimiterMu.Unlock()

	if limiter, ok := r.domainLimiters.Get(domain); ok {
		return limiter
	}

	limiter := rate.NewLimiter(r.fetchRate, r.fetchBurst)
	r.domainLimiters.Set(domain, limiter, 1)

	return limiter
}

// fetchDomain returns the registrable domain of target's host, or the host itself for IP addresses and single-label hosts
func fetchDomain(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}

	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil {
		return host
	}

	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}

	return domain
}

// Resolve returns a copy of the client for a client_id, fetching its metadata document if needed
func (r *ClientResolver) Resolve(ctx context.Context, clientID string) (*Client, error) {
	if err := r.validateClientID(clientID); err != nil {
		return nil, err
	}

	if cached, ok := r.clients.Get(clientID); ok && cached.fresh() {
		return cloneClient(cached.value), nil
	}

	if err, ok := r.failures.Get(clientID); ok {
		return nil, err
	}

	client, err := share(ctx, &r.group, clientID, func() (*Client, error) { return r.refresh(ctx, clientID) })
	if err != nil {
		return nil, err
	}

	return cloneClient(client), nil
}

// refresh fetches a document, serving a stale copy only while the client's host is down
func (r *ClientResolver) refresh(ctx context.Context, clientID string) (*Client, error) {
	cached, hasCached := r.clients.Get(clientID)
	if hasCached && cached.fresh() {
		return cached.value, nil
	}

	// only first fetches spend the budget, so draining a domain's budget can't lock out a client already known to be valid
	if !hasCached && !r.allowFetch(clientID) {
		return nil, ErrFetchRateLimited
	}

	// the fetch is shared by every waiting caller, so one caller cancelling must not fail the rest
	client, err := r.fetch(context.WithoutCancel(ctx), clientID)
	if err != nil {
		if hasCached && errors.Is(err, errMetadataUnavailable) {
			return cached.value, nil
		}

		r.clients.Delete(clientID)
		r.failures.SetWithTTL(clientID, err, 1, failedClientTTL)

		return nil, err
	}

	r.clients.SetWithTTL(clientID, &cachedEntry[*Client]{value: client, fetchedAt: time.Now()}, 1, metadataCacheTTL+metadataMaxStale)

	return client, nil
}

// share runs fetch once per key across concurrent callers, and each caller stops waiting when its own context ends
func share[T any](ctx context.Context, group *singleflight.Group, key string, fetch func() (T, error)) (T, error) {
	var zero T

	select {
	case result := <-group.DoChan(key, func() (any, error) { return fetch() }):
		if result.Err != nil {
			return zero, result.Err
		}

		return result.Val.(T), nil
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

// cloneClient returns a copy of c so callers can't change a cached client
func cloneClient(c *Client) *Client {
	clone := *c
	clone.RedirectURIs = slices.Clone(c.RedirectURIs)
	clone.TokenEndpointAuthMethods = slices.Clone(c.TokenEndpointAuthMethods)

	return &clone
}

// validateClientID checks that a client_id is an https URL with a path and no userinfo or fragment
func (r *ClientResolver) validateClientID(clientID string) error {
	u, err := url.Parse(clientID)
	if err != nil || u.Host == "" || u.Fragment != "" || u.User != nil {
		return ErrInvalidClientID
	}

	if u.Scheme != schemeHTTPS && (!r.allowInsecure || u.Scheme != schemeHTTP) {
		return ErrInvalidClientID
	}

	// the spec requires a path component so a whole origin can't be claimed as one client
	if u.Path == "" || u.Path == "/" {
		return ErrInvalidClientID
	}

	// dot segments, backslashes and empty segments could make one document claim another path's client ID on hosts that normalize paths
	if strings.Contains(u.Path, `\`) || strings.Contains(u.Path, "//") || slices.ContainsFunc(strings.Split(u.Path, "/"), isDotSegment) {
		return ErrInvalidClientID
	}

	return nil
}

// isDotSegment reports whether a path segment is "." or "..", ignoring any path parameters some servers strip
func isDotSegment(segment string) bool {
	name, _, _ := strings.Cut(segment, ";")

	return name == "." || name == ".."
}

// fetch loads and validates the metadata document served at clientID
func (r *ClientResolver) fetch(ctx context.Context, clientID string) (*Client, error) {
	var c Client
	if err := r.getJSON(ctx, clientID, &c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClientMetadata, err)
	}

	// the document must describe itself, otherwise any URL could impersonate any client
	if c.ID != clientID {
		return nil, fmt.Errorf("%w: client_id in document does not match its URL", ErrClientMetadata)
	}

	if strings.TrimSpace(c.Name) == "" || len(c.RedirectURIs) == 0 {
		return nil, fmt.Errorf("%w: client_name and redirect_uris are required", ErrClientMetadata)
	}

	if !c.supportsPublicAuth() {
		return nil, fmt.Errorf("%w: only public clients (token_endpoint_auth_method=none) are supported", ErrClientMetadata)
	}

	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrClientMetadata, err)
	}

	return &c, nil
}

// supportsPublicAuth reports whether the client can use token_endpoint_auth_method none, as its preference or in its supported list
func (c *Client) supportsPublicAuth() bool {
	if c.TokenEndpointAuthMethod == "" || c.TokenEndpointAuthMethod == AuthMethodNone {
		return true
	}

	return slices.Contains(c.TokenEndpointAuthMethods, AuthMethodNone)
}

// getJSON fetches target and decodes at most MaxMetadataBytes of its JSON body into into
func (r *ClientResolver) getJSON(ctx context.Context, target string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()

	// errors carry fixed text only, since the URL and dialer error can reveal internal addresses to the caller
	resp, err := r.requester.SendWithContext(ctx, httpsling.Get(), httpsling.URL(target))
	if err != nil {
		logx.FromContext(ctx).Debug().Err(err).Str("url", target).Msg("metadata fetch failed")

		return errMetadataUnavailable
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logx.FromContext(ctx).Debug().Int("status", resp.StatusCode).Str("url", target).Msg("metadata fetch returned an unexpected status")

		if transientStatus(resp.StatusCode) {
			return fmt.Errorf("%w: %w", errMetadataUnavailable, errUnexpectedStatus)
		}

		return errUnexpectedStatus
	}

	// httpsling's Receive reads the whole body, so decode here to keep the size cap on attacker-hosted documents
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxMetadataBytes)).Decode(into); err != nil {
		logx.FromContext(ctx).Debug().Err(err).Str("url", target).Msg("metadata document is not valid json")

		return errMalformedDocument
	}

	return nil
}

// transientStatus reports responses that suggest the host is briefly unavailable rather than the document being gone
func transientStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
}

// maxClientNameLength is the longest client_name shown on the consent screen
const maxClientNameLength = 100

// validate constrains the attacker-controlled fields a metadata document shows to users or redirects to
func (c *Client) validate() error {
	c.Name = strings.TrimSpace(c.Name)
	if utf8.RuneCountInString(c.Name) > maxClientNameLength || strings.ContainsFunc(c.Name, isHiddenRune) || c.Name == "" {
		return errInvalidClientName
	}

	for _, uri := range c.RedirectURIs {
		if !validRedirectScheme(uri) {
			return errInvalidRedirectScheme
		}
	}

	// client_uri is shown as who is asking, so it must be the same site as client_id
	if c.URI != "" && !sameHost(c.URI, c.ID) {
		return errInvalidClientURI
	}

	if c.LogoURI != "" && !isHTTPS(c.LogoURI) {
		return errInvalidLogoURI
	}

	return nil
}

// validRedirectScheme allows https, loopback http and reverse-domain private-use schemes (RFC 8252), never a scheme a browser could execute
func validRedirectScheme(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" {
		return false
	}

	switch strings.ToLower(u.Scheme) {
	case schemeHTTPS:
		return u.Host != ""
	case schemeHTTP:
		return isHTTPLoopback(u)
	case "", "javascript", "data", "vbscript", "file", "blob", "about", "ftp", "ws", "wss":
		return false
	default:
		// private-use schemes must be reverse-domain, e.g. com.example.app:/callback
		return strings.Contains(u.Scheme, ".")
	}
}

// isHTTPS reports whether raw is an https URL with a host
func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)

	return err == nil && u.Scheme == schemeHTTPS && u.Host != ""
}

// IsSecureURL reports whether raw is an https URL with a host or an http loopback URL
func IsSecureURL(raw string) bool {
	u, err := url.Parse(raw)

	return isHTTPS(raw) || (err == nil && isHTTPLoopback(u))
}

// sameHost reports whether a and b share a scheme and host
func sameHost(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)

	return errA == nil && errB == nil && ua.Scheme == ub.Scheme &&
		ua.Scheme != "" && strings.EqualFold(ua.Host, ub.Host)
}

// isHiddenRune reports control and invisible formatting characters that can disguise a client name
func isHiddenRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
}

// ValidRedirect reports whether a redirect URI is safe to send a browser to
func ValidRedirect(raw string) bool {
	return validRedirectScheme(raw)
}

// ValidateRedirectURI checks redirectURI against the registered list, and errors may only be redirected to a URI it accepts
func (c *Client) ValidateRedirectURI(redirectURI string) error {
	if slices.Contains(c.RedirectURIs, redirectURI) {
		return nil
	}

	// the port-agnostic loopback match never accepts userinfo or a fragment
	req, err := url.Parse(redirectURI)
	if err != nil || req.User != nil || strings.Contains(redirectURI, "#") || !isHTTPLoopback(req) {
		return ErrInvalidRedirectURI
	}

	for _, registered := range c.RedirectURIs {
		reg, err := url.Parse(registered)
		if err != nil || !isHTTPLoopback(reg) {
			continue
		}

		if reg.Scheme == req.Scheme && reg.Hostname() == req.Hostname() &&
			reg.Path == req.Path && reg.RawQuery == req.RawQuery {
			return nil
		}
	}

	return ErrInvalidRedirectURI
}

// isHTTPLoopback reports whether u is a plain http URL to a loopback host, the RFC 8252 §7.3 native app redirect
func isHTTPLoopback(u *url.URL) bool {
	return u.Scheme == schemeHTTP && IsLoopbackHost(u.Hostname())
}

// IsLoopbackHost reports whether host is localhost or a loopback IP address
func IsLoopbackHost(host string) bool {
	ip := net.ParseIP(host)

	return host == localhostName || (ip != nil && ip.IsLoopback())
}
