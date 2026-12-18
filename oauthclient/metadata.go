package oauthclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/theopenlane/httpsling"

	"github.com/theopenlane/iam/oauthserver"
)

// maxRedirects is how many redirects a metadata or token request follows
const maxRedirects = 10

// metadata reads the RFC 8414 metadata document of issuer and checks it names issuer and only secure endpoints
func (c *Client) metadata(ctx context.Context, issuer string) (oauthserver.Metadata, error) {
	if !oauthserver.IsSecureURL(issuer) {
		return oauthserver.Metadata{}, fmt.Errorf("%w: %q", ErrInsecureURL, issuer)
	}

	// httpsling's Receive reads the whole body, so decode here to keep the size cap
	resp, err := c.requester.SendWithContext(ctx, httpsling.Get(), httpsling.URL(issuer+oauthserver.MetadataPath))
	if err != nil {
		return oauthserver.Metadata{}, fmt.Errorf("%w: %w", ErrMetadata, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return oauthserver.Metadata{}, fmt.Errorf("%w: %d", ErrMetadata, resp.StatusCode)
	}

	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get(httpsling.HeaderContentType)); mediaType != httpsling.ContentTypeJSON {
		return oauthserver.Metadata{}, fmt.Errorf("%w: content type %q", ErrMetadata, mediaType)
	}

	var meta oauthserver.Metadata
	if err := json.NewDecoder(io.LimitReader(resp.Body, oauthserver.MaxMetadataBytes)).Decode(&meta); err != nil {
		return oauthserver.Metadata{}, fmt.Errorf("%w: %w", ErrMetadata, err)
	}

	if strings.TrimRight(meta.Issuer, "/") != issuer {
		return oauthserver.Metadata{}, fmt.Errorf("%w: %q", ErrIssuerMismatch, meta.Issuer)
	}

	for _, endpoint := range []string{meta.AuthorizationEndpoint, meta.TokenEndpoint} {
		if !oauthserver.IsSecureURL(endpoint) {
			return oauthserver.Metadata{}, fmt.Errorf("%w: %q", ErrInsecureURL, endpoint)
		}
	}

	return meta, nil
}

// secureRedirect follows a redirect only to https or http loopback, so a request is never downgraded
func secureRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return http.ErrUseLastResponse
	}

	if !oauthserver.IsSecureURL(req.URL.String()) {
		return fmt.Errorf("%w: redirect to %q", ErrInsecureURL, req.URL.Redacted())
	}

	return nil
}
