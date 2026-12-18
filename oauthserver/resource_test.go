package oauthserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func serveResourceMetadata(w http.ResponseWriter, r *http.Request, base string) {
	if r.URL.Path != protectedResourceMetadataPath+"/mcp" {
		http.NotFound(w, r)
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":         base + "/mcp",
		"scopes_supported": []string{"app:read", "control:write"},
	})
}

func TestResourceAllowed(t *testing.T) {
	allowed := []string{"https://mcp.example.com/mcp", "https://api.example.com"}

	tests := []struct {
		name     string
		resource string
		want     bool
	}{
		{name: "allowed resource", resource: "https://mcp.example.com/mcp", want: true},
		{name: "allowed origin", resource: "https://api.example.com", want: true},
		{name: "empty", resource: ""},
		{name: "trailing slash", resource: "https://mcp.example.com/mcp/"},
		{name: "allowed host with another path", resource: "https://mcp.example.com"},
		{name: "sibling host", resource: "https://other.example.com"},
		{name: "unrelated host", resource: "https://evil.test/mcp"},
		{name: "http version of an allowed resource", resource: "http://mcp.example.com/mcp"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Check(t, is.Equal(ResourceAllowed(allowed, tc.resource), tc.want))
		})
	}
}

func TestResolveResource(t *testing.T) {
	single := []string{"https://mcp.example.com/mcp"}
	both := []string{"https://mcp.example.com/mcp", "https://api.example.com"}

	tests := []struct {
		name      string
		allowed   []string
		requested []string
		want      string
		wantErr   error
	}{
		{name: "defaults to the only allowed resource", allowed: single, want: "https://mcp.example.com/mcp"},
		{name: "requested resource is allowed", allowed: both, requested: []string{"https://api.example.com"}, want: "https://api.example.com"},
		{name: "none requested with several allowed", allowed: both, wantErr: ErrInvalidTarget},
		{name: "several requested", allowed: both, requested: []string{"https://api.example.com", "https://mcp.example.com/mcp"}, wantErr: ErrInvalidTarget},
		{name: "requested resource is not allowed", allowed: single, requested: []string{"https://evil.test/mcp"}, wantErr: ErrInvalidTarget},
		{name: "nothing allowed", wantErr: ErrInvalidTarget},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveResource(tc.allowed, tc.requested)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(got, tc.want))
		})
	}
}

func TestResourceMetadataURL(t *testing.T) {
	tests := []struct {
		name     string
		resource string
		want     string
		wantErr  error
	}{
		{name: "resource with a path", resource: "https://mcp.example.com/mcp", want: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"},
		{name: "trailing slash", resource: "https://mcp.example.com/mcp/", want: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"},
		{name: "origin only", resource: "https://mcp.example.com", want: "https://mcp.example.com/.well-known/oauth-protected-resource"},
		{name: "query and fragment dropped", resource: "https://mcp.example.com/mcp?x=1#y", want: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"},
		{name: "relative", resource: "/relative", wantErr: ErrResourceMetadata},
		{name: "not a url", resource: "not a url", wantErr: ErrResourceMetadata},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResourceMetadataURL(tc.resource)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(got, tc.want))
		})
	}
}

func TestResourceScopes(t *testing.T) {
	tests := []struct {
		name     string
		resource string
		path     string
		handler  func(w http.ResponseWriter, r *http.Request, base string)
		want     []string
		wantErr  error
	}{
		{name: "scopes from metadata", path: "/mcp", handler: serveResourceMetadata, want: []string{"app:read", "control:write"}},
		{name: "metadata missing", path: "/other", handler: serveResourceMetadata, wantErr: ErrResourceMetadata},
		{
			name: "metadata names another resource",
			path: "/mcp",
			handler: func(w http.ResponseWriter, _ *http.Request, _ string) {
				_ = json.NewEncoder(w).Encode(map[string]any{"resource": "https://evil.test/mcp", "scopes_supported": []string{"app:read"}})
			},
			wantErr: ErrResourceMetadata,
		},
		{
			name: "server error",
			path: "/mcp",
			handler: func(w http.ResponseWriter, _ *http.Request, _ string) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			wantErr: ErrResourceMetadata,
		},
		{name: "not a url", resource: "not a url", handler: serveResourceMetadata, wantErr: ErrResourceMetadata},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newDocServer(t, tc.handler)

			resource := tc.resource
			if resource == "" {
				resource = srv.URL + tc.path
			}

			r, err := NewClientResolver(testDial)
			assert.NilError(t, err)
			t.Cleanup(r.Close)

			got, err := r.ResourceScopes(context.Background(), resource)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.DeepEqual(got, tc.want))
		})
	}

	t.Run("caches scopes", func(t *testing.T) {
		var fetches atomic.Int32

		srv := newDocServer(t, func(w http.ResponseWriter, r *http.Request, base string) {
			fetches.Add(1)
			serveResourceMetadata(w, r, base)
		})

		r, err := NewClientResolver(testDial)
		assert.NilError(t, err)
		t.Cleanup(r.Close)

		_, err = r.ResourceScopes(context.Background(), srv.URL+"/mcp")
		assert.NilError(t, err)

		r.resources.Wait()

		for range 2 {
			_, err := r.ResourceScopes(context.Background(), srv.URL+"/mcp")
			assert.NilError(t, err)
		}

		assert.Check(t, is.Equal(fetches.Load(), int32(1)))
	})

	t.Run("uses the injected dialer", func(t *testing.T) {
		var calls atomic.Int32

		r, err := NewClientResolver(refusingDialer(&calls))
		assert.NilError(t, err)
		t.Cleanup(r.Close)

		_, err = r.ResourceScopes(context.Background(), "http://127.0.0.1:1/mcp")
		assert.Check(t, is.ErrorIs(err, ErrResourceMetadata))
		assert.Check(t, !errors.Is(err, errRefusedByDialer))
		assert.Check(t, calls.Load() > 0)
	})

	t.Run("is not rate limited", func(t *testing.T) {
		srv := newDocServer(t, serveResourceMetadata)

		r, err := NewClientResolver(testDial, WithFetchRate(0, 1), WithGlobalFetchRate(0, 1))
		assert.NilError(t, err)
		t.Cleanup(r.Close)

		assert.Assert(t, r.allowFetch(srv.URL+"/client.json"))

		scopes, err := r.ResourceScopes(context.Background(), srv.URL+"/mcp")
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual(scopes, []string{"app:read", "control:write"}))
	})

	t.Run("serves stale scopes while the host is down", func(t *testing.T) {
		var down atomic.Bool

		srv := newDocServer(t, func(w http.ResponseWriter, r *http.Request, base string) {
			if down.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}

			serveResourceMetadata(w, r, base)
		})

		resource := srv.URL + "/mcp"

		r, err := NewClientResolver(testDial)
		assert.NilError(t, err)
		t.Cleanup(r.Close)

		_, err = r.ResourceScopes(context.Background(), resource)
		assert.NilError(t, err)

		expireEntry(t, r.resources, resource)
		down.Store(true)

		scopes, err := r.ResourceScopes(context.Background(), resource)
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual(scopes, []string{"app:read", "control:write"}))
	})

	t.Run("returns a copy of the cached scopes", func(t *testing.T) {
		srv := newDocServer(t, serveResourceMetadata)
		resource := srv.URL + "/mcp"

		r, err := NewClientResolver(testDial)
		assert.NilError(t, err)
		t.Cleanup(r.Close)

		first, err := r.ResourceScopes(context.Background(), resource)
		assert.NilError(t, err)

		first[0] = "admin:write"

		second, err := r.ResourceScopes(context.Background(), resource)
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual(second, []string{"app:read", "control:write"}))
	})
}
