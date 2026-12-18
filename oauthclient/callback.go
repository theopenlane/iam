package oauthclient

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"

	"github.com/theopenlane/httpsling"

	"github.com/theopenlane/iam/oauthserver"
)

// callbackServer serves the client metadata document and receives the authorization redirect
type callbackServer struct {
	metadata []byte
	result   chan url.Values
}

// ServeHTTP serves the metadata document, and hands the first callback's query to result
func (c *callbackServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case clientPath:
		w.Header().Set(httpsling.HeaderContentType, httpsling.ContentTypeJSON)
		_, _ = w.Write(c.metadata)
	case callbackPath:
		_, _ = w.Write([]byte("Done, you can close this tab and return to the terminal."))

		select {
		case c.result <- r.URL.Query():
		default:
		}
	default:
		http.NotFound(w, r)
	}
}

func serve(srv *http.Server, ln net.Listener) {
	_ = srv.Serve(ln)
}

func (c *Client) checkCallback(result url.Values, state string) error {
	switch {
	case result.Has(oauthserver.ParamError):
		return fmt.Errorf("%w: %s", ErrAuthorization, result.Encode())
	case result.Get(oauthserver.ParamState) != state:
		return ErrStateMismatch
	case result.Get(oauthserver.ParamIssuer) != c.Meta.Issuer:
		return fmt.Errorf("%w: %q", ErrIssuerMismatch, result.Get(oauthserver.ParamIssuer))
	}

	return nil
}

const (
	// darwinOpen is the macOS URL handler, by absolute path so PATH can't swap it
	darwinOpen = "/usr/bin/open"
	// windowsRundll is the Windows URL handler host, by absolute path so PATH can't swap it
	windowsRundll = `C:\Windows\System32\rundll32.exe`
	// xdgOpen is the freedesktop URL handler, by absolute path so PATH can't swap it
	xdgOpen = "/usr/bin/xdg-open"
)

// openBrowser opens u with the platform's URL handler, and WithBrowser covers systems where it lives elsewhere
func openBrowser(ctx context.Context, u string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.CommandContext(ctx, darwinOpen, u).Start()
	case "windows":
		return exec.CommandContext(ctx, windowsRundll, "url.dll,FileProtocolHandler", u).Start()
	}

	return exec.CommandContext(ctx, xdgOpen, u).Start()
}
