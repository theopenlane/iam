package oauth2

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/utils/testutils"

	"github.com/theopenlane/iam/sessions"
)

const (
	FailureHandlerCalled = "failure handler called"
	CodePath             = "/?code=any_code&state=d4e5f6"
	SuccessHandlerCalled = "success handler called"
)

func TestLoginHandler(t *testing.T) {
	t.Parallel()

	expectedState := "state_val"
	expectedRedirect := "https://api.example.com/authorize?client_id=client_id&redirect_uri=redirect_url&response_type=code&state=state_val"
	config := &oauth2.Config{
		ClientID:     "client_id",
		ClientSecret: "client_secret",
		RedirectURL:  "redirect_url",
		Endpoint: oauth2.Endpoint{
			AuthURL: "https://api.example.com/authorize",
		},
	}

	failure := testutils.AssertFailureNotCalled(t)

	loginHandler := LoginHandler(config, failure)
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil) // nolint: noctx

	ctx := WithState(context.Background(), expectedState)
	loginHandler.ServeHTTP(w, req.WithContext(ctx))

	assert.Check(t, is.Equal(w.Code, http.StatusFound))
	assert.Check(t, is.Equal(w.Result().Header.Get("Location"), expectedRedirect)) // nolint: bodyclose
}

func TestLoginState(t *testing.T) {
	t.Parallel()

	config := &oauth2.Config{}
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Error(t, err, "oauth2: context missing state value")

		fmt.Fprint(w, FailureHandlerCalled)
	}

	loginHandler := LoginHandler(config, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil) // nolint: noctx
	loginHandler.ServeHTTP(w, req.WithContext(req.Context()))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestCallbackHandler(t *testing.T) {
	t.Parallel()

	jsonData := `{
       "access_token":"2YotnFZFEjr1zCsicMWpAA",
       "token_type":"example",
       "refresh_token":"tGzv3JOkF0XG5Qx2TlKWIA",
       "example_parameter":"example_value"
     }`
	expectedToken := &oauth2.Token{ //nolint:gosec // used in tests only, not real credentials
		AccessToken:  "2YotnFZFEjr1zCsicMWpAA",
		TokenType:    "example",
		RefreshToken: "tGzv3JOkF0XG5Qx2TlKWIA",
	}

	server := NewAccessTokenServer(t, jsonData)
	defer server.Close()

	config := &oauth2.Config{
		Endpoint: oauth2.Endpoint{
			TokenURL: server.URL,
		},
	}

	success := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		token, err := TokenFromContext(ctx)
		assert.Check(t, is.Equal(token.AccessToken, expectedToken.AccessToken))
		assert.Check(t, is.Equal(token.Type(), expectedToken.TokenType))
		assert.Check(t, is.Equal(token.RefreshToken, expectedToken.RefreshToken))
		// real oauth2.Token populates internal raw field and unmockable Expiry time
		assert.NilError(t, err)
		fmt.Fprint(w, SuccessHandlerCalled)
	}

	failure := testutils.AssertFailureNotCalled(t)
	callbackHandler := CallbackHandler(config, http.HandlerFunc(success), failure)
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, CodePath, nil) // nolint: noctx
	ctx := WithState(context.Background(), "d4e5f6")
	callbackHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), SuccessHandlerCalled))
}

func TestParseCallback(t *testing.T) {
	t.Parallel()

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Error(t, err, "oauth2: request missing code or state")

		fmt.Fprint(w, FailureHandlerCalled)
	}

	callbackHandler := CallbackHandler(config, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/?code=any_code", nil)
	callbackHandler.ServeHTTP(w, req.WithContext(req.Context()))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))

	w = httptest.NewRecorder()
	req, _ = http.NewRequestWithContext(req.Context(), http.MethodGet, "/?state=any_state", nil)
	callbackHandler.ServeHTTP(w, req.WithContext(req.Context()))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestStateHandler(t *testing.T) {
	t.Parallel()

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Error(t, err, "oauth2: context missing state value")

		fmt.Fprint(w, FailureHandlerCalled)
	}

	callbackHandler := CallbackHandler(config, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, CodePath, nil) // nolint: noctx
	callbackHandler.ServeHTTP(w, req.WithContext(req.Context()))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestStateFromContext(t *testing.T) {
	t.Parallel()

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Error(t, err, "oauth2: invalid oauth2 state parameter")

		fmt.Fprint(w, FailureHandlerCalled)
	}

	callbackHandler := CallbackHandler(config, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, CodePath, nil) // nolint: noctx
	ctx := WithState(context.Background(), "differentState")
	callbackHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestTokenExchange(t *testing.T) {
	t.Parallel()

	_, server := testutils.NewErrorServer("oAuth is no auth'in", http.StatusInternalServerError)
	defer server.Close()

	config := &oauth2.Config{
		Endpoint: oauth2.Endpoint{
			TokenURL: server.URL,
		},
	}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		// error from golang.org/x/oauth2 config.Exchange as provider is down
		assert.ErrorContains(t, err, "oauth2: cannot fetch token")

		fmt.Fprint(w, FailureHandlerCalled)
	}

	callbackHandler := CallbackHandler(config, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, CodePath, nil) // nolint: noctx
	ctx := WithState(context.Background(), "d4e5f6")
	callbackHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestStateHandlerBindsStateToCookie(t *testing.T) {
	t.Parallel()

	cookieConfig := sessions.CookieConfig{Name: "oauth_state", Path: "/", MaxAge: 60, HTTPOnly: true, SameSite: http.SameSiteLaxMode}

	t.Run("callback state must match the cookie, not the query", func(t *testing.T) {
		t.Parallel()

		success := testutils.AssertSuccessNotCalled(t)
		failure := func(w http.ResponseWriter, req *http.Request) {
			assert.Check(t, is.ErrorIs(ErrorFromContext(req.Context()), ErrInvalidState))
			fmt.Fprint(w, FailureHandlerCalled)
		}

		handler := StateHandler(cookieConfig, CallbackHandler(&oauth2.Config{}, success, http.HandlerFunc(failure)))

		// attacker-controlled state in the query with no cookie must not satisfy the check
		w := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/?code=any_code&state=attacker", nil)
		handler.ServeHTTP(w, req)
		assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
	})

	t.Run("state cookie issued on login is accepted on callback", func(t *testing.T) {
		t.Parallel()

		var issued string

		capture := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
			state, err := StateFromContext(req.Context())
			assert.NilError(t, err)

			issued = state
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/login", nil)
		StateHandler(cookieConfig, capture).ServeHTTP(w, req)

		cookies := w.Result().Cookies() //nolint:bodyclose
		assert.Assert(t, is.Len(cookies, 1))
		assert.Check(t, is.Equal(cookies[0].Value, issued))

		server := NewAccessTokenServer(t, `{"access_token":"tok","token_type":"bearer"}`)
		defer server.Close()

		config := &oauth2.Config{Endpoint: oauth2.Endpoint{TokenURL: server.URL}}
		success := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, SuccessHandlerCalled) }
		failure := testutils.AssertFailureNotCalled(t)

		w = httptest.NewRecorder()
		req = httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/callback?code=any_code&state="+issued, nil)
		req.AddCookie(cookies[0])
		StateHandler(cookieConfig, CallbackHandler(config, http.HandlerFunc(success), failure)).ServeHTTP(w, req)
		assert.Check(t, is.Equal(w.Body.String(), SuccessHandlerCalled))
	})
}
