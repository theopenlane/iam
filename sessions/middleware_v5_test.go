package sessions_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	echo "github.com/labstack/echo/v5"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/sessions"
)

func newV5Context(e *echo.Echo) (*echo.Context, *httptest.ResponseRecorder) {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	return e.NewContext(req, rec), rec
}

func TestMiddlewareSkipped(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	config := sessions.NewSessionConfig(cs)

	middleware := sessions.Middleware(config, func(_ *echo.Context) bool {
		return true
	})

	e := echo.New()

	handlerCalled := false
	handler := func(c *echo.Context) error {
		handlerCalled = true
		return c.String(http.StatusOK, "ok")
	}

	c, rec := newV5Context(e)

	err := middleware(handler)(c)
	assert.NilError(t, err)
	assert.Check(t, handlerCalled)
	assert.Check(t, is.Equal(rec.Code, http.StatusOK))
}

func TestMiddlewareMissingSession(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](&sessions.CookieConfig{
		Name:     "test-session",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}, []byte("my-signing-secret"), []byte("encryptionsecret"))

	config := sessions.NewSessionConfig(cs)
	config.CookieConfig = &sessions.CookieConfig{
		Name:   "test-session",
		MaxAge: 3600,
	}

	middleware := sessions.Middleware(config, nil)

	e := echo.New()
	handler := func(c *echo.Context) error {
		return c.String(http.StatusOK, "ok")
	}

	c, rec := newV5Context(e)

	// the middleware writes the unauthorized reply and returns the session error
	err := middleware(handler)(c)
	assert.Assert(t, err != nil)
	assert.Check(t, is.Equal(rec.Code, http.StatusUnauthorized))
}

func TestMiddlewareFallbackUserID(t *testing.T) {
	t.Parallel()

	const userID = "user-123"

	sc, _, _ := newDestroyTestConfig(t)

	sc.FallbackUserID = func(context.Context) (string, bool) { return userID, true }

	middleware := sessions.Middleware(sc, nil)

	e := echo.New()
	handler := func(c *echo.Context) error {
		_, err := sessions.SessionToken(c.Request().Context())
		assert.NilError(t, err)

		return c.String(http.StatusOK, "ok")
	}

	c, rec := newV5Context(e)

	err := middleware(handler)(c)
	assert.NilError(t, err)
	assert.Check(t, is.Equal(rec.Code, http.StatusOK))

	cookies := sessionCookies(rec, sc.CookieConfig.Name)
	assert.Assert(t, is.Len(cookies, 1))

	stored, err := sc.RedisStore.GetSession(context.Background(), sessionIDFromCookie(t, sc, cookies[0]))
	assert.NilError(t, err)
	assert.Check(t, is.Equal(stored, userID))
}

func TestMiddlewareDoesNotRemintDestroyedSession(t *testing.T) {
	t.Parallel()

	sc, _, mr := newDestroyTestConfig(t)

	req := requestWithSessionCookie(t, sc, "user-123")

	e := echo.New()
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := sessions.Middleware(sc, nil)(func(c *echo.Context) error {
		assert.NilError(t, sc.DestroySession(c.Request().Context(), c.Response(), c.Request()))

		return c.NoContent(http.StatusNoContent)
	})(c)
	assert.NilError(t, err)

	cookies := sessionCookies(rec, sc.CookieConfig.Name)
	assert.Assert(t, is.Len(cookies, 1))
	assert.Check(t, cookies[0].MaxAge < 0)
	assert.Check(t, is.Len(mr.Keys(), 0))
}

func TestMiddlewareSlidesRecentSession(t *testing.T) {
	t.Parallel()

	sc, _, mr := newDestroyTestConfig(t)

	req := requestWithSessionCookie(t, sc, "user-123")
	id := sessionIDFromCookie(t, sc, req.Cookies()[0])

	mr.FastForward(10 * time.Minute)

	before := mr.TTL(id)

	rec := httptest.NewRecorder()
	c := echo.New().NewContext(req, rec)

	err := sessions.Middleware(sc, nil)(func(c *echo.Context) error {
		return c.String(http.StatusOK, "ok")
	})(c)
	assert.NilError(t, err)

	cookies := sessionCookies(rec, sc.CookieConfig.Name)
	assert.Assert(t, is.Len(cookies, 1))
	assert.Check(t, is.Equal(sessionIDFromCookie(t, sc, cookies[0]), id))
	assert.Check(t, mr.TTL(id) > before)
}
