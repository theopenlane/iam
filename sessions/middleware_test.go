package sessions_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	echo "github.com/theopenlane/echox"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/sessions"
)

func TestNewSessionConfig(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	config := sessions.NewSessionConfig(cs)

	assert.Check(t, config.SessionManager != nil)
	assert.Check(t, config.Skipper != nil)
	assert.Check(t, is.Nil(config.RedisClient))
	assert.Check(t, is.Nil(config.RedisStore))
}

func TestNewSessionConfig_WithOptions(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	// Test skipper function
	skipperCalled := false
	skipper := func(_ echo.Context) bool {
		skipperCalled = true
		return false
	}

	// Test before function
	beforeCalled := false
	before := func(_ echo.Context) {
		beforeCalled = true
	}

	config := sessions.NewSessionConfig(cs,
		sessions.WithSkipperFunc(skipper),
		sessions.WithBeforeFunc(before),
		sessions.WithMaxAge(7200),
	)

	assert.Check(t, config.SessionManager != nil)
	assert.Check(t, config.Skipper != nil)
	assert.Check(t, config.CookieConfig != nil)
	assert.Check(t, is.Equal(config.CookieConfig.MaxAge, 7200))

	// Test that skipper function is set
	e := echo.New()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	result := config.Skipper(c)
	assert.Check(t, !result)
	assert.Check(t, skipperCalled)

	// Test before function
	config.BeforeFunc(c)
	assert.Check(t, beforeCalled)
}

func TestWithSkipperFunc(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	called := false
	skipper := func(_ echo.Context) bool {
		called = true
		return true
	}

	config := sessions.NewSessionConfig(cs, sessions.WithSkipperFunc(skipper))

	e := echo.New()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	result := config.Skipper(c)
	assert.Check(t, result)
	assert.Check(t, called)
}

func TestWithBeforeFunc(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	called := false
	before := func(_ echo.Context) {
		called = true
	}

	config := sessions.NewSessionConfig(cs, sessions.WithBeforeFunc(before))

	e := echo.New()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	config.BeforeFunc(c)
	assert.Check(t, called)
}

func TestWithMaxAge(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	config := sessions.NewSessionConfig(cs, sessions.WithMaxAge(7200))

	assert.Check(t, config.CookieConfig != nil)
	assert.Check(t, is.Equal(config.CookieConfig.MaxAge, 7200))
}

func TestLoadAndSave(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](&sessions.CookieConfig{
		Name:     "test-session",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}, []byte("my-signing-secret"), []byte("encryptionsecret"))

	// Create middleware
	middleware := sessions.LoadAndSave(cs)

	assert.Check(t, middleware != nil)
}

func TestLoadAndSaveWithConfig_Skipped(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	// Configure to skip all requests
	config := sessions.NewSessionConfig(cs, sessions.WithSkipperFunc(func(_ echo.Context) bool {
		return true
	}))

	middleware := sessions.LoadAndSaveWithConfig(config)

	e := echo.New()
	handlerCalled := false
	handler := func(c echo.Context) error {
		handlerCalled = true
		return c.String(http.StatusOK, "ok")
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := middleware(handler)(c)
	assert.NilError(t, err)
	assert.Check(t, handlerCalled)
	assert.Check(t, is.Equal(rec.Code, http.StatusOK))
}

func TestLoadAndSaveWithConfig_MissingSession(t *testing.T) {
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

	middleware := sessions.LoadAndSaveWithConfig(config)

	e := echo.New()
	handler := func(c echo.Context) error {
		return c.String(http.StatusOK, "ok")
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := middleware(handler)(c)
	assert.Assert(t, err != nil)
}

func TestLoadAndSaveWithConfig_DefaultSkipper(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[map[string]any](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	// Don't set a skipper - should use default, but need CookieConfig
	config := sessions.SessionConfig{
		SessionManager: cs,
		CookieConfig: &sessions.CookieConfig{
			Name:   "test-session",
			MaxAge: 3600,
		},
	}

	middleware := sessions.LoadAndSaveWithConfig(config)

	e := echo.New()
	handler := func(c echo.Context) error {
		return c.String(http.StatusOK, "ok")
	}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	// Should not skip (default skipper returns false)
	err := middleware(handler)(c)
	assert.Assert(t, err != nil) // Will error due to missing session, but not skipped
}

func TestLoadAndSaveWithConfig_FallbackUserID(t *testing.T) {
	t.Parallel()

	const userID = "user-123"

	t.Run("mints a session for the resolved user when the request carries none", func(t *testing.T) {
		t.Parallel()

		sc, _, _ := newDestroyTestConfig(t)

		sc.FallbackUserID = func(context.Context) (string, bool) { return userID, true }

		middleware := sessions.LoadAndSaveWithConfig(sc)

		e := echo.New()
		handler := func(c echo.Context) error {
			_, err := sessions.SessionToken(c.Request().Context())
			assert.NilError(t, err)

			return c.String(http.StatusOK, "ok")
		}

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := middleware(handler)(c)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(rec.Code, http.StatusOK))

		cookies := sessionCookies(rec, sc.CookieConfig.Name)
		assert.Assert(t, is.Len(cookies, 1))

		stored, err := sc.RedisStore.GetSession(context.Background(), sessionIDFromCookie(t, sc, cookies[0]))
		assert.NilError(t, err)
		assert.Check(t, is.Equal(stored, userID))
	})

	t.Run("replaces a session the store no longer holds", func(t *testing.T) {
		t.Parallel()

		sc, _, mr := newDestroyTestConfig(t)

		sc.FallbackUserID = func(context.Context) (string, bool) { return userID, true }

		req := requestWithSessionCookie(t, sc, userID)

		mr.FlushAll()

		stale, err := sc.SessionManager.Get(req, sc.CookieConfig.Name)
		assert.NilError(t, err)

		staleID := sc.SessionManager.GetSessionIDFromCookie(stale)

		middleware := sessions.LoadAndSaveWithConfig(sc)

		e := echo.New()
		handler := func(c echo.Context) error {
			return c.String(http.StatusOK, "ok")
		}

		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err = middleware(handler)(c)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(rec.Code, http.StatusOK))

		cookies := sessionCookies(rec, sc.CookieConfig.Name)
		assert.Assert(t, is.Len(cookies, 1))
		assert.Check(t, staleID != sessionIDFromCookie(t, sc, cookies[0]))
	})

	t.Run("marks the minted response as uncacheable", func(t *testing.T) {
		t.Parallel()

		sc, _, _ := newDestroyTestConfig(t)

		sc.FallbackUserID = func(context.Context) (string, bool) { return userID, true }

		middleware := sessions.LoadAndSaveWithConfig(sc)

		e := echo.New()
		handler := func(c echo.Context) error {
			return c.String(http.StatusOK, "ok")
		}

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		assert.NilError(t, middleware(handler)(c))
		assert.Check(t, is.Equal(rec.Header().Get("Cache-Control"), `no-cache="Set-Cookie"`))
		assert.Check(t, is.Equal(rec.Header().Get("Vary"), "Cookie"))
	})

	t.Run("rejects the request when the fallback reports an empty user", func(t *testing.T) {
		t.Parallel()

		sc, _, _ := newDestroyTestConfig(t)

		sc.FallbackUserID = func(context.Context) (string, bool) { return "", true }

		middleware := sessions.LoadAndSaveWithConfig(sc)

		e := echo.New()
		handler := func(c echo.Context) error {
			return c.String(http.StatusOK, "ok")
		}

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := middleware(handler)(c)
		assert.Check(t, is.ErrorIs(err, sessions.ErrInvalidSession))
		assert.Check(t, is.Equal(rec.Code, http.StatusUnauthorized))
		assert.Check(t, is.Len(sessionCookies(rec, sc.CookieConfig.Name), 0))
	})

	t.Run("sets no cookie when the store rejects the minted session", func(t *testing.T) {
		t.Parallel()

		sc, _, _ := newDestroyTestConfig(t)

		sc.FallbackUserID = func(context.Context) (string, bool) { return userID, true }
		sc.RedisStore = failingStoreSession{sc.RedisStore}

		middleware := sessions.LoadAndSaveWithConfig(sc)

		e := echo.New()
		handler := func(c echo.Context) error {
			return c.String(http.StatusOK, "ok")
		}

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := middleware(handler)(c)
		assert.Check(t, is.ErrorIs(err, sessions.ErrInvalidSession))
		assert.Check(t, is.Equal(rec.Code, http.StatusUnauthorized))
		assert.Check(t, is.Len(sessionCookies(rec, sc.CookieConfig.Name), 0))
	})

	t.Run("rejects the request when the fallback reports no user", func(t *testing.T) {
		t.Parallel()

		sc, _, _ := newDestroyTestConfig(t)

		sc.FallbackUserID = func(context.Context) (string, bool) { return "", false }

		middleware := sessions.LoadAndSaveWithConfig(sc)

		e := echo.New()
		handlerCalled := false
		handler := func(c echo.Context) error {
			handlerCalled = true

			return c.String(http.StatusOK, "ok")
		}

		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		err := middleware(handler)(c)
		assert.Check(t, is.ErrorIs(err, sessions.ErrInvalidSession))
		assert.Check(t, is.Equal(rec.Code, http.StatusUnauthorized))
		assert.Check(t, !handlerCalled)
	})
}

// sessionCookies returns the response cookies with the given name
func sessionCookies(rec *httptest.ResponseRecorder, name string) []*http.Cookie {
	var found []*http.Cookie

	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			found = append(found, c)
		}
	}

	return found
}

// sessionIDFromCookie returns the session id carried by a response cookie
func sessionIDFromCookie(t *testing.T, sc sessions.SessionConfig, cookie *http.Cookie) string {
	t.Helper()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.AddCookie(cookie)

	session, err := sc.SessionManager.Get(req, sc.CookieConfig.Name)
	assert.NilError(t, err)

	return sc.SessionManager.GetSessionIDFromCookie(session)
}

// errStoreSession simulates a backing-store failure when persisting a session
var errStoreSession = errors.New("store failed")

// failingStoreSession wraps a PersistentStore but always fails StoreSessionWithExpiration
type failingStoreSession struct {
	sessions.PersistentStore
}

// StoreSessionWithExpiration always returns an error
func (failingStoreSession) StoreSessionWithExpiration(context.Context, string, string, time.Duration) error {
	return errStoreSession
}

// requestWithCraftedSession persists a session with the given timestamps and returns a request carrying its cookie
func requestWithCraftedSession(t *testing.T, sc sessions.SessionConfig, sm sessions.Store[map[string]any], userID string, values map[string]any) (*http.Request, string) {
	t.Helper()

	id := sessions.GenerateSessionID()
	values[sessions.UserIDKey] = userID

	session := sm.New(sc.CookieConfig.Name)
	session.Set(id, values)

	rec := httptest.NewRecorder()
	assert.NilError(t, sm.Save(rec, session))
	assert.NilError(t, sc.RedisStore.StoreSessionWithExpiration(context.Background(), id, userID, time.Hour))

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}

	return req, id
}

// cookieSessionValues returns the session map carried by a response cookie
func cookieSessionValues(t *testing.T, sc sessions.SessionConfig, cookie *http.Cookie) map[string]any {
	t.Helper()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.AddCookie(cookie)

	session, err := sc.SessionManager.Get(req, sc.CookieConfig.Name)
	assert.NilError(t, err)

	return sc.SessionManager.GetSessionDataFromCookie(session).(map[string]any)
}

func TestLoadAndSaveWithConfig_Lifecycle(t *testing.T) {
	t.Parallel()

	const userID = "user-123"

	ok := func(c echo.Context) error { return c.String(http.StatusOK, "ok") }

	t.Run("slides a recently renewed session without changing its id", func(t *testing.T) {
		t.Parallel()

		sc, _, mr := newDestroyTestConfig(t)

		req := requestWithSessionCookie(t, sc, userID)
		id := sessionIDFromCookie(t, sc, req.Cookies()[0])

		mr.FastForward(10 * time.Minute)

		before := mr.TTL(id)

		rec := httptest.NewRecorder()
		assert.NilError(t, sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec)))

		cookies := sessionCookies(rec, sc.CookieConfig.Name)
		assert.Assert(t, is.Len(cookies, 1))
		assert.Check(t, is.Equal(sessionIDFromCookie(t, sc, cookies[0]), id))
		assert.Check(t, mr.TTL(id) > before)
	})

	t.Run("renews the session id after the renewal interval", func(t *testing.T) {
		t.Parallel()

		sc, sm, mr := newDestroyTestConfig(t)

		created := time.Now().Add(-time.Hour).Unix()
		req, id := requestWithCraftedSession(t, sc, sm, userID, map[string]any{
			sessions.CreatedAtKey: created,
			sessions.RenewedAtKey: time.Now().Add(-sc.RenewalInterval - time.Minute).Unix(),
		})

		rec := httptest.NewRecorder()
		assert.NilError(t, sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec)))

		cookies := sessionCookies(rec, sc.CookieConfig.Name)
		assert.Assert(t, is.Len(cookies, 1))
		assert.Check(t, id != sessionIDFromCookie(t, sc, cookies[0]))

		values := cookieSessionValues(t, sc, cookies[0])
		assert.Check(t, is.Equal(values[sessions.CreatedAtKey], created))

		renewedAt, ok := values[sessions.RenewedAtKey].(int64)
		assert.Check(t, ok)
		assert.Check(t, renewedAt > created)

		assert.Check(t, mr.TTL(id) > 0)
		assert.Check(t, mr.TTL(id) <= sc.RenewalGrace)

		mr.FastForward(sc.RenewalGrace + time.Second)
		assert.Check(t, !mr.Exists(id))
	})

	t.Run("renews on every request when the renewal interval is zero", func(t *testing.T) {
		t.Parallel()

		sc, _, _ := newDestroyTestConfig(t)

		sc.RenewalInterval = 0

		req := requestWithSessionCookie(t, sc, userID)
		id := sessionIDFromCookie(t, sc, req.Cookies()[0])

		rec := httptest.NewRecorder()
		assert.NilError(t, sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec)))

		cookies := sessionCookies(rec, sc.CookieConfig.Name)
		assert.Assert(t, is.Len(cookies, 1))
		assert.Check(t, id != sessionIDFromCookie(t, sc, cookies[0]))
	})

	t.Run("rejects a session past its absolute timeout and deletes it", func(t *testing.T) {
		t.Parallel()

		sc, sm, mr := newDestroyTestConfig(t)

		req, id := requestWithCraftedSession(t, sc, sm, userID, map[string]any{
			sessions.CreatedAtKey: time.Now().Add(-sc.AbsoluteTimeout - time.Minute).Unix(),
			sessions.RenewedAtKey: time.Now().Unix(),
		})

		rec := httptest.NewRecorder()
		err := sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec))
		assert.Check(t, is.ErrorIs(err, sessions.ErrSessionExpired))
		assert.Check(t, is.Equal(rec.Code, http.StatusUnauthorized))
		assert.Check(t, !mr.Exists(id))
	})

	t.Run("rejects a legacy session without a created time", func(t *testing.T) {
		t.Parallel()

		sc, sm, mr := newDestroyTestConfig(t)

		req, id := requestWithCraftedSession(t, sc, sm, userID, map[string]any{})

		rec := httptest.NewRecorder()
		err := sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec))
		assert.Check(t, is.ErrorIs(err, sessions.ErrSessionExpired))
		assert.Check(t, is.Equal(rec.Code, http.StatusUnauthorized))
		assert.Check(t, !mr.Exists(id))
	})

	t.Run("caps the store ttl at the absolute timeout", func(t *testing.T) {
		t.Parallel()

		sc, _, mr := newDestroyTestConfig(t)

		sc.AbsoluteTimeout = 10 * time.Minute

		req := requestWithSessionCookie(t, sc, userID)
		id := sessionIDFromCookie(t, sc, req.Cookies()[0])

		assert.Check(t, mr.TTL(id) > 0)
		assert.Check(t, mr.TTL(id) <= sc.AbsoluteTimeout)
	})

	t.Run("does not re-mint a session the handler destroyed", func(t *testing.T) {
		t.Parallel()

		sc, _, mr := newDestroyTestConfig(t)

		sc.RenewalInterval = 0

		req := requestWithSessionCookie(t, sc, userID)
		rec := httptest.NewRecorder()

		err := sessions.LoadAndSaveWithConfig(sc)(func(c echo.Context) error {
			assert.NilError(t, sc.DestroySession(c.Request().Context(), c.Response(), c.Request()))

			return c.NoContent(http.StatusNoContent)
		})(echo.New().NewContext(req, rec))
		assert.NilError(t, err)

		cookies := sessionCookies(rec, sc.CookieConfig.Name)
		assert.Assert(t, is.Len(cookies, 1))
		assert.Check(t, cookies[0].MaxAge < 0)
		assert.Check(t, is.Len(mr.Keys(), 0))
	})

	t.Run("keeps the current session when the store rejects a reissue", func(t *testing.T) {
		t.Parallel()

		sc, sm, mr := newDestroyTestConfig(t)

		req, id := requestWithCraftedSession(t, sc, sm, userID, map[string]any{
			sessions.CreatedAtKey: time.Now().Add(-time.Hour).Unix(),
			sessions.RenewedAtKey: time.Now().Add(-sc.RenewalInterval - time.Minute).Unix(),
		})
		before := mr.TTL(id)

		sc.RedisStore = failingStoreSession{sc.RedisStore}

		rec := httptest.NewRecorder()

		err := sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec))
		assert.NilError(t, err)

		assert.Check(t, is.Equal(rec.Code, http.StatusOK))
		assert.Check(t, is.Len(sessionCookies(rec, sc.CookieConfig.Name), 0))
		assert.Check(t, mr.Exists(id))
		assert.Check(t, is.Equal(mr.TTL(id), before))
	})

	t.Run("keeps the current session when the store rejects an idle extension", func(t *testing.T) {
		t.Parallel()

		sc, _, mr := newDestroyTestConfig(t)

		req := requestWithSessionCookie(t, sc, userID)
		id := sessionIDFromCookie(t, sc, req.Cookies()[0])
		before := mr.TTL(id)

		sc.RedisStore = failingStoreSession{sc.RedisStore}

		rec := httptest.NewRecorder()

		err := sessions.LoadAndSaveWithConfig(sc)(ok)(echo.New().NewContext(req, rec))
		assert.NilError(t, err)

		assert.Check(t, is.Equal(rec.Code, http.StatusOK))
		assert.Check(t, is.Len(sessionCookies(rec, sc.CookieConfig.Name), 0))
		assert.Check(t, mr.Exists(id))
		assert.Check(t, is.Equal(mr.TTL(id), before))
	})
}
