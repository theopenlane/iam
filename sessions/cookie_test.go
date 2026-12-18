package sessions_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp/cmpopts"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/sessions"
)

func TestNewCookieConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		secure           bool
		expectedSameSite http.SameSite
	}{
		{
			name:             "secure config",
			secure:           true,
			expectedSameSite: http.SameSiteStrictMode,
		},
		{
			name:             "insecure config",
			secure:           false,
			expectedSameSite: http.SameSiteLaxMode,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			config := sessions.NewCookieConfig(tc.secure)

			assert.Check(t, is.Equal(config.Path, "/"))
			assert.Check(t, is.Equal(config.MaxAge, 3600)) // 1 hour
			assert.Check(t, config.HTTPOnly)
			assert.Check(t, is.Equal(config.Secure, tc.secure))
			assert.Check(t, is.Equal(config.SameSite, tc.expectedSameSite))
		})
	}
}

func TestNewCookie(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		cookieName   string
		value        string
		config       *sessions.CookieConfig
		expectedName string
		expectNil    bool
	}{
		{
			name:       "valid cookie with name",
			cookieName: "test-cookie",
			value:      "test-value",
			config: &sessions.CookieConfig{
				Name:     "config-cookie",
				Path:     "/",
				MaxAge:   3600,
				HTTPOnly: true,
				Secure:   true,
				SameSite: http.SameSiteStrictMode,
			},
			expectedName: "test-cookie",
			expectNil:    false,
		},
		{
			name:       "use config name when cookie name empty",
			cookieName: "",
			value:      "test-value",
			config: &sessions.CookieConfig{
				Name:     "config-cookie",
				Path:     "/",
				MaxAge:   3600,
				HTTPOnly: true,
				Secure:   true,
				SameSite: http.SameSiteStrictMode,
			},
			expectedName: "config-cookie",
			expectNil:    false,
		},
		{
			name:       "nil when both names empty",
			cookieName: "",
			value:      "test-value",
			config: &sessions.CookieConfig{
				Name:     "",
				Path:     "/",
				MaxAge:   3600,
				HTTPOnly: true,
				Secure:   true,
				SameSite: http.SameSiteStrictMode,
			},
			expectedName: "",
			expectNil:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cookie := sessions.NewCookie(tc.cookieName, tc.value, tc.config)

			if tc.expectNil {
				assert.Check(t, is.Nil(cookie))
				return
			}

			assert.Assert(t, cookie != nil)

			expected := &http.Cookie{ //nolint:gosec
				Name:     tc.expectedName,
				Value:    tc.value,
				Path:     tc.config.Path,
				Domain:   tc.config.Domain,
				MaxAge:   tc.config.MaxAge,
				HttpOnly: tc.config.HTTPOnly,
				Secure:   tc.config.Secure,
				SameSite: tc.config.SameSite,
			}
			assert.Check(t, is.DeepEqual(cookie, expected, cmpopts.IgnoreFields(http.Cookie{}, "Expires")))

			// Test expires time calculation
			if tc.config.MaxAge > 0 {
				assert.Check(t, !cookie.Expires.IsZero())
				assert.Check(t, cookie.Expires.After(time.Now()))
			}
		})
	}
}

func TestExpiresTime(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		maxAge     int
		expectTime bool
	}{
		{
			name:       "positive max age",
			maxAge:     3600,
			expectTime: true,
		},
		{
			name:       "negative max age",
			maxAge:     -1,
			expectTime: true,
		},
		{
			name:       "zero max age",
			maxAge:     0,
			expectTime: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// We can't test the internal expiresTime function directly since it's not exported,
			// but we can test it through NewCookie
			config := &sessions.CookieConfig{
				Name:   "test",
				MaxAge: tc.maxAge,
			}

			cookie := sessions.NewCookie("test", "value", config)
			assert.Assert(t, cookie != nil)

			if tc.expectTime {
				assert.Check(t, !cookie.Expires.IsZero())

				if tc.maxAge > 0 {
					assert.Check(t, cookie.Expires.After(time.Now()))
				} else {
					// Negative MaxAge should set expires to Unix epoch + 1 second
					assert.Check(t, is.Equal(cookie.Expires, time.Unix(1, 0)))
				}
			} else {
				assert.Check(t, cookie.Expires.IsZero())
			}
		})
	}
}

func TestGetCookie(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		cookieName string
		cookies    []*http.Cookie
		expectErr  bool
	}{
		{
			name:       "cookie exists",
			cookieName: "test-cookie",
			cookies: []*http.Cookie{
				{Name: "test-cookie", Value: "test-value"},   //nolint:gosec
				{Name: "other-cookie", Value: "other-value"}, //nolint:gosec
			},
			expectErr: false,
		},
		{
			name:       "cookie does not exist",
			cookieName: "missing-cookie",
			cookies: []*http.Cookie{
				{Name: "test-cookie", Value: "test-value"}, //nolint:gosec
			},
			expectErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
			for _, cookie := range tc.cookies {
				req.AddCookie(cookie)
			}

			cookie, err := sessions.GetCookie(req, tc.cookieName)

			if tc.expectErr {
				assert.Assert(t, err != nil)
				assert.Check(t, is.Nil(cookie))
			} else {
				assert.NilError(t, err)
				assert.Assert(t, cookie != nil)
				assert.Check(t, is.Equal(cookie.Name, tc.cookieName))
			}
		})
	}
}

func TestCookieExpired(t *testing.T) {
	t.Parallel()

	now := time.Now()

	tests := []struct {
		name     string
		cookie   *http.Cookie
		expected bool
	}{
		{
			name: "not expired - future expires",
			cookie: &http.Cookie{ //nolint:gosec
				Name:    "test",
				Expires: now.Add(time.Hour),
				MaxAge:  3600,
			},
			expected: false,
		},
		{
			name: "expired - past expires",
			cookie: &http.Cookie{ //nolint:gosec
				Name:    "test",
				Expires: now.Add(-time.Hour),
				MaxAge:  3600,
			},
			expected: true,
		},
		{
			name: "expired - negative MaxAge",
			cookie: &http.Cookie{ //nolint:gosec
				Name:   "test",
				MaxAge: -1,
			},
			expected: true,
		},
		{
			name: "not expired - no expires set and positive MaxAge",
			cookie: &http.Cookie{ //nolint:gosec
				Name:   "test",
				MaxAge: 3600,
			},
			expected: false,
		},
		{
			name: "not expired - zero expires and zero MaxAge",
			cookie: &http.Cookie{ //nolint:gosec
				Name:   "test",
				MaxAge: 0,
			},
			expected: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result := sessions.CookieExpired(tc.cookie)
			assert.Check(t, is.Equal(result, tc.expected))
		})
	}
}

func TestSetCookieB64(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	body := []byte("test data")
	cookieName := "test-cookie"
	config := sessions.CookieConfig{
		Path:     "/",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}

	result := sessions.SetCookieB64(recorder, body, cookieName, config)

	// Check that a cookie was set
	cookies := recorder.Result().Cookies()
	assert.Assert(t, is.Len(cookies, 1))

	cookie := cookies[0]
	assert.Check(t, is.Equal(cookie.Name, cookieName))
	assert.Check(t, is.Equal(cookie.Value, result))

	// Verify the value is base64 encoded
	assert.Check(t, is.Equal(result, "dGVzdCBkYXRh")) // base64 of "test data"
}

func TestSetCookie(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	value := "test-value"
	cookieName := "test-cookie"
	config := sessions.CookieConfig{
		Path:     "/",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}

	sessions.SetCookie(recorder, value, cookieName, config)

	// Check that a cookie was set
	cookies := recorder.Result().Cookies()
	assert.Assert(t, is.Len(cookies, 1))

	expected := &http.Cookie{ //nolint:gosec
		Name:     cookieName,
		Value:    value,
		Path:     config.Path,
		MaxAge:   config.MaxAge,
		HttpOnly: config.HTTPOnly,
		Secure:   config.Secure,
		SameSite: config.SameSite,
	}
	assert.Check(t, is.DeepEqual(cookies[0], expected,
		cmpopts.IgnoreFields(http.Cookie{}, "Expires", "RawExpires", "Raw", "Unparsed")))
}

func TestSetCookies(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	config := sessions.CookieConfig{
		Path:     "/",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}

	sessions.SetCookies(recorder, config, map[string]string{
		"first":  "one",
		"second": "two",
		"empty":  "",
		"":       "missing-name",
	})

	cookieMap := map[string]*http.Cookie{}
	for _, c := range recorder.Result().Cookies() {
		cookieMap[c.Name] = c
	}

	assert.Check(t, is.Len(cookieMap, 2))
	assert.Check(t, is.Equal(cookieMap["first"].Value, "one"))
	assert.Check(t, is.Equal(cookieMap["second"].Value, "two"))
}

func TestCopyCookiesFromRequest(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "copy_me", Value: "copied"}) //nolint:gosec
	req.AddCookie(&http.Cookie{Name: "empty", Value: ""})         //nolint:gosec

	config := sessions.CookieConfig{
		Path:     "/",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}

	sessions.CopyCookiesFromRequest(req, recorder, config, "copy_me", "missing", "", "empty")

	cookies := recorder.Result().Cookies()
	assert.Assert(t, is.Len(cookies, 1))
	assert.Check(t, is.Equal(cookies[0].Name, "copy_me"))
	assert.Check(t, is.Equal(cookies[0].Value, "copied"))
}

func TestRemoveCookie(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	cookieName := "test-cookie"
	config := sessions.CookieConfig{
		Path:     "/",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}

	sessions.RemoveCookie(recorder, cookieName, config)

	// Check that a cookie was set with MaxAge -1 for deletion
	cookies := recorder.Result().Cookies()
	assert.Assert(t, is.Len(cookies, 1))

	cookie := cookies[0]
	assert.Check(t, is.Equal(cookie.Name, cookieName))
	assert.Check(t, is.Equal(cookie.Value, ""))
	assert.Check(t, is.Equal(cookie.MaxAge, -1))
}

func TestRemoveCookies(t *testing.T) {
	t.Parallel()

	recorder := httptest.NewRecorder()
	config := sessions.CookieConfig{
		Path:     "/",
		MaxAge:   3600,
		HTTPOnly: true,
		Secure:   false,
		SameSite: http.SameSiteLaxMode,
	}

	sessions.RemoveCookies(recorder, config, "first", "", "second")

	cookieMap := map[string]*http.Cookie{}
	for _, c := range recorder.Result().Cookies() {
		cookieMap[c.Name] = c
	}

	assert.Check(t, is.Len(cookieMap, 2))
	assert.Check(t, is.Equal(cookieMap["first"].MaxAge, -1))
	assert.Check(t, is.Equal(cookieMap["second"].MaxAge, -1))
}

func TestCookieConfigDefaults(t *testing.T) {
	t.Parallel()

	// Test DefaultCookieConfig
	assert.Check(t, sessions.DefaultCookieConfig.Secure)
	assert.Check(t, sessions.DefaultCookieConfig.HTTPOnly)
	assert.Check(t, is.Equal(sessions.DefaultCookieConfig.SameSite, http.SameSiteStrictMode))
	assert.Check(t, is.Equal(sessions.DefaultCookieConfig.Path, "/"))
	assert.Check(t, is.Equal(sessions.DefaultCookieConfig.MaxAge, 3600))

	// Test DebugCookieConfig
	assert.Check(t, !sessions.DebugCookieConfig.Secure)
	assert.Check(t, sessions.DebugCookieConfig.HTTPOnly)
	assert.Check(t, is.Equal(sessions.DebugCookieConfig.SameSite, http.SameSiteLaxMode))
	assert.Check(t, is.Equal(sessions.DebugCookieConfig.Path, "/"))
	assert.Check(t, is.Equal(sessions.DebugCookieConfig.MaxAge, 3600))

	// Test DebugOnlyCookieConfig
	assert.Check(t, is.Equal(sessions.DebugOnlyCookieConfig.Name, sessions.DevCookieName))
	assert.Check(t, !sessions.DebugOnlyCookieConfig.Secure)
	assert.Check(t, sessions.DebugOnlyCookieConfig.HTTPOnly)
	assert.Check(t, is.Equal(sessions.DebugOnlyCookieConfig.SameSite, http.SameSiteLaxMode))
	assert.Check(t, is.Equal(sessions.DebugOnlyCookieConfig.Path, "/"))
	assert.Check(t, is.Equal(sessions.DebugOnlyCookieConfig.MaxAge, 3600))
}
