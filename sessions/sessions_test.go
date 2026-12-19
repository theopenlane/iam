package sessions_test

import (
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/utils/ulids"

	"github.com/theopenlane/iam/sessions"
)

func TestSet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sessionName string

		userID  string
		session string
	}{
		{
			name:        "happy path",
			sessionName: "__Secure-SessionId",
			userID:      "01HMDBSNBGH4DTEP0SR8118Y96",
			session:     ulids.New().String(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// with a string first
			cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			session := cs.New(tc.sessionName)

			// Set sessions
			session.Set(tc.userID, tc.session)

			assert.Check(t, is.Equal(session.Get(tc.userID), tc.session))

			// Again, with a string map
			csMap := sessions.NewCookieStore[map[string]string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			sessionMap := csMap.New(tc.sessionName)

			// Set sessions
			sessionMap.Set(tc.session, map[string]string{sessions.UserIDKey: tc.userID})

			assert.Check(t, is.Equal(sessionMap.Get(tc.session)[sessions.UserIDKey], tc.userID))
		})
	}
}

func TestGetOk(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sessionName string
		userID      string
		session     string
	}{
		{
			name:        "happy path",
			sessionName: "__Secure-SessionId",
			userID:      "01HMDBSNBGH4DTEP0SR8118Y96",
			session:     ulids.New().String(),
		},
		{
			name:        "another session name",
			sessionName: "MeOWzErZ!",
			userID:      ulids.New().String(),
			session:     "01HMDBSNBGH4DTEP0SR8118Y96",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// test with a string
			cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			s := cs.New(tc.sessionName)

			s.Set(sessions.UserIDKey, tc.userID)
			s.Set("session", tc.session)

			uID, ok := s.GetOk(sessions.UserIDKey)
			assert.Check(t, ok)

			sess, ok := s.GetOk("session")
			assert.Check(t, ok)

			assert.Check(t, is.Equal(uID, tc.userID))
			assert.Check(t, is.Equal(sess, tc.session))

			// Test getting non-existent key
			_, ok = s.GetOk("non-existent")
			assert.Check(t, !ok)

			// Again, but with a string map this time
			csMap := sessions.NewCookieStore[map[string]string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			sMap := csMap.New(tc.sessionName)
			sMap.Set(tc.session, map[string]string{sessions.UserIDKey: tc.userID})

			sessMap, ok := sMap.GetOk(tc.session)
			assert.Check(t, ok)
			assert.Check(t, is.Equal(sessMap[sessions.UserIDKey], tc.userID))

			// Test getting non-existent key from map
			_, ok = sMap.GetOk("non-existent")
			assert.Check(t, !ok)
		})
	}
}

func TestSession_SetName(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	session := cs.New("original-name")
	assert.Check(t, is.Equal(session.Name(), "original-name"))

	session.SetName("new-name")
	assert.Check(t, is.Equal(session.Name(), "new-name"))
}

func TestSession_GetKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		setup    func(*sessions.Session[string])
		expected string
	}{
		{
			name: "with keys",
			setup: func(s *sessions.Session[string]) {
				s.Set("first-key", "value1")
				s.Set("second-key", "value2")
			},
			expected: "first-key", // Should return first key encountered
		},
		{
			name:     "no keys",
			setup:    func(_ *sessions.Session[string]) {},
			expected: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			session := cs.New("test")
			tc.setup(session)

			result := session.GetKey()
			if tc.expected == "" {
				assert.Check(t, is.Equal(result, ""))
			} else {
				// Since map iteration order is not guaranteed, just check that we get a valid key
				assert.Check(t, result != "")
				// Verify it's actually a key we set
				_, ok := session.GetOk(result)
				assert.Check(t, ok)
			}
		})
	}
}

func TestSession_Save(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	session := cs.New("test-session")
	session.Set("key", "value")

	recorder := httptest.NewRecorder()
	err := session.Save(recorder)

	assert.NilError(t, err)

	// Check that cookie was set
	cookies := recorder.Result().Cookies()
	assert.Check(t, is.Len(cookies, 1))
}

func TestSession_Destroy(t *testing.T) {
	t.Parallel()

	cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
		[]byte("my-signing-secret"), []byte("encryptionsecret"))

	session := cs.New("test-session")
	session.Set("key", "value")

	recorder := httptest.NewRecorder()
	session.Destroy(recorder)

	// Check that a cookie was set for deletion (MaxAge -1)
	cookies := recorder.Result().Cookies()
	assert.Assert(t, is.Len(cookies, 1))
	assert.Check(t, is.Equal(cookies[0].MaxAge, -1))
}

func TestGenerateSessionID(t *testing.T) {
	t.Parallel()

	id1 := sessions.GenerateSessionID()
	id2 := sessions.GenerateSessionID()

	assert.Check(t, id1 != "")
	assert.Check(t, id2 != "")
	assert.Check(t, id1 != id2)

	// Session IDs should be valid ULIDs (26 characters)
	assert.Check(t, is.Len(id1, 26))
	assert.Check(t, is.Len(id2, 26))
}
