package sessions_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/utils/ulids"

	"github.com/theopenlane/iam/sessions"
)

func TestNew(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		sessionName  string
		expectedName string
	}{
		{
			name:         "happy path",
			sessionName:  "huddle",
			expectedName: "huddle",
		},
		{
			name:         "empty name, use default",
			sessionName:  "",
			expectedName: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// test with a string first
			cs := sessions.NewCookieStore[string](sessions.DefaultCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			session := cs.New(tc.sessionName)

			assert.Check(t, is.Equal(session.Name(), tc.expectedName))

			// Again, with a string map
			csMap := sessions.NewCookieStore[map[string]string](sessions.DefaultCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			sessionMap := csMap.New(tc.sessionName)

			assert.Check(t, is.Equal(sessionMap.Name(), tc.expectedName))
		})
	}
}

func TestNewSessionCookie(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sessionName string
		session     string
		userID      string
	}{
		{
			name:        "happy path",
			sessionName: "__Host-meow",
			session:     ulids.New().String(),
			userID:      ulids.New().String(),
		},
		{
			name:        "empty string still results in session",
			sessionName: "__Host-woof",
			session:     "",
			userID:      "",
		},
		{
			name:        "empty session name",
			sessionName: "__Host-meow",
			session:     "",
			userID:      "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// test with a string first
			cs := sessions.NewCookieStore[string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			cooky := cs.New(tc.name)

			cooky.Set(sessions.SessionNameKey, tc.name)
			cooky.Set("session", tc.session)

			name := cooky.Get(sessions.SessionNameKey)
			session := cooky.Get("session")

			assert.Check(t, is.Equal(name, tc.name))
			assert.Check(t, is.Equal(session, tc.session))

			// Again, with a string map
			csMap := sessions.NewCookieStore[map[string]string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			cookyMap := csMap.New(tc.sessionName)

			cookyMap.Set(tc.session,
				map[string]string{
					sessions.SessionNameKey: tc.sessionName,
					sessions.UserIDKey:      tc.userID,
				},
			)

			assert.Check(t, is.Equal(cookyMap.Get(tc.session)[sessions.SessionNameKey], tc.sessionName))
			assert.Check(t, is.Equal(cookyMap.Get(tc.session)[sessions.UserIDKey], tc.userID))
		})
	}
}

func TestSaveGet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sessionName string
		session     string
		userID      string
	}{
		{
			name:        "happy path",
			sessionName: "__Host-meow",
			session:     ulids.New().String(),
			userID:      "mitb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cs := sessions.NewCookieStore[map[string]string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			// Set writer for tests that write on the response
			recorder := httptest.NewRecorder()

			session := sessions.NewSession(cs, tc.sessionName)

			setSessionMap := map[string]string{}
			setSessionMap[sessions.UserIDKey] = tc.userID
			setSessionMap[sessions.SessionNameKey] = tc.sessionName

			session.Set(tc.session, setSessionMap)

			err := cs.Save(recorder, session)
			assert.NilError(t, err)

			// Copy the Cookie over to a new Request
			res := recorder.Result()
			defer res.Body.Close()

			cooky := res.Header["Set-Cookie"]
			request := &http.Request{Header: http.Header{"Cookie": cooky}}

			sess, err := cs.Get(request, tc.sessionName)
			assert.NilError(t, err)
			assert.Check(t, is.Equal(sess.GetKey(), tc.session))
			assert.Check(t, is.Equal(sess.Get(sess.GetKey())[sessions.SessionNameKey], tc.sessionName))
		})
	}
}

func TestGetSessionIDFromCookie(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sessionName string
		userID      string
	}{
		{
			name:        "happy path",
			sessionName: "__Host-meow",
			userID:      "mitb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cs := sessions.NewCookieStore[map[string]string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			// Set writer for tests that write on the response
			recorder := httptest.NewRecorder()

			session := cs.New(tc.sessionName)
			sessionID := sessions.GenerateSessionID()

			setSessionMap := map[string]string{}
			setSessionMap[sessions.UserIDKey] = tc.userID
			setSessionMap[sessions.SessionNameKey] = tc.sessionName

			session.Set(sessionID, setSessionMap)

			err := cs.Save(recorder, session)
			assert.NilError(t, err)

			// Copy the Cookie over to a new Request
			res := recorder.Result()
			defer res.Body.Close()

			cooky := res.Header["Set-Cookie"]
			request := &http.Request{Header: http.Header{"Cookie": cooky}}

			session, err = cs.Get(request, tc.sessionName)
			assert.NilError(t, err)

			id := cs.GetSessionIDFromCookie(session)

			assert.Check(t, is.Equal(id, sessionID))
		})
	}
}

func TestGetSessionDataFromCookie(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		sessionName string
		userID      string
	}{
		{
			name:        "happy path",
			sessionName: "__Host-meow",
			userID:      "mitb",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cs := sessions.NewCookieStore[map[string]string](sessions.DebugCookieConfig,
				[]byte("my-signing-secret"), []byte("encryptionsecret"))

			// Set writer for tests that write on the response
			recorder := httptest.NewRecorder()

			session := cs.New(tc.sessionName)
			sessionID := sessions.GenerateSessionID()

			setSessionMap := map[string]string{}
			setSessionMap[sessions.UserIDKey] = tc.userID
			setSessionMap[sessions.SessionNameKey] = tc.sessionName

			session.Set(sessionID, setSessionMap)

			err := cs.Save(recorder, session)
			assert.NilError(t, err)

			// Copy the Cookie over to a new Request
			res := recorder.Result()
			defer res.Body.Close()

			cooky := res.Header["Set-Cookie"]
			request := &http.Request{Header: http.Header{"Cookie": cooky}}

			session, err = cs.Get(request, tc.sessionName)
			assert.NilError(t, err)

			sd := cs.GetSessionDataFromCookie(session)

			assert.Check(t, is.DeepEqual(sd, setSessionMap))
		})
	}
}
