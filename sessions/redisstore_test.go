package sessions_test

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/utils/ulids"

	"github.com/theopenlane/iam/sessions"
)

func TestExists(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		userID string
		exists int64
	}{
		{
			name:   "happy path",
			userID: "MITB",
			exists: 1,
		},
		{
			name:   "session does not exist",
			userID: "SITB",
			exists: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rc, _ := newRedisClient(t)
			ps := sessions.NewStore(rc)

			sessionID := sessions.GenerateSessionID()
			if tc.exists == int64(1) {
				err := ps.StoreSession(context.Background(), sessionID, tc.userID)
				assert.NilError(t, err)
			}

			exists, err := ps.Exists(context.Background(), sessionID)
			assert.NilError(t, err)
			assert.Check(t, is.Equal(exists, tc.exists))
		})
	}
}

func TestGetSession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		userID  string
		session string
		exists  bool
	}{
		{
			name:    "happy path",
			userID:  "MITB",
			session: ulids.New().String(),
			exists:  true,
		},
		{
			name:   "session does not exist",
			userID: "SITB",
			exists: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rc, _ := newRedisClient(t)
			ps := sessions.NewStore(rc)

			if tc.exists {
				// store session in redis if the test expects it
				err := ps.StoreSession(context.Background(), tc.session, tc.userID)
				assert.NilError(t, err)
			}

			// get stored value from redis
			value, err := ps.GetSession(context.Background(), tc.session)

			if tc.exists {
				assert.NilError(t, err)
				assert.Check(t, is.Equal(value, tc.userID))
			} else {
				assert.Assert(t, err != nil)
			}
		})
	}
}

func TestStoreSessionWithExpiration(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		userID  string
		session string
		ttl     time.Duration
	}{
		{
			name:    "happy path",
			userID:  "MITB",
			session: ulids.New().String(),
			ttl:     1 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rc, mr := newRedisClient(t)
			ps := sessions.NewStore(rc)

			err := ps.StoreSessionWithExpiration(context.Background(), tc.session, tc.userID, tc.ttl)
			assert.NilError(t, err)

			sessionID, err := ps.GetSession(context.Background(), tc.session)
			assert.NilError(t, err)
			assert.Check(t, sessionID != "")

			// wait for the session to expire
			mr.FastForward(tc.ttl)
			sessionID, err = ps.GetSession(context.Background(), tc.session)
			assert.Assert(t, err != nil)
			assert.Check(t, is.Equal(sessionID, ""))
		})
	}
}

func TestDeleteSession(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		userID  string
		session string
		exists  bool
	}{
		{
			name:    "happy path",
			userID:  "MITB",
			session: ulids.New().String(),
			exists:  true,
		},
		{
			name:   "session does not exist, should not error",
			userID: "SITB",
			exists: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rc, _ := newRedisClient(t)
			ps := sessions.NewStore(rc)

			if tc.exists {
				err := ps.StoreSession(context.Background(), tc.session, tc.userID)
				assert.NilError(t, err)
			}

			err := ps.DeleteSession(context.Background(), tc.userID)
			assert.NilError(t, err)
		})
	}
}

func newRedisClient(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
	t.Helper()

	mr := miniredis.RunT(t)

	client := redis.NewClient(&redis.Options{
		Addr:            mr.Addr(),
		DisableIdentity: true,
	})

	return client, mr
}
