package sessions_test

import (
	"context"
	"testing"

	"golang.org/x/oauth2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/sessions"
)

func TestNewContextWithToken(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	token := &oauth2.Token{AccessToken: "test_token"}

	ctx = sessions.ContextWithToken(ctx, token)
	retrievedToken, err := sessions.OhAuthTokenFromContext(ctx)

	assert.NilError(t, err)
	assert.Check(t, is.Equal(retrievedToken, token))
}

func TestNewOhAuthTokenFromContext(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	token := &oauth2.Token{AccessToken: "test_token"}

	ctx = sessions.ContextWithToken(ctx, token)
	retrievedToken, err := sessions.OhAuthTokenFromContext(ctx)

	assert.NilError(t, err)
	assert.Check(t, is.Equal(retrievedToken, token))
}

func TestNewOhAuthTokenFromContextMissingToken(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	_, err := sessions.OhAuthTokenFromContext(ctx)

	assert.Error(t, err, "context missing Token")
}

func TestNewUserIDFromContextMissingSession(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	_, err := sessions.UserIDFromContext(ctx)

	assert.Check(t, is.ErrorIs(err, sessions.ErrInvalidSession))
}

func TestNewContextWithUserID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	userID := sessions.UserID("test_user")

	ctx = sessions.ContextWithUserID(ctx, userID)
	retrievedUserID, ok := sessions.ContextUserIDFromContext(ctx)

	assert.Check(t, ok)
	assert.Check(t, is.Equal(retrievedUserID, userID))
}

func TestNewContextWithUserIDEmptyUserID(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	userID := sessions.UserID("")

	ctx = sessions.ContextWithUserID(ctx, userID)
	retrievedUserID, ok := sessions.ContextUserIDFromContext(ctx)

	assert.Check(t, !ok)
	assert.Check(t, is.Equal(retrievedUserID, sessions.UserID("")))
}
