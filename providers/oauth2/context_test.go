package oauth2

import (
	"context"
	"testing"

	"golang.org/x/oauth2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestContextState(t *testing.T) {
	t.Parallel()

	expectedState := "state"
	ctx := WithState(context.Background(), expectedState)
	state, err := StateFromContext(ctx)
	assert.Check(t, is.Equal(state, expectedState))
	assert.NilError(t, err)
}

func TestMissingState(t *testing.T) {
	t.Parallel()

	state, err := StateFromContext(context.Background())
	assert.Check(t, is.Equal(state, ""))
	assert.Check(t, is.ErrorIs(err, ErrContextMissingStateValue))
}

func TestContextToken(t *testing.T) {
	t.Parallel()

	expectedToken := &oauth2.Token{AccessToken: "access_token"}
	ctx := WithToken(context.Background(), expectedToken)
	token, err := TokenFromContext(ctx)
	assert.Check(t, is.Equal(token, expectedToken))
	assert.NilError(t, err)
}

func TestFailTokenContext(t *testing.T) {
	t.Parallel()

	token, err := TokenFromContext(context.Background())
	assert.Check(t, is.Nil(token))
	assert.Check(t, is.ErrorIs(err, ErrContextMissingToken))
}
