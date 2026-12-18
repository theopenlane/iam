package github

import (
	"context"
	"testing"

	"github.com/google/go-github/v93/github"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestContextUser(t *testing.T) {
	t.Parallel()

	expectedUser := &github.User{
		ID:   new(int64(917408)),
		Name: new("Meow Meowingtonr"),
	}
	ctx := WithUser(context.Background(), expectedUser)
	user, err := UserFromContext(ctx)
	assert.Check(t, is.DeepEqual(user, expectedUser))
	assert.NilError(t, err)
}

func TestFailedContext(t *testing.T) {
	t.Parallel()

	user, err := UserFromContext(context.Background())
	assert.Check(t, is.Nil(user))
	assert.Error(t, err, "context missing github user")
}
