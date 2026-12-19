package google

import (
	"context"
	"testing"

	google "google.golang.org/api/oauth2/v2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestContextUser(t *testing.T) {
	t.Parallel()

	expectedUserinfo := &google.Userinfo{Id: "42", Name: "Google User"}
	ctx := WithUser(context.Background(), expectedUserinfo)
	user, err := UserFromContext(ctx)
	assert.Check(t, is.DeepEqual(user, expectedUserinfo))
	assert.NilError(t, err)
}

func TestFailGettingContext(t *testing.T) {
	t.Parallel()

	user, err := UserFromContext(context.Background())
	assert.Check(t, is.Nil(user))
	assert.Error(t, err, "context missing google user")
}
