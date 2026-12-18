package auth

import (
	"context"
	"testing"

	"github.com/theopenlane/logx"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestWithCallerIdentity(t *testing.T) {
	t.Parallel()

	ctx := WithCaller(context.Background(), &Caller{
		SubjectID:      "user-1",
		SubjectEmail:   "user@example.com",
		OrganizationID: "org-1",
		Capabilities:   CapInternalOperation,
	})

	fields := logx.FieldsFromContext(WithCallerIdentity(ctx))

	assert.Check(t, is.Equal(fields[logx.FieldSubjectID], any("user-1")))
	assert.Check(t, is.Equal(fields[logx.FieldSubjectEmail], any("user@example.com")))
	assert.Check(t, is.Equal(fields[logx.FieldOrganizationID], any("org-1")))
	assert.Check(t, is.Equal(fields[logx.FieldCapabilities], any(CapInternalOperation)))
}

func TestWithCallerIdentityWithoutCaller(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	assert.Check(t, WithCallerIdentity(ctx) == ctx)
}
