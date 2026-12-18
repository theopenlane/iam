package auth

import (
	"testing"

	"gotest.tools/v3/assert"
)

func TestGenerateOAuthState(t *testing.T) {
	first, err := GenerateOAuthState(8)
	assert.NilError(t, err)
	assert.Assert(t, first != "")

	second, err := GenerateOAuthState(8)
	assert.NilError(t, err)
	assert.Assert(t, second != "")
	assert.Assert(t, first != second)
}

func TestGenerateOAuthState_DefaultSize(t *testing.T) {
	state, err := GenerateOAuthState(0)
	assert.NilError(t, err)
	assert.Assert(t, state != "")
}
