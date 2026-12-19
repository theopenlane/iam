package tokens_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/tokens"
)

func TestKeyLifecycle(t *testing.T) {
	_, key1, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	_, key2, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "test-audience",
		Issuer:          "test-issuer",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 2 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(key1, conf)
	assert.NilError(t, err)

	originalKID := tm.CurrentKeyID()

	err = tm.AddSigningKeyWithID("key2", key2)
	assert.NilError(t, err)

	t.Run("list active keys", func(t *testing.T) {
		active := tm.ListActiveKeys()
		assert.Check(t, is.Len(active, 2))
		assert.Check(t, is.Contains(active, originalKID))
		assert.Check(t, is.Contains(active, "key2"))
	})

	t.Run("deprecate key", func(t *testing.T) {
		err := tm.DeprecateKey(originalKID)
		assert.NilError(t, err)

		deprecated := tm.ListDeprecatedKeys()
		assert.Check(t, is.Len(deprecated, 1))
		assert.Check(t, is.Contains(deprecated, originalKID))

		active := tm.ListActiveKeys()
		assert.Check(t, is.Len(active, 1))
		assert.Check(t, is.Contains(active, "key2"))
	})

	t.Run("get key metadata", func(t *testing.T) {
		meta, err := tm.GetKeyMetadata(originalKID)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(meta.KeyID, originalKID))
		assert.Check(t, meta.IsDeprecated())
		assert.Check(t, !meta.IsActive())
		assert.Check(t, meta.DeprecatedAt != nil)
	})

	t.Run("revoke key", func(t *testing.T) {
		err := tm.RevokeKey(originalKID)
		assert.NilError(t, err)

		deprecated := tm.ListDeprecatedKeys()
		assert.Check(t, is.Len(deprecated, 0))
	})
}

func TestKeyRotation(t *testing.T) {
	_, key1, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "test-audience",
		Issuer:          "test-issuer",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 2 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(key1, conf)
	assert.NilError(t, err)

	originalKID := tm.CurrentKeyID()

	t.Run("should rotate based on age", func(t *testing.T) {
		shouldNotRotateYet := tm.ShouldRotate(1 * time.Millisecond)
		assert.Check(t, !shouldNotRotateYet, "key was just created, should not need rotation yet")

		time.Sleep(2 * time.Millisecond)

		shouldRotateNow := tm.ShouldRotate(1 * time.Millisecond)
		assert.Check(t, shouldRotateNow, "key is now older than max age")
	})

	t.Run("rotate keys", func(t *testing.T) {
		time.Sleep(2 * time.Millisecond)

		result, err := tm.RotateKeys(tokens.GenerateEd25519Key, 1*time.Hour)
		assert.NilError(t, err)
		assert.Check(t, result.NewKeyID != "")
		assert.Check(t, originalKID != result.NewKeyID)
		assert.Check(t, is.Contains(result.DeprecatedKeys, originalKID))
		assert.Check(t, is.Equal(tm.CurrentKeyID(), result.NewKeyID), "newly rotated key should be current")
	})

	t.Run("rotate with grace period expiry", func(t *testing.T) {
		currentKID := tm.CurrentKeyID()

		time.Sleep(10 * time.Millisecond)

		result, err := tm.RotateKeys(tokens.GenerateEd25519Key, 1*time.Millisecond)
		assert.NilError(t, err)

		assert.Check(t, result.NewKeyID != "")
		assert.Check(t, currentKID != result.NewKeyID, "should have created new key")
		assert.Check(t, is.Contains(result.DeprecatedKeys, currentKID), "previous current key should be deprecated")
		assert.Check(t, is.Len(result.RevokedKeys, 1), "original key should be revoked after grace period")
		assert.Check(t, is.Contains(result.RevokedKeys, originalKID), "original key should be in revoked list")
	})
}

func TestGenerateEd25519Key(t *testing.T) {
	kid, signer, err := tokens.GenerateEd25519Key()
	assert.NilError(t, err)
	assert.Check(t, kid != "")
	assert.Check(t, signer != nil)

	_, ok := signer.(ed25519.PrivateKey)
	assert.Check(t, ok, "expected ed25519.PrivateKey")
}
