package tokens_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/poll"

	"github.com/theopenlane/iam/tokens"
)

func TestJWKSCache(t *testing.T) {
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
		JWKSCacheTTL:    50 * time.Millisecond,
	}

	tm, err := tokens.NewWithKey(key1, conf)
	assert.NilError(t, err)

	t.Run("cache hit on subsequent calls", func(t *testing.T) {
		keys1, err := tm.Keys()
		assert.NilError(t, err)
		assert.Check(t, is.Equal(keys1.Len(), 1))

		keys2, err := tm.Keys()
		assert.NilError(t, err)
		assert.Check(t, is.Equal(keys2.Len(), 1))
	})

	t.Run("cache invalidates when key added", func(t *testing.T) {
		keys1, err := tm.Keys()
		assert.NilError(t, err)

		originalLen := keys1.Len()

		err = tm.AddSigningKeyWithID("new-key", key2)
		assert.NilError(t, err)

		keys2, err := tm.Keys()
		assert.NilError(t, err)
		assert.Check(t, is.Equal(keys2.Len(), originalLen+1))
	})

	t.Run("cache expires after TTL", func(t *testing.T) {
		keys1, err := tm.Keys()
		assert.NilError(t, err)
		assert.Check(t, keys1.Len() > 0)

		cached, err := tm.Keys()
		assert.NilError(t, err)
		assert.Check(t, cached == keys1)

		poll.WaitOn(t, jwksRebuilt(tm, keys1), poll.WithDelay(10*time.Millisecond), poll.WithTimeout(time.Second))
	})

	t.Run("cache invalidates when key removed", func(t *testing.T) {
		keys1, err := tm.Keys()
		assert.NilError(t, err)

		originalLen := keys1.Len()

		tm.RemoveSigningKeyByID("new-key")

		keys2, err := tm.Keys()
		assert.NilError(t, err)
		assert.Check(t, is.Equal(keys2.Len(), originalLen-1))
	})
}

func jwksRebuilt(tm *tokens.TokenManager, previous jwk.Set) poll.Check {
	return func(_ poll.LogT) poll.Result {
		keys, err := tm.Keys()
		if err != nil {
			return poll.Error(err)
		}

		if keys == previous {
			return poll.Continue("jwks still served from cache")
		}

		return poll.Compare(is.Equal(keys.Len(), previous.Len()))
	}
}

func TestJWKSCacheDefault(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "test-audience",
		Issuer:          "test-issuer",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 2 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(key, conf)
	assert.NilError(t, err)

	keys, err := tm.Keys()
	assert.NilError(t, err)
	assert.Check(t, is.Equal(keys.Len(), 1))
}

func TestKeysIncludeAlgorithm(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "test-audience",
		Issuer:          "test-issuer",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 2 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(edKey, conf)
	assert.NilError(t, err)

	edKID := tm.CurrentKeyID()
	assert.NilError(t, tm.AddSigningKeyWithID("rsa-key", rsaKey))

	keys, err := tm.Keys()
	assert.NilError(t, err)
	assert.Equal(t, keys.Len(), 2)

	expected := map[string]string{edKID: "EdDSA", "rsa-key": "RS256"}

	for i := range keys.Len() {
		key, ok := keys.Key(i)
		assert.Assert(t, ok)

		kid, ok := key.KeyID()
		assert.Assert(t, ok)

		alg, ok := key.Algorithm()
		assert.Assert(t, ok, "published JWK %s is missing alg", kid)
		assert.Check(t, is.Equal(alg.String(), expected[kid]))
	}
}
