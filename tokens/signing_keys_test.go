package tokens

import (
	"crypto/ed25519"
	"crypto/rsa"
	"io/fs"
	"testing"

	jwt "github.com/golang-jwt/jwt/v5"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestNewFileSigner(t *testing.T) {
	t.Parallel()

	signer, err := NewFileSigner("testdata/01GE6191AQTGMCJ9BN0QC3CCVG.pem")
	assert.NilError(t, err)

	_, ok := signer.Public().(ed25519.PublicKey)
	assert.Check(t, ok, "expected ed25519 public key")
}

func TestNewFileSignerRSA(t *testing.T) {
	t.Parallel()

	signer, err := NewFileSigner("testdata/rsa_2048_test.pem")
	assert.NilError(t, err)

	rsaPub, ok := signer.Public().(*rsa.PublicKey)
	assert.Assert(t, ok, "expected rsa public key")
	assert.Check(t, rsaPub.N.BitLen() >= 2048, "expected at least 2048-bit RSA key")
}

func TestNewFileSignerInvalidPath(t *testing.T) {
	t.Parallel()

	_, err := NewFileSigner("does-not-exist.pem")
	assert.Check(t, is.ErrorIs(err, fs.ErrNotExist))
}

func TestDetectSigningMethod(t *testing.T) {
	t.Parallel()

	t.Run("Ed25519 key detects EdDSA", func(t *testing.T) {
		signer, err := NewFileSigner("testdata/01GE6191AQTGMCJ9BN0QC3CCVG.pem")
		assert.NilError(t, err)

		method := signingMethodForKey(signer)
		assert.Check(t, is.Equal(method, jwt.SigningMethodEdDSA))
	})

	t.Run("RSA key detects RS256", func(t *testing.T) {
		signer, err := NewFileSigner("testdata/rsa_2048_test.pem")
		assert.NilError(t, err)

		method := signingMethodForKey(signer)
		assert.Check(t, is.Equal(method, jwt.SigningMethodRS256))
	})
}
