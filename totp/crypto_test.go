package totp

import (
	"encoding/base64"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

func TestString(t *testing.T) {
	t.Parallel()

	samples := "abcdefghijklmnopqrstuv"

	for i := 0; i <= 10; i++ {
		ln := 50
		random, err := String(ln, samples)
		assert.NilError(t, err, "failed to generate random string")

		assert.Check(t, is.Len(random, 50), "incorrect character count")

		for _, v := range random {
			s := string(v)
			assert.Check(t, is.Contains(samples, s), "invalid character used in random string")
		}
	}
}

func TestStringB64(t *testing.T) {
	t.Parallel()

	b64str, err := StringB64(50)
	assert.NilError(t, err, "failed to generate random string")

	_, err = base64.StdEncoding.DecodeString(b64str)
	assert.NilError(t, err, "failed to decode base64 encoded string")
}

func TestOTPHash(t *testing.T) {
	t.Parallel()

	str := "the quick brown fox"
	hash, err := OTPHash(str)
	assert.NilError(t, err, "error generating hash")

	assert.Check(t, str != hash, "string not hashed")

	hash2, err := OTPHash(str)
	assert.NilError(t, err, "error generating hash")

	assert.Check(t, is.Equal(hash2, hash), "hashes do not match")
}
