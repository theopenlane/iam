package tokens_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	jwt "github.com/golang-jwt/jwt/v5"
	"github.com/jwx-go/jwkfetch/v4"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/skip"

	"github.com/theopenlane/iam/tokens"
)

func TestJWKSValidator(t *testing.T) {
	// This is a long running test, skip if in short mode
	skip.If(t, testing.Short)

	// NOTE: this test requires the jwks.json fixture to use the same keys as the
	// testdata keys loaded from the PEM file fixtures.
	// Create access and refresh tokens to validate.
	tm, err := tokens.New(testTokenConfig())
	assert.NilError(t, err, "could not initialize token manager")

	claims := &tokens.Claims{
		Subject: "01H6PGFB4T34D4WWEXQMAGJNMK",
		UserID:  "Rusty Shackleford",
		OrgID:   "01H6PGFG71N0AFEVTK3NJB71T9",
	}

	atks, rtks, err := tm.CreateTokenPair(claims)
	assert.NilError(t, err, "could not create token pair")

	// Create a validator from a JWKS key set
	jwks, err := jwk.ParseFS(os.DirFS("testdata"), "jwks.json")
	assert.NilError(t, err, "could not read jwks from file")

	validator := tokens.NewJWKSValidator(jwks, "http://localhost:3000", "http://localhost:3001")

	parsedClaims, err := validator.Verify(atks)
	assert.NilError(t, err, "could not validate access token")
	assert.Check(t, is.DeepEqual(parsedClaims, claims))

	_, err = validator.Parse(rtks)
	assert.NilError(t, err, "could not parse refresh token")
}

func TestCachedJWKSValidator(t *testing.T) {
	// This is a long running test, skip if in short mode
	skip.If(t, testing.Short)

	// Create a test server that initially serves the partial_jwks.json file then
	// serves the jwks.json file from then on out.
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var (
			err  error
			path string
			f    *os.File
		)

		// Serve the partial_jwks.json file on the first request
		if requests == 0 {
			path = "testdata/partial_jwks.json"
		} else {
			path = "testdata/jwks.json"
		}

		if f, err = os.Open(path); err != nil {
			w.Header().Add("Content-Type", "text/plain")
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(err.Error())) // nolint: errcheck

			return
		}

		requests++

		w.Header().Add("Content-Type", "application/json")
		io.Copy(w, f) // nolint: errcheck
	}))

	defer srv.Close()

	// NOTE: this test requires the jwks.json fixture to use the same keys as the
	// testdata keys loaded from the PEM file fixtures.
	// Create access and refresh tokens to validate.
	tm, err := tokens.New(testTokenConfig())
	assert.NilError(t, err, "could not initialize token manager")

	claims := &tokens.Claims{
		Subject: "01H6PGFB4T34D4WWEXQMAGJNMK",
		UserID:  "Rusty Shackleford",
		OrgID:   "01H6PGFG71N0AFEVTK3NJB71T9",
	}

	atks, _, err := tm.CreateTokenPair(claims)
	assert.NilError(t, err, "could not create token pair")

	httprcclient := httprc.NewClient()

	// Create a new cached validator for testing
	cache, _ := jwkfetch.NewCache(context.Background(), httprcclient)
	cache.Register(context.Background(), srv.URL, jwkfetch.WithMinInterval(1*time.Minute)) // nolint: errcheck

	validator, err := tokens.NewCachedJWKSValidator(cache, srv.URL, "http://localhost:3000", "http://localhost:3001")
	assert.NilError(t, err, "could not create new cached JWKS validator")

	// The first attempt to validate the access token should fail since the
	// partial_jwks.json fixture does not have the keys that signed the token.
	_, err = validator.Verify(atks)
	assert.Error(t, err, "token is unverifiable: error while executing keyfunc: unknown signing key")

	// After refreshing the cache, the access token should be able to be verified.
	err = validator.Refresh(context.Background())
	assert.NilError(t, err, "cache refresh failed")

	actualClaims, err := validator.Verify(atks)
	assert.NilError(t, err, "should have been able to verify the access token")
	assert.Check(t, is.DeepEqual(actualClaims, claims))

	assert.NilError(t, validator.Shutdown(context.Background()), "could not shut down the cached validator")
}

func TestJWKSValidatorRejectsNonStringKid(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	tm, err := tokens.NewWithKey(key, tokens.Config{Audience: "aud", Issuer: "iss", AccessDuration: time.Hour, RefreshDuration: 2 * time.Hour, RefreshOverlap: -15 * time.Minute})
	assert.NilError(t, err)

	keys, err := tm.Keys()
	assert.NilError(t, err)

	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, &tokens.Claims{Audience: jwt.ClaimStrings{"aud"}, Issuer: "iss", ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))})
	token.Header["kid"] = 123

	signed, err := token.SignedString(key)
	assert.NilError(t, err)

	validator := tokens.NewJWKSValidator(keys, "aud", "iss")

	_, err = validator.Verify(signed)
	assert.Check(t, is.ErrorIs(err, tokens.ErrFailedParsingKid))
}
