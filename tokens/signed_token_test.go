package tokens_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/assert/opt"

	"github.com/theopenlane/iam/tokens"
)

const (
	// mintIssuer is the issuer bound into minted tokens
	mintIssuer = "https://auth.example.com"
	// mintAudience is the platform audience configured on the manager
	mintAudience = "https://api.example.com"
	// mintFederationAudience is a per-operation audience override for federation exchanges
	mintFederationAudience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider"
	// mintSubject is the subject bound into minted tokens
	mintSubject = "01JQZX9K8N7M6P5R4T3V2W1Y0Z"
	// mintRSAKeySize is the smallest RSA key size the signing key loader accepts
	mintRSAKeySize = 2048
)

// signedTokenManager builds a token manager signing with the supplied key
func signedTokenManager(t *testing.T, key crypto.Signer) *tokens.TokenManager {
	t.Helper()

	manager, err := tokens.NewWithKey(key, tokens.NewConfig(
		tokens.WithIssuer(mintIssuer),
		tokens.WithAudience(mintAudience),
	))
	assert.NilError(t, err)

	return manager
}

// parseSignedToken verifies the token signature and returns its claims and parsed token
func parseSignedToken(t *testing.T, signed string, key crypto.Signer) (jwt.MapClaims, *jwt.Token) {
	t.Helper()

	claims := jwt.MapClaims{}

	token, err := jwt.ParseWithClaims(signed, claims, func(*jwt.Token) (any, error) {
		return key.Public(), nil
	})
	assert.NilError(t, err)
	assert.Assert(t, token.Valid)

	return claims, token
}

// TestNewConfig verifies default stamping and option layering
func TestNewConfig(t *testing.T) {
	t.Parallel()

	conf := tokens.NewConfig(
		tokens.WithIssuer(mintIssuer),
		tokens.WithAudience(mintAudience),
	)

	assert.Check(t, is.DeepEqual(conf, tokens.Config{
		Issuer:          mintIssuer,
		Audience:        mintAudience,
		AccessDuration:  tokens.DefaultAccessDuration,
		RefreshDuration: tokens.DefaultRefreshDuration,
		RefreshOverlap:  tokens.DefaultRefreshOverlap,
		JWKSCacheTTL:    tokens.DefaultJWKSCacheTTL,
		GenerateKeys:    true,
	}))

	assert.NilError(t, conf.Validate())
}

// TestCreateSignedToken verifies config-derived minting on the token manager
func TestCreateSignedToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, mintRSAKeySize)
	assert.NilError(t, err)

	manager := signedTokenManager(t, key)

	t.Run("mints a verifiable token from the derived config", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(
			tokens.WithSubject(mintSubject),
			tokens.WithAudience(mintFederationAudience),
			tokens.WithAccessDuration(10*time.Minute),
			tokens.WithClaim("organization_id", mintSubject),
			tokens.WithRequiredAlgorithm(jwt.SigningMethodRS256.Alg()),
		)
		assert.NilError(t, err)

		claims, token := parseSignedToken(t, signed, key)

		assert.Check(t, is.Equal(token.Method.Alg(), jwt.SigningMethodRS256.Alg()))
		assert.Check(t, is.Equal(token.Header["kid"], manager.CurrentKeyID()))

		assert.Check(t, is.Equal(claims["iss"], mintIssuer))
		assert.Check(t, is.Equal(claims["aud"], mintFederationAudience))
		assert.Check(t, is.Equal(claims["sub"], mintSubject))
		assert.Check(t, is.Equal(claims["organization_id"], mintSubject))
		assert.Check(t, claims["jti"] != nil && claims["jti"] != "")

		expiry, err := claims.GetExpirationTime()
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual(expiry.Time, time.Now().Add(10*time.Minute), opt.TimeWithThreshold(time.Minute)))

		issued, err := claims.GetIssuedAt()
		assert.NilError(t, err)
		assert.Check(t, !issued.IsZero())

		notBefore, err := claims.GetNotBefore()
		assert.NilError(t, err)
		assert.Check(t, !notBefore.IsZero())
	})

	t.Run("defaults to the configured audience and access duration", func(t *testing.T) {
		signed, err := manager.CreateSignedToken()
		assert.NilError(t, err)

		claims, _ := parseSignedToken(t, signed, key)

		assert.Check(t, is.Equal(claims["aud"], mintAudience))

		_, hasSub := claims["sub"]
		assert.Check(t, !hasSub)

		expiry, err := claims.GetExpirationTime()
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual(expiry.Time, time.Now().Add(tokens.DefaultAccessDuration), opt.TimeWithThreshold(time.Minute)))
	})

	t.Run("registered claims always win over extra claims", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(
			tokens.WithSubject(mintSubject),
			tokens.WithClaim("iss", "https://evil.example.com"),
			tokens.WithClaim("sub", "01EVIL0000000000000000000"),
			tokens.WithClaim("exp", 0),
		)
		assert.NilError(t, err)

		claims, _ := parseSignedToken(t, signed, key)

		assert.Check(t, is.Equal(claims["iss"], mintIssuer))
		assert.Check(t, is.Equal(claims["sub"], mintSubject))
	})

	t.Run("per-operation claims never leak into later mints", func(t *testing.T) {
		_, err := manager.CreateSignedToken(tokens.WithClaim("organization_id", mintSubject))
		assert.NilError(t, err)

		signed, err := manager.CreateSignedToken()
		assert.NilError(t, err)

		claims, _ := parseSignedToken(t, signed, key)

		_, hasOrgID := claims["organization_id"]
		assert.Check(t, !hasOrgID)
	})

	t.Run("refuses to sign when the required algorithm does not match", func(t *testing.T) {
		_, edKey, keyErr := ed25519.GenerateKey(rand.Reader)
		assert.NilError(t, keyErr)

		_, err := signedTokenManager(t, edKey).CreateSignedToken(
			tokens.WithRequiredAlgorithm(jwt.SigningMethodRS256.Alg()),
		)
		assert.ErrorIs(t, err, tokens.ErrSigningAlgorithmMismatch)
	})
}

// TestVerifySignedToken verifies config-derived verification of minted tokens on the token manager
func TestVerifySignedToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, mintRSAKeySize)
	assert.NilError(t, err)

	manager := signedTokenManager(t, key)

	t.Run("returns the claims of a token minted for the same audience", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(
			tokens.WithSignedTokenUse(),
			tokens.WithSubject(mintSubject),
			tokens.WithAudience(mintFederationAudience),
			tokens.WithClaim("organization_id", mintSubject),
		)
		assert.NilError(t, err)

		claims, err := manager.VerifySignedToken(signed, tokens.WithAudience(mintFederationAudience))
		assert.NilError(t, err)

		assert.Check(t, is.Equal(claims["iss"], mintIssuer))
		assert.Check(t, is.Equal(claims["sub"], mintSubject))
		assert.Check(t, is.Equal(claims["organization_id"], mintSubject))
	})

	t.Run("defaults to the configured audience", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(tokens.WithSignedTokenUse())
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(signed)
		assert.NilError(t, err)
	})

	t.Run("rejects a different audience", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(tokens.WithSignedTokenUse(), tokens.WithAudience(mintFederationAudience))
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(signed)
		assert.ErrorIs(t, err, jwt.ErrTokenInvalidAudience)
	})

	t.Run("rejects a different issuer", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(tokens.WithSignedTokenUse())
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(signed, tokens.WithIssuer("https://other.example.com"))
		assert.ErrorIs(t, err, jwt.ErrTokenInvalidIssuer)
	})

	t.Run("rejects an expired token", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(tokens.WithSignedTokenUse(), tokens.WithAccessDuration(-time.Minute))
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(signed)
		assert.ErrorIs(t, err, jwt.ErrTokenExpired)
	})

	t.Run("token use claim cannot be overridden by an extra claim", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(tokens.WithSignedTokenUse(), tokens.WithClaim(tokens.SignedTokenUseClaim, "access"))
		assert.NilError(t, err)

		claims, err := manager.VerifySignedToken(signed)
		assert.NilError(t, err)

		assert.Check(t, is.Equal(claims[tokens.SignedTokenUseClaim], tokens.SignedTokenUse))
	})

	t.Run("rejects a token minted without the token use", func(t *testing.T) {
		signed, err := manager.CreateSignedToken()
		assert.NilError(t, err)

		claims, _ := parseSignedToken(t, signed, key)

		_, hasTokenUse := claims[tokens.SignedTokenUseClaim]
		assert.Check(t, !hasTokenUse)

		_, err = manager.VerifySignedToken(signed)
		assert.ErrorIs(t, err, tokens.ErrSignedTokenUseMismatch)
	})

	t.Run("rejects a token use set only by an extra claim", func(t *testing.T) {
		signed, err := manager.CreateSignedToken(tokens.WithClaim(tokens.SignedTokenUseClaim, tokens.SignedTokenUse))
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(signed)
		assert.ErrorIs(t, err, tokens.ErrSignedTokenUseMismatch)
	})

	t.Run("rejects access and refresh tokens", func(t *testing.T) {
		access, refresh, err := manager.CreateTokenPair(&tokens.Claims{UserID: mintSubject, OrgID: mintSubject})
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(access)
		assert.ErrorIs(t, err, tokens.ErrSignedTokenUseMismatch)

		// a refresh token is not valid until the access token nears expiry, so it is refused before the token use check
		_, err = manager.VerifySignedToken(refresh)
		assert.ErrorIs(t, err, jwt.ErrTokenNotValidYet)
	})

	t.Run("rejects impersonation tokens", func(t *testing.T) {
		impersonation, err := manager.CreateImpersonationToken(context.Background(), tokens.CreateImpersonationTokenOptions{
			ImpersonatorID: mintSubject,
			TargetUserID:   mintSubject,
			OrganizationID: mintSubject,
			Type:           "support",
		})
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(impersonation)
		assert.ErrorIs(t, err, tokens.ErrSignedTokenUseMismatch)
	})

	t.Run("rejects a token signed by another manager", func(t *testing.T) {
		otherKey, err := rsa.GenerateKey(rand.Reader, mintRSAKeySize)
		assert.NilError(t, err)

		signed, err := signedTokenManager(t, otherKey).CreateSignedToken(tokens.WithSignedTokenUse())
		assert.NilError(t, err)

		_, err = manager.VerifySignedToken(signed)
		assert.ErrorIs(t, err, tokens.ErrUnknownSigningKey)
	})
}
