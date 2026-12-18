package tokens_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/tokens"
)

func TestRedisTokenBlacklist(t *testing.T) {
	// Setup miniredis for testing
	mr, err := miniredis.Run()
	assert.NilError(t, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer client.Close()

	ctx := context.Background()

	t.Run("NewRedisTokenBlacklist", func(t *testing.T) {
		t.Run("with custom prefix", func(t *testing.T) {
			bl := tokens.NewRedisTokenBlacklist(client, "custom:prefix")
			assert.Check(t, bl != nil)
		})

		t.Run("with empty prefix uses default", func(t *testing.T) {
			bl := tokens.NewRedisTokenBlacklist(client, "")
			assert.Check(t, bl != nil)
		})
	})

	t.Run("Revoke", func(t *testing.T) {
		bl := tokens.NewRedisTokenBlacklist(client, "test:blacklist")

		t.Run("successful revocation", func(t *testing.T) {
			tokenID := "test-token-123"
			ttl := 1 * time.Hour

			err := bl.Revoke(ctx, tokenID, ttl)
			assert.NilError(t, err)

			// Verify token is in Redis
			key := "test:blacklist:" + tokenID
			exists := client.Exists(ctx, key).Val()
			assert.Check(t, is.Equal(exists, int64(1)))

			// Verify TTL is set
			duration := client.TTL(ctx, key).Val()
			assert.Check(t, duration > 59*time.Minute)
			assert.Check(t, duration <= 60*time.Minute)
		})

		t.Run("empty token ID returns error", func(t *testing.T) {
			err := bl.Revoke(ctx, "", 1*time.Hour)
			assert.Check(t, is.ErrorIs(err, tokens.ErrInvalidTokenID))
		})

		t.Run("zero TTL does nothing", func(t *testing.T) {
			tokenID := "expired-token"
			err := bl.Revoke(ctx, tokenID, 0)
			assert.NilError(t, err)

			// Verify token is NOT in Redis
			key := "test:blacklist:" + tokenID
			exists := client.Exists(ctx, key).Val()
			assert.Check(t, is.Equal(exists, int64(0)))
		})

		t.Run("negative TTL does nothing", func(t *testing.T) {
			tokenID := "expired-token-2"
			err := bl.Revoke(ctx, tokenID, -1*time.Hour)
			assert.NilError(t, err)

			// Verify token is NOT in Redis
			key := "test:blacklist:" + tokenID
			exists := client.Exists(ctx, key).Val()
			assert.Check(t, is.Equal(exists, int64(0)))
		})
	})

	t.Run("IsRevoked", func(t *testing.T) {
		bl := tokens.NewRedisTokenBlacklist(client, "test:blacklist")

		t.Run("revoked token returns true", func(t *testing.T) {
			tokenID := "revoked-token"
			// First revoke it
			err := bl.Revoke(ctx, tokenID, 1*time.Hour)
			assert.NilError(t, err)

			// Check if revoked
			revoked, err := bl.IsRevoked(ctx, tokenID)
			assert.NilError(t, err)
			assert.Check(t, revoked)
		})

		t.Run("non-revoked token returns false", func(t *testing.T) {
			tokenID := "valid-token"
			revoked, err := bl.IsRevoked(ctx, tokenID)
			assert.NilError(t, err)
			assert.Check(t, !revoked)
		})

		t.Run("empty token ID returns error", func(t *testing.T) {
			revoked, err := bl.IsRevoked(ctx, "")
			assert.Check(t, is.ErrorIs(err, tokens.ErrInvalidTokenID))
			assert.Check(t, !revoked)
		})

		t.Run("expired token returns false", func(t *testing.T) {
			tokenID := "expiring-token" //nolint:gosec
			// Use miniredis FastForward to simulate time passage
			err := bl.Revoke(ctx, tokenID, 1*time.Second)
			assert.NilError(t, err)

			// Verify it's initially revoked
			revoked, err := bl.IsRevoked(ctx, tokenID)
			assert.NilError(t, err)
			assert.Check(t, revoked)

			// Fast forward time in miniredis to expire the key
			mr.FastForward(2 * time.Second)

			// Check if revoked (should be expired now)
			revoked, err = bl.IsRevoked(ctx, tokenID)
			assert.NilError(t, err)
			assert.Check(t, !revoked)
		})
	})

	t.Run("Redis error handling", func(t *testing.T) {
		// Close Redis to simulate connection error
		mr.Close()

		bl := tokens.NewRedisTokenBlacklist(client, "test:blacklist")

		t.Run("Revoke returns Redis error", func(t *testing.T) {
			err := bl.Revoke(ctx, "test-token", 1*time.Hour)
			assert.Assert(t, err != nil)
			assert.Check(t, !errors.Is(err, tokens.ErrInvalidTokenID))
		})

		t.Run("IsRevoked returns Redis error", func(t *testing.T) {
			revoked, err := bl.IsRevoked(ctx, "test-token")
			assert.Assert(t, err != nil)
			assert.Check(t, !revoked)
			assert.Check(t, !errors.Is(err, tokens.ErrInvalidTokenID))
		})
	})
}

func TestNoOpTokenBlacklist(t *testing.T) {
	bl := tokens.NewNoOpTokenBlacklist()
	ctx := context.Background()

	t.Run("Revoke always succeeds", func(t *testing.T) {
		err := bl.Revoke(ctx, "any-token", 1*time.Hour)
		assert.NilError(t, err)

		err = bl.Revoke(ctx, "", 0)
		assert.NilError(t, err)
	})

	t.Run("IsRevoked always returns false", func(t *testing.T) {
		revoked, err := bl.IsRevoked(ctx, "any-token")
		assert.NilError(t, err)
		assert.Check(t, !revoked)

		revoked, err = bl.IsRevoked(ctx, "")
		assert.NilError(t, err)
		assert.Check(t, !revoked)
	})
}

func TestTokenBlacklistIntegration(t *testing.T) {
	// This test verifies the blacklist works correctly with concurrent operations
	mr, err := miniredis.Run()
	assert.NilError(t, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer client.Close()

	ctx := context.Background()
	bl := tokens.NewRedisTokenBlacklist(client, "concurrent:test")

	t.Run("concurrent revocations", func(t *testing.T) {
		tokenIDs := []string{"token1", "token2", "token3", "token4", "token5"}

		// Revoke tokens concurrently
		errCh := make(chan error, len(tokenIDs))

		for _, tokenID := range tokenIDs {
			go func(id string) {
				errCh <- bl.Revoke(ctx, id, 1*time.Hour)
			}(tokenID)
		}

		// Collect errors
		for range tokenIDs {
			err := <-errCh
			assert.NilError(t, err)
		}

		// Verify all tokens are revoked
		for _, tokenID := range tokenIDs {
			revoked, err := bl.IsRevoked(ctx, tokenID)
			assert.NilError(t, err)
			assert.Check(t, revoked)
		}
	})

	t.Run("concurrent checks", func(t *testing.T) {
		// Revoke a token
		tokenID := "concurrent-check-token"
		err := bl.Revoke(ctx, tokenID, 1*time.Hour)
		assert.NilError(t, err)

		// Check concurrently
		results := make(chan bool, 10)

		for range 10 {
			go func() {
				revoked, err := bl.IsRevoked(ctx, tokenID)
				assert.Check(t, err)

				results <- revoked
			}()
		}

		// All checks should return true
		for range 10 {
			assert.Check(t, <-results)
		}
	})
}

// BenchmarkRedisTokenBlacklist provides performance benchmarks
func BenchmarkRedisTokenBlacklist(b *testing.B) {
	mr, err := miniredis.Run()
	assert.NilError(b, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer client.Close()

	ctx := context.Background()
	bl := tokens.NewRedisTokenBlacklist(client, "bench:blacklist")

	b.Run("Revoke", func(b *testing.B) {
		b.ResetTimer()

		for i := 0; i < b.N; i++ {
			tokenID := fmt.Sprintf("token-%d", i)
			_ = bl.Revoke(ctx, tokenID, 1*time.Hour)
		}
	})

	b.Run("IsRevoked_Hit", func(b *testing.B) {
		// Setup: revoke a token
		tokenID := "bench-token"
		_ = bl.Revoke(ctx, tokenID, 1*time.Hour)

		b.ResetTimer()

		for i := 0; i < b.N; i++ {
			_, _ = bl.IsRevoked(ctx, tokenID)
		}
	})

	b.Run("IsRevoked_Miss", func(b *testing.B) {
		b.ResetTimer()

		for i := 0; i < b.N; i++ {
			tokenID := fmt.Sprintf("miss-token-%d", i)
			_, _ = bl.IsRevoked(ctx, tokenID)
		}
	})
}

func TestGeneralTokenBlacklist(t *testing.T) {
	// Setup Redis
	mr, err := miniredis.Run()
	assert.NilError(t, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer client.Close()

	// Setup TokenManager
	_, key, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "test-audience",
		Issuer:          "test-issuer",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 24 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(key, conf)
	assert.NilError(t, err)

	// Configure blacklist
	blacklist := tokens.NewRedisTokenBlacklist(client, "test:general")
	tm.WithBlacklist(blacklist)

	ctx := context.Background()

	t.Run("access token revocation", func(t *testing.T) {
		// Create claims
		claims := &tokens.Claims{
			UserID: "user-123",
			OrgID:  "org-456",
		}

		// Create access token
		accessTokenJWT, err := tm.CreateAccessToken(claims)
		assert.NilError(t, err)

		tokenString, err := tm.Sign(accessTokenJWT)
		assert.NilError(t, err)

		// Verify token works initially
		verifiedClaims, err := tm.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(verifiedClaims.UserID, "user-123"))
		assert.Check(t, verifiedClaims.ID != "")

		// Revoke the token using its JWT ID
		tokenID := verifiedClaims.ID
		err = tm.RevokeToken(ctx, tokenID, 30*time.Minute)
		assert.NilError(t, err)

		// Try to verify again (should fail now)
		_, err = tm.VerifyWithContext(ctx, tokenString)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))
	})

	t.Run("user suspension affects all tokens", func(t *testing.T) {
		userID := "user-789"

		// Create multiple tokens for the same user
		claims1 := &tokens.Claims{UserID: userID, OrgID: "org-456"}
		claims2 := &tokens.Claims{UserID: userID, OrgID: "org-789"}

		token1JWT, err := tm.CreateAccessToken(claims1)
		assert.NilError(t, err)
		token1String, err := tm.Sign(token1JWT)
		assert.NilError(t, err)

		token2JWT, err := tm.CreateAccessToken(claims2)
		assert.NilError(t, err)
		token2String, err := tm.Sign(token2JWT)
		assert.NilError(t, err)

		// Verify both tokens work initially
		_, err = tm.VerifyWithContext(ctx, token1String)
		assert.NilError(t, err)
		_, err = tm.VerifyWithContext(ctx, token2String)
		assert.NilError(t, err)

		// Suspend the user
		err = tm.SuspendUser(ctx, userID, 1*time.Hour)
		assert.NilError(t, err)

		// Both tokens should now be invalid
		_, err = tm.VerifyWithContext(ctx, token1String)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))

		_, err = tm.VerifyWithContext(ctx, token2String)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))
	})

	t.Run("refresh token revocation", func(t *testing.T) {
		// Create access token first
		claims := &tokens.Claims{
			UserID: "user-456",
			OrgID:  "org-789",
		}
		// Set Subject for proper token creation
		claims.Subject = "user-456"

		accessTokenJWT, err := tm.CreateAccessToken(claims)
		assert.NilError(t, err)

		// Create refresh token from access token
		refreshTokenJWT, err := tm.CreateRefreshToken(accessTokenJWT)
		assert.NilError(t, err)

		refreshTokenString, err := tm.Sign(refreshTokenJWT)
		assert.NilError(t, err)

		// Parse refresh token
		verifiedClaims, err := tm.Parse(refreshTokenString)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(verifiedClaims.Subject, "user-456"))
		assert.Check(t, verifiedClaims.ID != "")

		// Revoke the refresh token
		err = tm.RevokeToken(ctx, verifiedClaims.ID, 1*time.Hour)
		assert.NilError(t, err)

		// Try to parse and check blacklist manually since refresh token may not be valid yet
		parsedClaims, err := tm.Parse(refreshTokenString)
		assert.NilError(t, err)

		// Check if the token ID is blacklisted directly
		revoked, err := blacklist.IsRevoked(ctx, parsedClaims.ID)
		assert.NilError(t, err)
		assert.Check(t, revoked, "refresh token should be revoked")
	})

	t.Run("expired blacklist entries allow token validation", func(t *testing.T) {
		claims := &tokens.Claims{
			UserID: "user-expiry-test",
			OrgID:  "org-456",
		}

		accessTokenJWT, err := tm.CreateAccessToken(claims)
		assert.NilError(t, err)

		tokenString, err := tm.Sign(accessTokenJWT)
		assert.NilError(t, err)

		verifiedClaims, err := tm.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)

		// Revoke with short TTL
		err = tm.RevokeToken(ctx, verifiedClaims.ID, 1*time.Second)
		assert.NilError(t, err)

		// Verify it's initially revoked
		_, err = tm.VerifyWithContext(ctx, tokenString)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))

		// Fast forward time in miniredis to expire the blacklist entry
		mr.FastForward(2 * time.Second)

		// Should work again since blacklist entry expired
		_, err = tm.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)
	})

	t.Run("user suspension expiry", func(t *testing.T) {
		userID := "user-suspension-expiry"
		claims := &tokens.Claims{UserID: userID, OrgID: "org-456"}

		tokenJWT, err := tm.CreateAccessToken(claims)
		assert.NilError(t, err)
		tokenString, err := tm.Sign(tokenJWT)
		assert.NilError(t, err)

		// Suspend user with short TTL
		err = tm.SuspendUser(ctx, userID, 1*time.Second)
		assert.NilError(t, err)

		// Verify token is initially invalid due to suspension
		_, err = tm.VerifyWithContext(ctx, tokenString)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))

		// Fast forward time to expire suspension
		mr.FastForward(2 * time.Second)

		// Token should work again since suspension expired
		_, err = tm.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)
	})

	t.Run("no blacklist configured", func(t *testing.T) {
		// Create TokenManager without blacklist
		tmNoBlacklist, err := tokens.NewWithKey(key, conf)
		assert.NilError(t, err)

		claims := &tokens.Claims{UserID: "user-no-blacklist", OrgID: "org-456"}

		tokenJWT, err := tmNoBlacklist.CreateAccessToken(claims)
		assert.NilError(t, err)
		tokenString, err := tmNoBlacklist.Sign(tokenJWT)
		assert.NilError(t, err)

		verifiedClaims, err := tmNoBlacklist.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)

		// Try to revoke; without a functional blacklist this surfaces an error rather than
		// silently succeeding, but the token remains valid since the revocation had no effect
		err = tmNoBlacklist.RevokeToken(ctx, verifiedClaims.ID, 30*time.Minute)
		assert.Check(t, is.ErrorIs(err, tokens.ErrRevocationNotConfigured))

		// Token should still work since no blacklist
		_, err = tmNoBlacklist.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)

		// Try to suspend user; same as revoke, this surfaces an error without a functional blacklist
		err = tmNoBlacklist.SuspendUser(ctx, "user-no-blacklist", 30*time.Minute)
		assert.Check(t, is.ErrorIs(err, tokens.ErrRevocationNotConfigured))

		// Token should still work since no blacklist
		_, err = tmNoBlacklist.VerifyWithContext(ctx, tokenString)
		assert.NilError(t, err)
	})
}

func TestTokenBlacklistUserSuspension(t *testing.T) {
	// Setup Redis
	mr, err := miniredis.Run()
	assert.NilError(t, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})
	defer client.Close()

	ctx := context.Background()
	bl := tokens.NewRedisTokenBlacklist(client, "test:user")

	t.Run("user suspension operations", func(t *testing.T) {
		userID := "test-user-123"

		// Initially not suspended
		suspended, err := bl.IsUserRevoked(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, !suspended)

		// Suspend user
		err = bl.RevokeAllForUser(ctx, userID, 1*time.Hour)
		assert.NilError(t, err)

		// Check suspension status
		suspended, err = bl.IsUserRevoked(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, suspended)
	})

	t.Run("empty user ID validation", func(t *testing.T) {
		err := bl.RevokeAllForUser(ctx, "", 1*time.Hour)
		assert.Check(t, is.ErrorIs(err, tokens.ErrInvalidTokenID))

		suspended, err := bl.IsUserRevoked(ctx, "")
		assert.Check(t, is.ErrorIs(err, tokens.ErrInvalidTokenID))
		assert.Check(t, !suspended)
	})

	t.Run("zero TTL handling", func(t *testing.T) {
		userID := "test-user-zero-ttl"

		err := bl.RevokeAllForUser(ctx, userID, 0)
		assert.NilError(t, err)

		// Should not be suspended since TTL was zero
		suspended, err := bl.IsUserRevoked(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, !suspended)
	})
}

func TestRevokeIssuedBefore(t *testing.T) {
	mr, err := miniredis.Run()
	assert.NilError(t, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer client.Close()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "test-audience",
		Issuer:          "test-issuer",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 24 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	ctx := context.Background()
	userID := "user-cutoff"

	bl := tokens.NewRedisTokenBlacklist(client, "test:cutoff")

	newToken := func(tm *tokens.TokenManager) string {
		jwtTok, err := tm.CreateAccessToken(&tokens.Claims{UserID: userID, OrgID: "org"})
		assert.NilError(t, err)

		s, err := tm.Sign(jwtTok)
		assert.NilError(t, err)

		return s
	}

	t.Run("stores and reads the cutoff", func(t *testing.T) {
		_, ok, err := bl.RevokedBefore(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, !ok)

		cutoff := time.Unix(1_700_000_000, 0)
		assert.NilError(t, bl.RevokeIssuedBefore(ctx, userID, cutoff, time.Hour))

		got, ok, err := bl.RevokedBefore(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, ok)
		assert.Check(t, cutoff.Equal(got))

		mr.FastForward(2 * time.Hour)

		_, ok, err = bl.RevokedBefore(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, !ok)
	})

	t.Run("invalid inputs", func(t *testing.T) {
		assert.Check(t, is.ErrorIs(bl.RevokeIssuedBefore(ctx, "", time.Now(), time.Hour), tokens.ErrInvalidTokenID))

		_, _, err := bl.RevokedBefore(ctx, "")
		assert.Check(t, is.ErrorIs(err, tokens.ErrInvalidTokenID))

		assert.NilError(t, bl.RevokeIssuedBefore(ctx, "ttl-zero", time.Now(), 0))

		_, ok, err := bl.RevokedBefore(ctx, "ttl-zero")
		assert.NilError(t, err)
		assert.Check(t, !ok)
	})

	t.Run("no-op blacklist reports not revoked", func(t *testing.T) {
		noop := tokens.NewNoOpTokenBlacklist()
		assert.NilError(t, noop.RevokeIssuedBefore(ctx, userID, time.Now(), time.Hour))

		cutoff, ok, err := noop.RevokedBefore(ctx, userID)
		assert.NilError(t, err)
		assert.Check(t, !ok)
		assert.Check(t, cutoff.IsZero())
	})

	t.Run("token manager without blacklist", func(t *testing.T) {
		tm, err := tokens.NewWithKey(key, conf)
		assert.NilError(t, err)

		err = tm.RevokeUserTokensIssuedBefore(ctx, userID, time.Now())
		assert.Check(t, is.ErrorIs(err, tokens.ErrRevocationNotConfigured))
	})

	t.Run("an unreadable cutoff value is returned as an error", func(t *testing.T) {
		assert.NilError(t, mr.Set("test:cutoff:cutoff:corrupt", "not-a-timestamp"))

		_, ok, err := bl.RevokedBefore(ctx, "corrupt")
		assert.Check(t, is.ErrorIs(err, strconv.ErrSyntax))
		assert.Check(t, !ok)
	})

	t.Run("validator fails open when the cutoff cannot be read", func(t *testing.T) {
		tm, err := tokens.NewWithKey(key, conf)
		assert.NilError(t, err)

		tm.WithBlacklist(tokens.NewRedisTokenBlacklist(client, "test:failopen"))

		assert.NilError(t, mr.Set("test:failopen:cutoff:"+userID, "not-a-timestamp"))

		_, err = tm.VerifyWithContext(ctx, newToken(tm))
		assert.NilError(t, err)
	})

	t.Run("validator matches the cutoff by subject when the token carries no user id", func(t *testing.T) {
		tm, err := tokens.NewWithKey(key, conf)
		assert.NilError(t, err)

		tm.WithBlacklist(tokens.NewRedisTokenBlacklist(client, "test:subject"))

		jwtTok, err := tm.CreateAccessToken(&tokens.Claims{Subject: "subject-only"})
		assert.NilError(t, err)

		token, err := tm.Sign(jwtTok)
		assert.NilError(t, err)

		claims, err := tm.VerifyWithContext(ctx, token)
		assert.NilError(t, err)

		assert.NilError(t, tm.RevokeUserTokensIssuedBefore(ctx, "subject-only", claims.IssuedAt.Add(time.Second)))

		_, err = tm.VerifyWithContext(ctx, token)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))
	})

	t.Run("validator rejects tokens issued before the cutoff end to end", func(t *testing.T) {
		tm, err := tokens.NewWithKey(key, conf)
		assert.NilError(t, err)

		tm.WithBlacklist(tokens.NewRedisTokenBlacklist(client, "test:e2e"))

		token := newToken(tm)

		claims, err := tm.VerifyWithContext(ctx, token)
		assert.NilError(t, err)

		issuedAt := claims.IssuedAt.Time

		// a token issued in the cutoff second itself stays valid, as does one issued after the cutoff
		assert.NilError(t, tm.RevokeUserTokensIssuedBefore(ctx, userID, issuedAt))

		_, err = tm.VerifyWithContext(ctx, token)
		assert.NilError(t, err)

		// a cutoff one second later invalidates it
		assert.NilError(t, tm.RevokeUserTokensIssuedBefore(ctx, userID, issuedAt.Add(time.Second)))

		_, err = tm.VerifyWithContext(ctx, token)
		assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))
	})
}
