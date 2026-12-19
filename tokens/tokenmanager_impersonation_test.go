package tokens_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/redis/go-redis/v9"
	"github.com/theopenlane/utils/ulids"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/assert/opt"

	"github.com/theopenlane/iam/tokens"
)

func newTestKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	return key
}

func setupTestTokenManager(t *testing.T) *tokens.TokenManager {
	conf := tokens.Config{
		Audience:        "https://api.example.com",
		Issuer:          "https://auth.example.com",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 24 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(newTestKey(t), conf)
	assert.NilError(t, err)

	return tm
}

func expectedImpersonationClaims(opts tokens.CreateImpersonationTokenOptions) *tokens.ImpersonationClaims {
	return &tokens.ImpersonationClaims{
		Issuer:            "https://auth.example.com",
		Subject:           opts.TargetUserID,
		Audience:          jwt.ClaimStrings{"https://api.example.com"},
		UserID:            opts.TargetUserID,
		OrgID:             opts.OrganizationID,
		ImpersonatorID:    opts.ImpersonatorID,
		ImpersonatorEmail: opts.ImpersonatorEmail,
		Type:              opts.Type,
		Reason:            opts.Reason,
		TargetUserEmail:   opts.TargetUserEmail,
		OriginalToken:     opts.OriginalToken,
	}
}

var ignoreGeneratedImpersonationFields = cmpopts.IgnoreFields(tokens.ImpersonationClaims{}, "ID", "SessionID", "IssuedAt", "ExpiresAt", "NotBefore")

func TestTokenManager_CreateImpersonationToken(t *testing.T) {
	tm := setupTestTokenManager(t)
	ctx := context.Background()

	tests := []struct {
		name    string
		opts    tokens.CreateImpersonationTokenOptions
		wantErr bool
		verify  func(t *testing.T, token string, opts tokens.CreateImpersonationTokenOptions)
	}{
		{
			name: "valid support impersonation token",
			opts: tokens.CreateImpersonationTokenOptions{
				ImpersonatorID:    ulids.New().String(),
				ImpersonatorEmail: "support@example.com",
				TargetUserID:      ulids.New().String(),
				TargetUserEmail:   "user@example.com",
				OrganizationID:    ulids.New().String(),
				Type:              "support",
				Reason:            "debugging user issue",
				OriginalToken:     "original-token",
			},
			wantErr: false,
			verify: func(t *testing.T, token string, opts tokens.CreateImpersonationTokenOptions) {
				// Parse the token without validation to check claims
				claims := &tokens.ImpersonationClaims{}
				parser := jwt.NewParser()
				_, _, err := parser.ParseUnverified(token, claims)
				assert.NilError(t, err)

				assert.Check(t, is.DeepEqual(claims, expectedImpersonationClaims(opts), ignoreGeneratedImpersonationFields))
				assert.Check(t, claims.SessionID != "")
				assert.Check(t, claims.ID != "")
				assert.Check(t, is.Equal(claims.ID, claims.SessionID))
			},
		},
		{
			name: "job impersonation with custom duration",
			opts: tokens.CreateImpersonationTokenOptions{
				ImpersonatorID:    ulids.New().String(),
				ImpersonatorEmail: "job@example.com",
				TargetUserID:      ulids.New().String(),
				TargetUserEmail:   "user@example.com",
				OrganizationID:    ulids.New().String(),
				Type:              "job",
				Reason:            "async processing",
				Duration:          48 * time.Hour,
			},
			wantErr: false,
			verify: func(t *testing.T, token string, _ tokens.CreateImpersonationTokenOptions) {
				claims := &tokens.ImpersonationClaims{}
				parser := jwt.NewParser()
				_, _, err := parser.ParseUnverified(token, claims)
				assert.NilError(t, err)

				// Check duration was applied correctly
				expectedExpiry := time.Now().Add(48 * time.Hour)
				assert.Check(t, is.DeepEqual(claims.ExpiresAt.Time, expectedExpiry, opt.TimeWithThreshold(5*time.Second)))
			},
		},
		{
			name: "admin impersonation with default duration",
			opts: tokens.CreateImpersonationTokenOptions{
				ImpersonatorID:    ulids.New().String(),
				ImpersonatorEmail: "admin@example.com",
				TargetUserID:      ulids.New().String(),
				TargetUserEmail:   "user@example.com",
				OrganizationID:    ulids.New().String(),
				Type:              "admin",
				Reason:            "administrative action",
				// Duration not set, should default to 1 hour
			},
			wantErr: false,
			verify: func(t *testing.T, token string, _ tokens.CreateImpersonationTokenOptions) {
				claims := &tokens.ImpersonationClaims{}
				parser := jwt.NewParser()
				_, _, err := parser.ParseUnverified(token, claims)
				assert.NilError(t, err)

				// Check default duration was applied (15 minutes for admin)
				expectedExpiry := time.Now().Add(15 * time.Minute)
				assert.Check(t, is.DeepEqual(claims.ExpiresAt.Time, expectedExpiry, opt.TimeWithThreshold(5*time.Second)))
			},
		},
		{
			name: "unknown type with default duration",
			opts: tokens.CreateImpersonationTokenOptions{
				ImpersonatorID:    ulids.New().String(),
				ImpersonatorEmail: "unknown@example.com",
				TargetUserID:      ulids.New().String(),
				TargetUserEmail:   "user@example.com",
				Type:              "custom",
				Reason:            "custom action",
			},
			wantErr: false,
			verify: func(t *testing.T, token string, _ tokens.CreateImpersonationTokenOptions) {
				claims := &tokens.ImpersonationClaims{}
				parser := jwt.NewParser()
				_, _, err := parser.ParseUnverified(token, claims)
				assert.NilError(t, err)

				// Check default duration was applied (15 minutes for unknown)
				expectedExpiry := time.Now().Add(15 * time.Minute)
				assert.Check(t, is.DeepEqual(claims.ExpiresAt.Time, expectedExpiry, opt.TimeWithThreshold(5*time.Second)))
			},
		},
		{
			name: "support impersonation with default duration",
			opts: tokens.CreateImpersonationTokenOptions{
				ImpersonatorID:    ulids.New().String(),
				ImpersonatorEmail: "support@example.com",
				TargetUserID:      ulids.New().String(),
				TargetUserEmail:   "user@example.com",
				Type:              "support",
				Reason:            "support request",
				// Duration not set, should default to 4 hours
			},
			wantErr: false,
			verify: func(t *testing.T, token string, _ tokens.CreateImpersonationTokenOptions) {
				claims := &tokens.ImpersonationClaims{}
				parser := jwt.NewParser()
				_, _, err := parser.ParseUnverified(token, claims)
				assert.NilError(t, err)

				// Check default duration was applied (30 minutes for support)
				expectedExpiry := time.Now().Add(30 * time.Minute)
				assert.Check(t, is.DeepEqual(claims.ExpiresAt.Time, expectedExpiry, opt.TimeWithThreshold(5*time.Second)))
			},
		},
		{
			name: "job impersonation with default duration",
			opts: tokens.CreateImpersonationTokenOptions{
				ImpersonatorID:    ulids.New().String(),
				ImpersonatorEmail: "job@example.com",
				TargetUserID:      ulids.New().String(),
				TargetUserEmail:   "user@example.com",
				Type:              "job",
				Reason:            "background processing",
				// Duration not set, should default to 24 hours
			},
			wantErr: false,
			verify: func(t *testing.T, token string, _ tokens.CreateImpersonationTokenOptions) {
				claims := &tokens.ImpersonationClaims{}
				parser := jwt.NewParser()
				_, _, err := parser.ParseUnverified(token, claims)
				assert.NilError(t, err)

				// Check default duration was applied (2 hours for job)
				expectedExpiry := time.Now().Add(2 * time.Hour)
				assert.Check(t, is.DeepEqual(claims.ExpiresAt.Time, expectedExpiry, opt.TimeWithThreshold(5*time.Second)))
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := tm.CreateImpersonationToken(ctx, tt.opts)
			if tt.wantErr {
				assert.Assert(t, err != nil)
				return
			}

			assert.NilError(t, err)
			assert.Check(t, token != "")

			if tt.verify != nil {
				tt.verify(t, token, tt.opts)
			}
		})
	}
}

func TestTokenManager_ValidateImpersonationToken(t *testing.T) {
	tm := setupTestTokenManager(t)
	ctx := context.Background()

	// Create a valid token for testing
	validOpts := tokens.CreateImpersonationTokenOptions{
		ImpersonatorID:    ulids.New().String(),
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      ulids.New().String(),
		TargetUserEmail:   "user@example.com",
		OrganizationID:    ulids.New().String(),
		Type:              "support",
		Reason:            "debugging",
		Duration:          1 * time.Hour,
	}

	validToken, err := tm.CreateImpersonationToken(ctx, validOpts)
	assert.NilError(t, err)

	tests := []struct {
		name      string
		token     string
		setupFunc func() string
		wantErr   error
		verify    func(t *testing.T, claims *tokens.ImpersonationClaims)
	}{
		{
			name:  "valid token",
			token: validToken,
			verify: func(t *testing.T, claims *tokens.ImpersonationClaims) {
				assert.Check(t, is.Equal(claims.ImpersonatorID, validOpts.ImpersonatorID))
				assert.Check(t, is.Equal(claims.UserID, validOpts.TargetUserID))
				assert.Check(t, is.Equal(claims.Type, validOpts.Type))
			},
		},
		{ //nolint:gosec // obviously not a real token
			name:    "malformed token",
			token:   "not.a.valid.token",
			wantErr: jwt.ErrTokenMalformed,
		},
		{
			name:    "empty token",
			token:   "",
			wantErr: jwt.ErrTokenMalformed,
		},
		{
			name: "token with wrong signature",
			setupFunc: func() string {
				// Create a different key to sign with
				_, differentKey, err := ed25519.GenerateKey(rand.Reader)
				assert.NilError(t, err)

				wrongConf := tokens.Config{
					Audience:        "https://api.example.com",
					Issuer:          "https://auth.example.com",
					AccessDuration:  1 * time.Hour,
					RefreshDuration: 24 * time.Hour,
					RefreshOverlap:  -15 * time.Minute,
				}

				wrongTM, err := tokens.NewWithKey(differentKey, wrongConf)
				assert.NilError(t, err)

				token, err := wrongTM.CreateImpersonationToken(ctx, validOpts)
				assert.NilError(t, err)

				return token
			},
			wantErr: tokens.ErrUnknownSigningKey,
		},
		{
			name: "expired token",
			setupFunc: func() string {
				expiredOpts := validOpts
				expiredOpts.Duration = -1 * time.Hour // Already expired

				token, err := tm.CreateImpersonationToken(ctx, expiredOpts)
				assert.NilError(t, err)

				return token
			},
			wantErr: jwt.ErrTokenExpired,
		},
		{
			name: "token missing impersonation type",
			setupFunc: func() string {
				// Create claims without type
				claims := &tokens.ImpersonationClaims{
					IssuedAt:       jwt.NewNumericDate(time.Now()),
					ExpiresAt:      jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
					Issuer:         tm.Config().Issuer,
					Audience:       jwt.ClaimStrings{tm.Config().Audience},
					ImpersonatorID: "test",
					UserID:         "test",
					// Type is missing
				}

				token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
				tokenString, err := tm.Sign(token)
				assert.NilError(t, err)

				return tokenString
			},
			wantErr: tokens.ErrMissingImpersonationType,
		},
		{
			name: "token missing impersonator ID",
			setupFunc: func() string {
				claims := &tokens.ImpersonationClaims{
					IssuedAt:  jwt.NewNumericDate(time.Now()),
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
					Issuer:    tm.Config().Issuer,
					Audience:  jwt.ClaimStrings{tm.Config().Audience},
					Type:      "support",
					UserID:    "test",
					// ImpersonatorID is missing
				}

				token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
				tokenString, err := tm.Sign(token)
				assert.NilError(t, err)

				return tokenString
			},
			wantErr: tokens.ErrMissingImpersonatorID,
		},
		{
			name: "token missing target user ID",
			setupFunc: func() string {
				claims := &tokens.ImpersonationClaims{
					IssuedAt:       jwt.NewNumericDate(time.Now()),
					ExpiresAt:      jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
					Issuer:         tm.Config().Issuer,
					Audience:       jwt.ClaimStrings{tm.Config().Audience},
					Type:           "support",
					ImpersonatorID: "test",
					// UserID is missing
				}

				token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
				tokenString, err := tm.Sign(token)
				assert.NilError(t, err)

				return tokenString
			},
			wantErr: tokens.ErrMissingTargetUserID,
		},
		{
			name: "token with invalid audience",
			setupFunc: func() string {
				claims := &tokens.ImpersonationClaims{
					IssuedAt:       jwt.NewNumericDate(time.Now()),
					ExpiresAt:      jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
					Issuer:         tm.Config().Issuer,
					Audience:       jwt.ClaimStrings{"https://wrong.example.com"},
					Type:           "support",
					ImpersonatorID: "test",
					UserID:         "test",
				}

				token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
				tokenString, err := tm.Sign(token)
				assert.NilError(t, err)

				return tokenString
			},
			wantErr: jwt.ErrTokenInvalidAudience,
		},
		{
			name: "token with invalid issuer",
			setupFunc: func() string {
				claims := &tokens.ImpersonationClaims{
					IssuedAt:       jwt.NewNumericDate(time.Now()),
					ExpiresAt:      jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
					Issuer:         "https://wrong-issuer.example.com",
					Audience:       jwt.ClaimStrings{tm.Config().Audience},
					Type:           "support",
					ImpersonatorID: "test",
					UserID:         "test",
				}

				token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
				tokenString, err := tm.Sign(token)
				assert.NilError(t, err)

				return tokenString
			},
			wantErr: jwt.ErrTokenInvalidIssuer,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token := tt.token
			if tt.setupFunc != nil {
				token = tt.setupFunc()
			}

			claims, err := tm.ValidateImpersonationToken(ctx, token)
			if tt.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tt.wantErr))

				return
			}

			assert.NilError(t, err)
			assert.Assert(t, claims != nil)

			if tt.verify != nil {
				tt.verify(t, claims)
			}
		})
	}
}

func TestTokenManager_ImpersonationTokenLifecycle(t *testing.T) {
	tm := setupTestTokenManager(t)
	ctx := context.Background()

	// Test full lifecycle: create and validate
	opts := tokens.CreateImpersonationTokenOptions{
		ImpersonatorID:    ulids.New().String(),
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      ulids.New().String(),
		TargetUserEmail:   "user@example.com",
		OrganizationID:    ulids.New().String(),
		Type:              "support",
		Reason:            "debugging issue #123",
		Duration:          2 * time.Hour,
		OriginalToken:     "original-auth-token",
	}

	// Create token
	token, err := tm.CreateImpersonationToken(ctx, opts)
	assert.NilError(t, err)
	assert.Check(t, token != "")

	// Validate token
	claims, err := tm.ValidateImpersonationToken(ctx, token)
	assert.NilError(t, err)
	assert.Assert(t, claims != nil)

	// Verify all claims match
	assert.Check(t, is.DeepEqual(claims, expectedImpersonationClaims(opts), ignoreGeneratedImpersonationFields))

	// Test parsed IDs
	assert.Check(t, is.Equal(claims.ParseUserID().String(), opts.TargetUserID))
	assert.Check(t, is.Equal(claims.ParseOrgID().String(), opts.OrganizationID))
	assert.Check(t, is.Equal(claims.ParseImpersonatorID().String(), opts.ImpersonatorID))

	// Test type checking
	assert.Check(t, claims.IsSupportImpersonation())
	assert.Check(t, !claims.IsJobImpersonation())
	assert.Check(t, !claims.IsAdminImpersonation())
}

func TestTokenManager_ImpersonationTokenWithDifferentKeyIDs(t *testing.T) {
	// Test token validation with multiple keys (key rotation scenario)
	_, key1, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	_, key2, err := ed25519.GenerateKey(rand.Reader)
	assert.NilError(t, err)

	conf := tokens.Config{
		Audience:        "https://api.example.com",
		Issuer:          "https://auth.example.com",
		AccessDuration:  1 * time.Hour,
		RefreshDuration: 24 * time.Hour,
		RefreshOverlap:  -15 * time.Minute,
	}

	tm, err := tokens.NewWithKey(key1, conf)
	assert.NilError(t, err)

	// Add second key
	keyID := ulids.New()
	assert.NilError(t, tm.AddSigningKey(keyID, key2))

	ctx := context.Background()
	opts := tokens.CreateImpersonationTokenOptions{
		ImpersonatorID:    ulids.New().String(),
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      ulids.New().String(),
		TargetUserEmail:   "user@example.com",
		Type:              "support",
		Reason:            "test",
	}

	// Create token with first key
	token1, err := tm.CreateImpersonationToken(ctx, opts)
	assert.NilError(t, err)

	// Switch to second key
	err = tm.UseSigningKey(keyID)
	assert.NilError(t, err)

	// Create token with second key
	token2, err := tm.CreateImpersonationToken(ctx, opts)
	assert.NilError(t, err)

	// Both tokens should validate successfully
	claims1, err := tm.ValidateImpersonationToken(ctx, token1)
	assert.NilError(t, err)
	assert.Check(t, claims1 != nil)

	claims2, err := tm.ValidateImpersonationToken(ctx, token2)
	assert.NilError(t, err)
	assert.Check(t, claims2 != nil)
}

func TestTokenManager_ValidateImpersonationTokenSuspendedUser(t *testing.T) {
	ctx := context.Background()

	mr, err := miniredis.Run()
	assert.NilError(t, err)

	defer mr.Close()

	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer client.Close()

	tm := setupTestTokenManager(t)
	tm.WithBlacklist(tokens.NewRedisTokenBlacklist(client, "test:impersonation"))

	opts := tokens.CreateImpersonationTokenOptions{
		ImpersonatorID:    ulids.New().String(),
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      ulids.New().String(),
		TargetUserEmail:   "user@example.com",
		OrganizationID:    ulids.New().String(),
		Type:              "support",
		Reason:            "debugging",
		Duration:          time.Hour,
	}

	for name, suspended := range map[string]string{"impersonator": opts.ImpersonatorID, "target user": opts.TargetUserID} {
		t.Run(name+" suspended", func(t *testing.T) {
			token, err := tm.CreateImpersonationToken(ctx, opts)
			assert.NilError(t, err)

			_, err = tm.ValidateImpersonationToken(ctx, token)
			assert.NilError(t, err)

			assert.NilError(t, tm.SuspendUser(ctx, suspended, time.Hour))

			_, err = tm.ValidateImpersonationToken(ctx, token)
			assert.Check(t, is.ErrorIs(err, tokens.ErrTokenInvalid))

			mr.FlushAll()
		})
	}
}
