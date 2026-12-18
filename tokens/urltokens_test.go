package tokens_test

import (
	"bytes"
	"testing"
	"time"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
	"gotest.tools/v3/assert/opt"

	ulids "github.com/theopenlane/utils/ulids"

	"github.com/theopenlane/iam/tokens"
)

var rusty = "rusty.shackleford@gmail.com"

func TestVerificationToken(t *testing.T) {
	t.Parallel()

	// Test that the verification token is created correctly
	token, err := tokens.NewVerificationToken(rusty)
	assert.NilError(t, err, "could not create verification token")
	assert.Equal(t, token.Email, rusty)
	assert.Check(t, token.ExpiresAt.After(time.Now()))
	assert.Check(t, is.Len(token.Nonce, 64))

	// Test signing a token
	signature, secret, err := token.Sign()
	assert.NilError(t, err, "failed to sign token")
	assert.Check(t, signature != "")
	assert.Check(t, is.Len(secret, 128))
	assert.Check(t, bytes.HasPrefix(secret, token.Nonce))

	// Signing again should produce a different signature
	differentSig, differentSecret, err := token.Sign()
	assert.NilError(t, err, "failed to sign token")
	assert.Check(t, signature != differentSig, "expected different signatures")
	assert.Check(t, !bytes.Equal(secret, differentSecret), "expected different secrets")

	// Verification should fail if the token is missing an email address
	verify := &tokens.VerificationToken{
		ExpiresAt: time.Now().AddDate(0, 0, 7),
	}
	assert.ErrorIs(t, verify.Verify(signature, secret), tokens.ErrTokenMissingEmail, "expected error when token is missing email address")

	// Verification should fail if the token is expired
	verify.Email = rusty
	verify.ExpiresAt = time.Now().AddDate(0, 0, -1)
	assert.ErrorIs(t, verify.Verify(signature, secret), tokens.ErrTokenExpired, "expected error when token is expired")

	// Verification should fail if the email is different
	verify.Email = "sfunk@gmail.com"
	verify.ExpiresAt = token.ExpiresAt
	assert.ErrorIs(t, verify.Verify(signature, secret), tokens.ErrTokenInvalid, "expected error when email is different")

	// Verification should fail if the signature is not decodable
	verify.Email = rusty
	assert.ErrorContains(t, verify.Verify("^&**(", secret), "illegal base64 data", "expected error when signature is not decodable")

	// Verification should fail if the signature was created with a different secret
	assert.ErrorIs(t, verify.Verify(differentSig, secret), tokens.ErrTokenInvalid, "expected error when signature was created with a different secret")

	// Should error if the secret has the wrong length
	assert.ErrorIs(t, verify.Verify(signature, nil), tokens.ErrInvalidSecret, "expected error when secret is nil")
	assert.ErrorIs(t, verify.Verify(signature, []byte("wronglength")), tokens.ErrInvalidSecret, "expected error when secret is the wrong length")

	// Verification should fail if the wrong secret is used
	assert.ErrorIs(t, verify.Verify(signature, differentSecret), tokens.ErrTokenInvalid, "expected error when wrong secret is used")

	// Successful verification
	assert.NilError(t, verify.Verify(signature, secret), "expected successful verification")
}

func TestResetToken(t *testing.T) {
	t.Parallel()

	t.Run("Valid Reset Token", func(t *testing.T) {
		// Test that the reset token is created correctly
		id := ulids.New()
		token, err := tokens.NewResetToken(id)
		assert.NilError(t, err, "could not create reset token")

		// Test signing a token
		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Signing again should produce a different signature
		differentSig, differentSecret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")
		assert.Check(t, signature != differentSig, "expected different signatures")
		assert.Check(t, !bytes.Equal(secret, differentSecret), "expected different secrets")

		// Should be able to verify the token
		assert.NilError(t, token.Verify(signature, secret), "expected successful verification")
	})

	t.Run("Missing ID", func(t *testing.T) {
		// Should fail to create a token without an ID
		_, err := tokens.NewResetToken(ulids.Null)
		assert.ErrorIs(t, err, tokens.ErrMissingUserID, "expected error when token is missing ID")
	})

	t.Run("Token Missing User ID", func(t *testing.T) {
		// Token with missing user ID should be an error
		token := &tokens.ResetToken{}
		assert.ErrorIs(t, token.Verify("", nil), tokens.ErrTokenMissingUserID, "expected error when token is missing ID")
	})

	t.Run("Token Expired", func(t *testing.T) {
		// Token that is expired should be an error
		token := &tokens.ResetToken{
			ExpiresAt: time.Now().AddDate(0, 0, -1),
			UserID:    ulids.New(),
		}
		assert.ErrorIs(t, token.Verify("", nil), tokens.ErrTokenExpired, "expected error when token is expired")
	})

	t.Run("Wrong User ID", func(t *testing.T) {
		// Sign a valid token
		token, err := tokens.NewResetToken(ulids.New())
		assert.NilError(t, err, "could not create reset token")
		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Verification should fail if the user ID is different
		token.UserID = ulids.New()
		assert.ErrorIs(t, token.Verify(signature, secret), tokens.ErrTokenInvalid, "expected error when user ID is different")
	})

	t.Run("Invalid Signature", func(t *testing.T) {
		// Sign a valid token
		token, err := tokens.NewResetToken(ulids.New())
		assert.NilError(t, err, "could not create reset token")
		_, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Verification should fail if the signature is not decodable
		assert.ErrorContains(t, token.Verify("^&**(", secret), "illegal base64 data", "expected error when signature is not decodable")

		// Verification should fail if the signature was created with a different secret
		otherToken, err := tokens.NewResetToken(token.UserID)
		assert.NilError(t, err, "could not create reset token")
		otherSig, _, err := otherToken.Sign()
		assert.NilError(t, err, "failed to sign token")
		assert.ErrorIs(t, token.Verify(otherSig, secret), tokens.ErrTokenInvalid, "expected error when signature was created with a different secret")
	})

	t.Run("Invalid Secret", func(t *testing.T) {
		// Sign a valid token
		token, err := tokens.NewResetToken(ulids.New())
		assert.NilError(t, err, "could not create reset token")
		signature, _, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Should error if the secret has the wrong length
		assert.ErrorIs(t, token.Verify(signature, nil), tokens.ErrInvalidSecret, "expected error when secret is nil")
		assert.ErrorIs(t, token.Verify(signature, []byte("wronglength")), tokens.ErrInvalidSecret, "expected error when secret is the wrong length")

		// Verification should fail if the wrong secret is used
		otherToken, err := tokens.NewResetToken(token.UserID)
		assert.NilError(t, err, "could not create reset token")
		_, otherSecret, err := otherToken.Sign()
		assert.NilError(t, err, "failed to sign token")
		assert.ErrorIs(t, token.Verify(signature, otherSecret), tokens.ErrTokenInvalid, "expected error when wrong secret is used")
	})
}

func TestInviteToken(t *testing.T) {
	t.Parallel()

	t.Run("Valid Reset Token", func(t *testing.T) {
		// Test that the reset token is created correctly
		orgID := ulids.New()
		token, err := tokens.NewOrgInvitationToken(rusty, orgID)
		assert.NilError(t, err, "could not create reset token")

		// Test signing a token
		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Signing again should produce a different signature
		differentSig, differentSecret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")
		assert.Check(t, signature != differentSig, "expected different signatures")
		assert.Check(t, !bytes.Equal(secret, differentSecret), "expected different secrets")

		// Should be able to verify the token
		assert.NilError(t, token.Verify(signature, secret), "expected successful verification")
	})

	t.Run("Missing ID", func(t *testing.T) {
		// Should fail to create a token without an ID
		_, err := tokens.NewOrgInvitationToken(rusty, ulids.Null)
		assert.ErrorIs(t, err, tokens.ErrInviteTokenMissingOrgID, "invite token is missing org id")
	})

	t.Run("Missing Email", func(t *testing.T) {
		// Should fail to create a token without an ID
		_, err := tokens.NewOrgInvitationToken("", ulids.New())
		assert.ErrorIs(t, err, tokens.ErrInviteTokenMissingEmail, "invite token is missing email")
	})

	t.Run("Token Expired", func(t *testing.T) {
		// Token that is expired should be an error
		token := &tokens.OrgInviteToken{
			ExpiresAt: time.Now().AddDate(0, 0, -1),
			OrgID:     ulids.New(),
			Email:     rusty,
		}
		assert.ErrorIs(t, token.Verify("", nil), tokens.ErrTokenExpired, "expected error when token is expired")
	})

	t.Run("Wrong Org ID", func(t *testing.T) {
		// Sign a valid token
		token, err := tokens.NewOrgInvitationToken(rusty, ulids.New())
		assert.NilError(t, err, "could not create reset token")
		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Verification should fail if the user ID is different
		token.OrgID = ulids.New()
		assert.ErrorIs(t, token.Verify(signature, secret), tokens.ErrTokenInvalid, "expected error when user ID is different")
	})

	t.Run("Invalid Signature", func(t *testing.T) {
		// Sign a valid token
		token, err := tokens.NewOrgInvitationToken(rusty, ulids.New())
		assert.NilError(t, err, "could not create reset token")
		_, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Verification should fail if the signature is not decodable
		assert.ErrorContains(t, token.Verify("^&**(", secret), "illegal base64 data", "expected error when signature is not decodable")

		// Verification should fail if the signature was created with a different secret
		otherToken, err := tokens.NewOrgInvitationToken(rusty, token.OrgID)
		assert.NilError(t, err, "could not create reset token")
		otherSig, _, err := otherToken.Sign()
		assert.NilError(t, err, "failed to sign token")
		assert.ErrorIs(t, token.Verify(otherSig, secret), tokens.ErrTokenInvalid, "expected error when signature was created with a different secret")
	})

	t.Run("Invalid Secret", func(t *testing.T) {
		// Sign a valid token
		token, err := tokens.NewOrgInvitationToken(rusty, ulids.New())
		assert.NilError(t, err, "could not create reset token")
		signature, _, err := token.Sign()
		assert.NilError(t, err, "failed to sign token")

		// Should error if the secret has the wrong length
		assert.ErrorIs(t, token.Verify(signature, nil), tokens.ErrInvalidSecret, "expected error when secret is nil")
		assert.ErrorIs(t, token.Verify(signature, []byte("wronglength")), tokens.ErrInvalidSecret, "expected error when secret is the wrong length")

		// Verification should fail if the wrong secret is used
		otherToken, err := tokens.NewOrgInvitationToken(rusty, token.OrgID)
		assert.NilError(t, err, "could not create reset token")
		_, otherSecret, err := otherToken.Sign()
		assert.NilError(t, err, "failed to sign token")
		assert.ErrorIs(t, token.Verify(signature, otherSecret), tokens.ErrTokenInvalid, "expected error when wrong secret is used")
	})
}

func TestDownloadToken(t *testing.T) {
	t.Parallel()

	t.Run("Sign And Verify", func(t *testing.T) {
		userID := ulids.New()
		orgID := ulids.New()

		token, err := tokens.NewDownloadToken(
			"bucket/key.pdf",
			tokens.WithDownloadTokenUserID(userID),
			tokens.WithDownloadTokenOrgID(orgID),
		)
		assert.NilError(t, err, "could not create download token")

		assert.Equal(t, token.ObjectURI, "bucket/key.pdf")
		assert.Equal(t, token.UserID, userID)
		assert.Equal(t, token.OrgID, orgID)
		assert.Check(t, token.ExpiresAt.After(time.Now()))

		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign download token")
		assert.Check(t, signature != "")
		assert.Check(t, is.Len(secret, 128))

		rehydrated := &tokens.DownloadToken{
			ObjectURI:   token.ObjectURI,
			UserID:      token.UserID,
			OrgID:       token.OrgID,
			SigningInfo: token.SigningInfo,
		}

		assert.NilError(t, rehydrated.Verify(signature, secret), "expected successful verification")

		rehydrated.ObjectURI = "bucket/different.pdf"
		assert.ErrorIs(t, rehydrated.Verify(signature, secret), tokens.ErrTokenInvalid, "expected error when object key differs")
	})

	t.Run("Custom Expiration", func(t *testing.T) {
		expiresIn := 30 * time.Minute
		token, err := tokens.NewDownloadToken(
			"bucket/key",
			tokens.WithDownloadTokenExpiresIn(expiresIn),
		)
		assert.NilError(t, err, "could not create download token")
		assert.DeepEqual(t, token.ExpiresAt, time.Now().Add(expiresIn), opt.TimeWithThreshold(time.Second))
	})

	t.Run("Missing Object Key", func(t *testing.T) {
		_, err := tokens.NewDownloadToken("")
		assert.ErrorIs(t, err, tokens.ErrDownloadTokenMissingObjectURI)
	})
}

func TestShareToken(t *testing.T) {
	t.Parallel()

	shareID := ulids.New().String()
	orgID := ulids.New()

	t.Run("Sign And Verify", func(t *testing.T) {
		expiresIn := 30 * time.Minute

		token, err := tokens.NewShareToken(shareID, orgID, expiresIn)
		assert.NilError(t, err, "could not create share token")

		assert.Equal(t, token.ShareID, shareID)
		assert.Equal(t, token.OrgID, orgID)
		assert.DeepEqual(t, token.ExpiresAt, time.Now().Add(expiresIn), opt.TimeWithThreshold(time.Second))

		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign share token")
		assert.Check(t, signature != "")
		assert.Check(t, is.Len(secret, 128))

		rehydrated := &tokens.ShareToken{
			ShareID:   token.ShareID,
			OrgID:     token.OrgID,
			ExpiresAt: token.ExpiresAt,
		}

		assert.NilError(t, rehydrated.Verify(signature, secret), "expected successful verification")

		rehydrated.ShareID = ulids.New().String()
		assert.ErrorIs(t, rehydrated.Verify(signature, secret), tokens.ErrTokenInvalid, "expected error when share id differs")

		rehydrated.ShareID = token.ShareID
		rehydrated.OrgID = ulids.New()
		assert.ErrorIs(t, rehydrated.Verify(signature, secret), tokens.ErrTokenInvalid, "expected error when org id differs")
	})

	t.Run("Wrong Secret", func(t *testing.T) {
		token, err := tokens.NewShareToken(shareID, orgID, time.Minute)
		assert.NilError(t, err, "could not create share token")

		signature, _, err := token.Sign()
		assert.NilError(t, err, "failed to sign share token")

		otherToken, err := tokens.NewShareToken(shareID, orgID, time.Minute)
		assert.NilError(t, err, "could not create share token")

		_, otherSecret, err := otherToken.Sign()
		assert.NilError(t, err, "failed to sign share token")

		assert.ErrorIs(t, token.Verify(signature, otherSecret), tokens.ErrTokenInvalid, "expected error when wrong secret is used")
	})

	t.Run("Expired", func(t *testing.T) {
		token, err := tokens.NewShareToken(shareID, orgID, time.Minute)
		assert.NilError(t, err, "could not create share token")

		signature, secret, err := token.Sign()
		assert.NilError(t, err, "failed to sign share token")

		token.ExpiresAt = time.Now().Add(-time.Minute)
		assert.ErrorIs(t, token.Verify(signature, secret), tokens.ErrTokenExpired)
	})

	t.Run("Missing Share ID", func(t *testing.T) {
		_, err := tokens.NewShareToken("", orgID, time.Minute)
		assert.ErrorIs(t, err, tokens.ErrShareTokenMissingShareID)
	})

	t.Run("Missing Org ID", func(t *testing.T) {
		_, err := tokens.NewShareToken(shareID, ulids.Null, time.Minute)
		assert.ErrorIs(t, err, tokens.ErrShareTokenMissingOrgID)
	})

	t.Run("Missing Expiration", func(t *testing.T) {
		_, err := tokens.NewShareToken(shareID, orgID, 0)
		assert.ErrorIs(t, err, tokens.ErrExpirationIsRequired)
	})
}
