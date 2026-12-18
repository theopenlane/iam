package totp_test

import (
	"database/sql"
	"testing"

	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/totp"
)

func TestDefaultName(t *testing.T) {
	t.Parallel()

	userWithEmail := &totp.User{
		Email: sql.NullString{
			String: "jenny@example.com",
			Valid:  true,
		},
		Phone: sql.NullString{
			String: "5558675309",
			Valid:  true,
		},
	}

	userWithPhone := &totp.User{
		Email: sql.NullString{},
		Phone: sql.NullString{
			String: "5558675309",
			Valid:  true,
		},
	}

	// Test when email is not empty
	expectedName := "jenny@example.com"
	actualName := userWithEmail.DefaultName()
	assert.Check(t, is.Equal(actualName, expectedName), "DefaultName() returned incorrect name")

	// Test when email is empty
	expectedName = "5558675309"
	actualName = userWithPhone.DefaultName()
	assert.Check(t, is.Equal(actualName, expectedName), "DefaultName() returned incorrect name")
}
func TestDefaultOTPDelivery(t *testing.T) {
	t.Parallel()

	userWithEmail := &totp.User{
		Email: sql.NullString{
			String: "jenny@example.com",
			Valid:  true,
		},
		Phone: sql.NullString{
			String: "5558675309",
			Valid:  true,
		},
	}

	userWithPhone := &totp.User{
		Email: sql.NullString{},
		Phone: sql.NullString{
			String: "5558675309",
			Valid:  true,
		},
	}

	expectedDeliveryWithEmail := totp.DeliveryMethod("email")
	actualDeliveryWithEmail := userWithEmail.DefaultOTPDelivery()
	assert.Check(t, is.Equal(actualDeliveryWithEmail, expectedDeliveryWithEmail), "DefaultOTPDelivery() returned incorrect delivery method for user with email")

	expectedDeliveryWithPhone := totp.DeliveryMethod("phone")
	actualDeliveryWithPhone := userWithPhone.DefaultOTPDelivery()
	assert.Check(t, is.Equal(actualDeliveryWithPhone, expectedDeliveryWithPhone), "DefaultOTPDelivery() returned incorrect delivery method for user with phone")
}
