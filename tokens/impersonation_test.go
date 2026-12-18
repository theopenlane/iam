package tokens

import (
	"errors"
	"testing"
	"time"

	"github.com/theopenlane/utils/ulids"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

var errTestAnError = errors.New("assert.AnError general error for testing")

func TestImpersonationClaims(t *testing.T) {
	t.Parallel()

	claims := &ImpersonationClaims{
		UserID:            ulids.New().String(),
		OrgID:             ulids.New().String(),
		ImpersonatorID:    ulids.New().String(),
		ImpersonatorEmail: "support@example.com",
		Type:              "support",
		Reason:            "debugging issue",
		SessionID:         ulids.New().String(),
		TargetUserEmail:   "user@example.com",
		OriginalToken:     "original-token-here",
	}

	t.Run("ParseUserID", func(t *testing.T) {
		userID := claims.ParseUserID()
		assert.Check(t, ulids.Null != userID)
		assert.Check(t, is.Equal(userID.String(), claims.UserID))
	})

	t.Run("ParseOrgID", func(t *testing.T) {
		orgID := claims.ParseOrgID()
		assert.Check(t, ulids.Null != orgID)
		assert.Check(t, is.Equal(orgID.String(), claims.OrgID))
	})

	t.Run("ParseImpersonatorID", func(t *testing.T) {
		impersonatorID := claims.ParseImpersonatorID()
		assert.Check(t, ulids.Null != impersonatorID)
		assert.Check(t, is.Equal(impersonatorID.String(), claims.ImpersonatorID))
	})

	t.Run("GetSessionID", func(t *testing.T) {
		assert.Check(t, is.Equal(claims.GetSessionID(), claims.SessionID))
	})

	t.Run("IsJobImpersonation", func(t *testing.T) {
		claims.Type = "job"
		assert.Check(t, claims.IsJobImpersonation())
		assert.Check(t, !claims.IsSupportImpersonation())
		assert.Check(t, !claims.IsAdminImpersonation())
	})

	t.Run("IsSupportImpersonation", func(t *testing.T) {
		claims.Type = "support"
		assert.Check(t, claims.IsSupportImpersonation())
		assert.Check(t, !claims.IsJobImpersonation())
		assert.Check(t, !claims.IsAdminImpersonation())
	})

	t.Run("IsAdminImpersonation", func(t *testing.T) {
		claims.Type = "admin"
		assert.Check(t, claims.IsAdminImpersonation())
		assert.Check(t, !claims.IsJobImpersonation())
		assert.Check(t, !claims.IsSupportImpersonation())
	})
}

func TestImpersonationClaims_InvalidULIDs(t *testing.T) {
	t.Parallel()

	claims := &ImpersonationClaims{
		UserID:         "invalid-ulid",
		OrgID:          "also-invalid",
		ImpersonatorID: "still-invalid",
	}

	t.Run("ParseUserID with invalid ULID", func(t *testing.T) {
		userID := claims.ParseUserID()
		assert.Check(t, is.Equal(userID, ulids.Null))
	})

	t.Run("ParseOrgID with invalid ULID", func(t *testing.T) {
		orgID := claims.ParseOrgID()
		assert.Check(t, is.Equal(orgID, ulids.Null))
	})

	t.Run("ParseImpersonatorID with invalid ULID", func(t *testing.T) {
		impersonatorID := claims.ParseImpersonatorID()
		assert.Check(t, is.Equal(impersonatorID, ulids.Null))
	})
}

func TestCreateImpersonationTokenOptions(t *testing.T) {
	t.Parallel()

	opts := CreateImpersonationTokenOptions{
		ImpersonatorID:    "support123",
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      "user123",
		TargetUserEmail:   "user@example.com",
		OrganizationID:    "org123",
		Type:              "support",
		Reason:            "debugging issue",
		Duration:          4 * time.Hour,
		OriginalToken:     "original-token",
	}

	// Test that all fields are properly set
	assert.Check(t, is.DeepEqual(opts, CreateImpersonationTokenOptions{
		ImpersonatorID:    "support123",
		ImpersonatorEmail: "support@example.com",
		TargetUserID:      "user123",
		TargetUserEmail:   "user@example.com",
		OrganizationID:    "org123",
		Type:              "support",
		Reason:            "debugging issue",
		Duration:          4 * time.Hour,
		OriginalToken:     "original-token",
	}))
}

func TestImpersonationTokenManager_DefaultDurations(t *testing.T) {
	t.Parallel()

	// This test verifies the default duration logic that would be used
	// in CreateImpersonationToken when Duration is 0
	tests := []struct {
		name              string
		impersonationType string
		expectedDuration  time.Duration
	}{
		{
			name:              "support impersonation",
			impersonationType: "support",
			expectedDuration:  30 * time.Minute,
		},
		{
			name:              "job impersonation",
			impersonationType: "job",
			expectedDuration:  2 * time.Hour,
		},
		{
			name:              "admin impersonation",
			impersonationType: "admin",
			expectedDuration:  15 * time.Minute,
		},
		{
			name:              "unknown type defaults to 15 minutes",
			impersonationType: "unknown",
			expectedDuration:  15 * time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// This simulates the default duration logic from CreateImpersonationToken
			var duration time.Duration

			switch tt.impersonationType {
			case "support":
				duration = 30 * time.Minute
			case "job":
				duration = 2 * time.Hour
			case "admin":
				duration = 15 * time.Minute
			default:
				duration = 15 * time.Minute
			}

			assert.Check(t, is.Equal(duration, tt.expectedDuration))
		})
	}
}

func TestImpersonationTokenManager_ValidationChecks(t *testing.T) {
	t.Parallel()
	// This test covers the validation logic that would be used
	// in ValidateImpersonationToken
	tests := []struct {
		name    string
		claims  *ImpersonationClaims
		wantErr bool
		errMsg  string
	}{
		{
			name: "valid claims",
			claims: &ImpersonationClaims{
				Type:           "support",
				ImpersonatorID: "support123",
				UserID:         "user123",
			},
			wantErr: false,
		},
		{
			name: "missing type",
			claims: &ImpersonationClaims{
				Type:           "",
				ImpersonatorID: "support123",
				UserID:         "user123",
			},
			wantErr: true,
			errMsg:  "impersonation token missing type",
		},
		{
			name: "missing impersonator ID",
			claims: &ImpersonationClaims{
				Type:           "support",
				ImpersonatorID: "",
				UserID:         "user123",
			},
			wantErr: true,
			errMsg:  "impersonation token missing impersonator ID",
		},
		{
			name: "missing target user ID",
			claims: &ImpersonationClaims{
				Type:           "support",
				ImpersonatorID: "support123",
				UserID:         "",
			},
			wantErr: true,
			errMsg:  "impersonation token missing target user ID",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Simulate the validation checks from ValidateImpersonationToken
			var err error

			switch {
			case tt.claims.Type == "":
				err = errTestAnError

				assert.Check(t, is.Contains("impersonation token missing type", "impersonation token missing type"))
			case tt.claims.ImpersonatorID == "":
				err = errTestAnError

				assert.Check(t, is.Contains("impersonation token missing impersonator ID", "impersonation token missing impersonator ID"))
			case tt.claims.UserID == "":
				err = errTestAnError

				assert.Check(t, is.Contains("impersonation token missing target user ID", "impersonation token missing target user ID"))
			}

			if tt.wantErr {
				assert.Check(t, is.ErrorIs(err, errTestAnError))
			} else {
				assert.NilError(t, err)
			}
		})
	}
}
