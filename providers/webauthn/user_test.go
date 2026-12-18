package webauthn_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/go-webauthn/webauthn/protocol"
	gowebauthn "github.com/go-webauthn/webauthn/webauthn"

	"github.com/theopenlane/iam/providers/webauthn"
)

func TestUserWebAuthnID(t *testing.T) {
	t.Parallel()

	// Create a user instance
	user := &webauthn.User{
		ID: "exampleID",
	}

	// Call the WebAuthnID method
	webAuthnID := user.WebAuthnID()

	// Check if the returned value is correct
	expectedWebAuthnID := []byte("exampleID")
	assert.Check(t, is.DeepEqual(webAuthnID, expectedWebAuthnID))
}

func TestUserWebAuthnName(t *testing.T) {
	t.Parallel()

	// Create a user instance
	user := &webauthn.User{
		Name: "example",
	}

	// Call the WebAuthnID method
	webAuthnName := user.WebAuthnName()

	// Check if the returned value is correct
	assert.Check(t, is.Equal(webAuthnName, "example"))
}

func TestWebAuthnDisplayName(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		testName    string
		name        string
		displayName string
		expected    string
	}{
		{
			testName:    "display name is set",
			name:        "Noah Kahan",
			displayName: "Noah",
			expected:    "Noah",
		},
		{
			testName:    "display name is empty",
			name:        "Noah Kahan",
			displayName: "",
			expected:    "Noah Kahan",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.testName, func(t *testing.T) {
			t.Parallel()

			// Create a user instance
			user := &webauthn.User{
				DisplayName: tc.displayName,
				Name:        tc.name,
			}

			result := user.WebAuthnDisplayName()
			assert.Check(t, is.Equal(result, tc.expected))
		})
	}
}

func TestWebAuthnCredentials(t *testing.T) {
	t.Parallel()

	// Create a user instance
	user := &webauthn.User{
		WebauthnCredentials: []gowebauthn.Credential{
			{
				ID: []byte("exampleID"),
			},
		},
	}

	// Call the WebAuthnCredentials method
	creds := user.WebAuthnCredentials()

	// Check if the returned value is correct
	assert.Check(t, len(creds) > 0)
	assert.Check(t, is.DeepEqual(creds, user.WebauthnCredentials, cmp.AllowUnexported(gowebauthn.CredentialFlags{})))
}

func TestUserCredentialExcludeList(t *testing.T) {
	t.Parallel()

	// Create a user instance
	user := &webauthn.User{
		WebauthnCredentials: []gowebauthn.Credential{
			{
				ID: []byte("exampleID"),
			},
		},
	}

	// Call the CredentialExcludeList method
	excludeList := user.CredentialExcludeList()

	// Check if the returned value is correct
	expectedExcludeList := []protocol.CredentialDescriptor{
		{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: []byte("exampleID"),
		},
	}
	assert.Check(t, is.DeepEqual(excludeList, expectedExcludeList))
}
