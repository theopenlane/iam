package auth

// AuthenticationType represents the type of authentication used
// It can be JWT, PAT (Personal Access Token), or API Token
type AuthenticationType string

const (
	// JWTAuthentication is the authentication type for JWT tokens
	JWTAuthentication AuthenticationType = "jwt"
	// PATAuthentication is the authentication type for personal access tokens
	PATAuthentication AuthenticationType = "pat"
	// APITokenAuthentication is the authentication type for API tokens, commonly used for service authentication for machine-to-machine communication
	APITokenAuthentication AuthenticationType = "api_token"
	// OAuthAuthentication is the authentication type for OAuth apps acting as the approving user
	OAuthAuthentication AuthenticationType = "oauth"
	// OAuthAppAuthentication is the authentication type for OAuth apps installed into an organization, acting as a service
	OAuthAppAuthentication AuthenticationType = "oauth_app"
)

func (a AuthenticationType) String() string {
	return string(a)
}

// IsToken reports whether the caller authenticated with a bearer token rather than a user session
func (a AuthenticationType) IsToken() bool {
	switch a {
	case PATAuthentication, APITokenAuthentication, OAuthAuthentication, OAuthAppAuthentication:
		return true
	}

	return false
}
