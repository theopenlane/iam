package github

import (
	"context"
	"net/http"

	"github.com/google/go-github/v93/github"
)

// ClientConfig holds the configuration for the GitHub client
type ClientConfig struct {
	IsMock bool
}

// Interface defines all necessary methods
type Interface interface {
	NewClient(httpClient *http.Client) (Client, error)
	// NewAppClient returns a client authenticated as the oauth application itself
	NewAppClient(clientID, clientSecret string) (Client, error)
	GetConfig() *ClientConfig
	SetConfig(config *ClientConfig)
}

// Client defines all necessary methods used by the client
type Client struct {
	Users githubUserService
	// Authorizations checks tokens against the oauth application, set on clients from NewAppClient
	Authorizations githubAuthorizationService
}

// githubAuthorizationService defines all necessary methods for the Authorizations service
type githubAuthorizationService interface {
	Check(ctx context.Context, clientID, accessToken string) (*github.Authorization, *github.Response, error)
}

// githubUserService defines all necessary methods for the User service
type githubUserService interface {
	Get(ctx context.Context, user string) (*github.User, *github.Response, error)
	ListEmails(ctx context.Context, opts *github.ListOptions) ([]*github.UserEmail, *github.Response, error)
}

// Creator implements GitHubInterface
type Creator struct {
	Config *ClientConfig
}

// GetConfig returns the current configuration
func (g *Creator) GetConfig() *ClientConfig {
	return g.Config
}

// SetConfig sets the configuration
func (g *Creator) SetConfig(config *ClientConfig) {
	g.Config = config
}

// NewClient returns a new GitHubClient
func (g *Creator) NewClient(httpClient *http.Client) (Client, error) {
	client, err := github.NewClient(github.WithHTTPClient(httpClient))
	if err != nil {
		return Client{}, err
	}

	return Client{
		Users: client.Users,
	}, nil
}

// NewAppClient returns a GitHubClient that authenticates with the oauth application's client id and secret
func (g *Creator) NewAppClient(clientID, clientSecret string) (Client, error) {
	transport := &github.BasicAuthTransport{Username: clientID, Password: clientSecret}

	client, err := github.NewClient(github.WithHTTPClient(transport.Client()))
	if err != nil {
		return Client{}, err
	}

	return Client{
		Authorizations: client.Authorizations,
	}, nil
}

// MockInterface implements GitHubInterface
type MockInterface struct {
	Config *ClientConfig
}

// GetConfig returns the current configuration
func (g *MockInterface) GetConfig() *ClientConfig {
	return g.Config
}

// SetConfig sets the configuration
func (g *MockInterface) SetConfig(config *ClientConfig) {
	g.Config = config
}

// NewClient returns a new mock GitHubClient
func (g *MockInterface) NewClient(_ *http.Client) (Client, error) {
	return Client{
		Users: &UsersMock{},
	}, nil
}

// NewAppClient returns a new mock GitHubClient for the oauth application
func (g *MockInterface) NewAppClient(_, _ string) (Client, error) {
	return Client{
		Authorizations: &AuthorizationsMock{},
	}, nil
}

// MockForeignClientToken is the access token the mock reports as issued to another oauth application
const MockForeignClientToken = "foreign-client-token"

// mockForeignClientID is the client id the mock reports for MockForeignClientToken
const mockForeignClientID = "foreign-client"

// AuthorizationsMock mocks AuthorizationsService
type AuthorizationsMock struct{}

// Check reports the token as issued to the client id it is checked against, except MockForeignClientToken
func (a *AuthorizationsMock) Check(_ context.Context, clientID, accessToken string) (*github.Authorization, *github.Response, error) {
	resp := &http.Response{StatusCode: http.StatusOK}

	if accessToken == MockForeignClientToken {
		clientID = mockForeignClientID
	}

	return &github.Authorization{
		App: &github.AuthorizationApp{ClientID: &clientID},
	}, &github.Response{Response: resp}, nil
}

// UsersMock mocks UsersService
type UsersMock struct {
	githubUserService //nolint:unused
}

// Get returns a Github user
func (u *UsersMock) Get(context.Context, string) (*github.User, *github.Response, error) {
	resp := &http.Response{StatusCode: http.StatusOK}

	return &github.User{
		Login: new("antman"),
		ID:    new(int64(1)),
	}, &github.Response{Response: resp}, nil
}

// ListEmails returns a mock list of Github user emails
func (u *UsersMock) ListEmails(_ context.Context, _ *github.ListOptions) ([]*github.UserEmail, *github.Response, error) {
	resp := &http.Response{StatusCode: http.StatusOK}

	return []*github.UserEmail{
		{
			Email:    new("antman@theopenlane.io"),
			Primary:  new(true),
			Verified: new(true),
		},
		{
			Email:   new("ant-man@avengers.com"),
			Primary: new(false),
		},
	}, &github.Response{Response: resp}, nil
}
