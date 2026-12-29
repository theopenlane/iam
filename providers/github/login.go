package github

import (
	"context"
	"net/http"

	"github.com/google/go-github/v93/github"
	"github.com/samber/lo"
	"golang.org/x/oauth2"

	oauth2Login "github.com/theopenlane/iam/providers/oauth2"
	"github.com/theopenlane/iam/sessions"
)

const (
	ProviderName = "GITHUB"
)

// StateHandler checks for a state cookie, if found, adds to context; if missing, a
// random generated value is added to the context and to a (short-lived) state cookie
// issued to the requester - this implements OAuth 2 RFC 6749 10.12 CSRF Protection
func StateHandler(config sessions.CookieConfig, success http.Handler) http.Handler {
	return oauth2Login.StateHandler(config, success)
}

// LoginHandler handles Github login requests by reading the state value from
// the ctx and redirecting requests to the AuthURL with that state value
func LoginHandler(config *oauth2.Config, failure http.Handler) http.Handler {
	return oauth2Login.LoginHandler(config, failure)
}

// CallbackHandler adds the GitHub access token and User to the ctx
func CallbackHandler(config *oauth2.Config, success, failure http.Handler) http.Handler {
	success = githubHandler(config, &ClientConfig{}, success, failure)

	return oauth2Login.CallbackHandler(config, success, failure)
}

// githubHandler gets the OAuth2 Token from the ctx to fetch the corresponding GitHub
// User and add them to the context
func githubHandler(config *oauth2.Config, clientConfig *ClientConfig, success, failure http.Handler) http.Handler {
	if failure == nil {
		failure = DefaultFailureHandler
	}

	fn := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()

		token, err := oauth2Login.TokenFromContext(ctx)
		if err != nil {
			ctx = WithError(ctx, err)
			failure.ServeHTTP(w, req.WithContext(ctx))

			return
		}

		githubClient, err := getGithubClient(ctx, clientConfig, config, token)
		if err != nil {
			ctx = WithError(ctx, err)
			failure.ServeHTTP(w, req.WithContext(ctx))

			return
		}

		user, resp, err := githubClient.Users.Get(ctx, "")

		err = validateResponse(user, resp, err)
		if err != nil {
			ctx = WithError(ctx, err)
			failure.ServeHTTP(w, req.WithContext(ctx))

			return
		}

		// the profile email carries no verified flag, so the email always comes from `user/emails`
		user.Email, err = getUserEmails(ctx, githubClient)
		if err != nil {
			ctx = WithError(ctx, err)
			failure.ServeHTTP(w, req.WithContext(ctx))

			return
		}

		ctx = WithUser(ctx, user)
		success.ServeHTTP(w, req.WithContext(ctx))
	}

	return http.HandlerFunc(fn)
}

// validateResponse returns an error if we get something unexpected
func validateResponse(user *github.User, resp *github.Response, err error) error {
	if err != nil || resp.StatusCode != http.StatusOK {
		return ErrUnableToGetGithubUser
	}

	if user == nil || user.ID == nil {
		return ErrUnableToGetGithubUser
	}

	return nil
}

func getGithubClient(ctx context.Context, clientConfig *ClientConfig, config *oauth2.Config, token *oauth2.Token) (Client, error) {
	httpClient := config.Client(ctx, token)

	return githubInterface(clientConfig).NewClient(httpClient)
}

// githubInterface returns the client constructor for the config, the mock when configured
func githubInterface(clientConfig *ClientConfig) Interface {
	var g Interface

	g = &Creator{}
	if clientConfig.IsMock {
		g = &MockInterface{}
	}

	g.SetConfig(clientConfig)

	return g
}

// verifyTokenClient checks the token was issued to the configured oauth application
func verifyTokenClient(ctx context.Context, clientConfig *ClientConfig, config *oauth2.Config, token *oauth2.Token) error {
	appClient, err := githubInterface(clientConfig).NewAppClient(config.ClientID, config.ClientSecret)
	if err != nil {
		return err
	}

	authorization, resp, err := appClient.Authorizations.Check(ctx, config.ClientID, token.AccessToken)
	if err != nil || resp.StatusCode != http.StatusOK {
		return ErrUnableToVerifyToken
	}

	if authorization.GetApp().GetClientID() != config.ClientID {
		return ErrTokenClientMismatch
	}

	return nil
}

// getUserEmails from `user/emails` and return the user's primary email address once github has verified it
func getUserEmails(ctx context.Context, githubClient Client) (*string, error) {
	emails, _, err := githubClient.Users.ListEmails(ctx, nil)
	if err != nil {
		return nil, err
	}

	primary, found := lo.Find(emails, func(em *github.UserEmail) bool {
		return em.GetPrimary()
	})

	switch {
	case !found:
		return nil, ErrPrimaryEmailNotFound
	case !primary.GetVerified():
		return nil, ErrPrimaryEmailNotVerified
	}

	return primary.Email, nil
}

// VerifyClientToken checks the client token belongs to the email and returns the GitHub user it was issued to
func VerifyClientToken(ctx context.Context, token *oauth2.Token, config *oauth2.Config, email string, clientConfig *ClientConfig) (*github.User, error) {
	if err := verifyTokenClient(ctx, clientConfig, config, token); err != nil {
		return nil, err
	}

	githubClient, err := getGithubClient(ctx, clientConfig, config, token)
	if err != nil {
		return nil, err
	}

	user, resp, err := githubClient.Users.Get(ctx, "")
	if err != nil {
		return nil, err
	}

	if err = validateResponse(user, resp, err); err != nil {
		return nil, err
	}

	// ensure the emails match
	user.Email, err = getUserEmails(ctx, githubClient)
	if err != nil {
		return nil, err
	}

	if *user.Email != email {
		return nil, ErrUnableToGetGithubUser
	}

	return user, nil
}
