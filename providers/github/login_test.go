package github

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/theopenlane/utils/testutils"

	oauth2Login "github.com/theopenlane/iam/providers/oauth2"

	"github.com/google/go-github/v93/github"
	"golang.org/x/oauth2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

const (
	SuccessHandlerCalled = "success handler called"
	FailureHandlerCalled = "failure handler called"
	anytoken             = "any-token"
)

func TestGithubHandler(t *testing.T) {
	t.Parallel()

	jsonData := `{"id": 917408, "name": "Sarah Funkytown"}`
	emailJSONData := `[{"primary": true, "verified": true, "email": "sfunk@meow.net"}, {"primary": false, "verified": true, "email": "sfunk@woof.net"}]`

	expectedUser := &github.User{
		ID:    new(int64(917408)),
		Name:  new("Sarah Funkytown"),
		Email: new("sfunk@meow.net"),
	}

	proxyClient, server := newGithubTestServer("", jsonData, emailJSONData)

	defer server.Close()

	// oauth2 Client will use the proxy client's base Transport
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, proxyClient)
	anyToken := &oauth2.Token{AccessToken: anytoken}
	ctx = oauth2Login.WithToken(ctx, anyToken)

	config := &oauth2.Config{}
	success := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		githubUser, err := UserFromContext(ctx)
		assert.NilError(t, err)
		assert.Check(t, is.DeepEqual(githubUser, expectedUser))
		fmt.Fprint(w, SuccessHandlerCalled)
	}
	failure := testutils.AssertFailureNotCalled(t)

	// GithubHandler assert that:
	// - Token is read from the ctx and passed to the GitHub API
	// - github User is obtained from the GitHub API
	// - success handler is called
	// - github User is added to the ctx of the success handler
	githubHandler := githubHandler(config, &ClientConfig{}, http.HandlerFunc(success), failure)
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil) // nolint: noctx
	githubHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), SuccessHandlerCalled))
}

func TestUnverifiedPrimaryEmail(t *testing.T) {
	t.Parallel()

	jsonData := `{"id": 917408, "name": "Sarah Funkytown", "email": "sfunk@meow.net"}`
	emailJSONData := `[{"primary": true, "verified": false, "email": "sfunk@meow.net"}, {"primary": false, "verified": true, "email": "sfunk@woof.net"}]`

	proxyClient, server := newGithubTestServer("", jsonData, emailJSONData)

	defer server.Close()

	// oauth2 Client will use the proxy client's base Transport
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, proxyClient)
	anyToken := &oauth2.Token{AccessToken: anytoken}
	ctx = oauth2Login.WithToken(ctx, anyToken)

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Check(t, is.ErrorIs(err, ErrPrimaryEmailNotVerified))

		fmt.Fprint(w, FailureHandlerCalled)
	}

	// GithubHandler gets an unverified primary email, assert that:
	// - the profile email is not trusted in its place
	// - failure handler is called
	githubHandler := githubHandler(config, &ClientConfig{}, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil) // nolint: noctx
	githubHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestMissingCtxToken(t *testing.T) {
	t.Parallel()

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Error(t, err, "oauth2: context missing token")

		fmt.Fprint(w, FailureHandlerCalled)
	}

	// GithubHandler called without Token in ctx, assert that:
	// - failure handler is called
	// - error about ctx missing token is added to the failure handler ctx
	githubHandler := githubHandler(config, &ClientConfig{}, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil) // nolint: noctx
	githubHandler.ServeHTTP(w, req)
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestErrorGettingUser(t *testing.T) {
	t.Parallel()

	proxyClient, server := testutils.NewErrorServer("GitHub Service Down", http.StatusInternalServerError)
	defer server.Close()
	// oauth2 Client will use the proxy client's base Transport
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, proxyClient)
	anyToken := &oauth2.Token{AccessToken: anytoken}
	ctx = oauth2Login.WithToken(ctx, anyToken)

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Check(t, is.ErrorIs(err, ErrUnableToGetGithubUser))

		fmt.Fprint(w, FailureHandlerCalled)
	}

	// GithubHandler cannot get GitHub User, assert that:
	// - failure handler is called
	// - error cannot get GitHub User added to the failure handler ctx
	githubHandler := githubHandler(config, &ClientConfig{}, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil) // nolint: noctx
	githubHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), FailureHandlerCalled))
}

func TestValidateResponse(t *testing.T) {
	t.Parallel()

	validUser := &github.User{ID: new(int64(123))}
	validResponse := &github.Response{Response: &http.Response{StatusCode: 200}}
	invalidResponse := &github.Response{Response: &http.Response{StatusCode: 500}}

	assert.NilError(t, validateResponse(validUser, validResponse, nil))
	assert.Check(t, is.ErrorIs(validateResponse(validUser, validResponse, ErrServerError), ErrUnableToGetGithubUser))
	assert.Check(t, is.ErrorIs(validateResponse(validUser, invalidResponse, nil), ErrUnableToGetGithubUser))
	assert.Check(t, is.ErrorIs(validateResponse(&github.User{}, validResponse, nil), ErrUnableToGetGithubUser))
}
