package google

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/oauth2"
	google "google.golang.org/api/oauth2/v2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/utils/testutils"

	oauth2Login "github.com/theopenlane/iam/providers/oauth2"
)

const (
	ErrFailureHandlerCalled = "failure handler called"
)

func TestGoogleHandler(t *testing.T) {
	t.Parallel()

	jsonData := `{"id": "900913", "name": "Rusty Shackleford", "verified_email": true}`
	expectedUser := &google.Userinfo{Id: "900913", Name: "Rusty Shackleford", VerifiedEmail: new(true)}
	proxyClient, server := newGoogleTestServer(jsonData)

	defer server.Close()

	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, proxyClient)
	anyToken := &oauth2.Token{AccessToken: "any-token"}
	ctx = oauth2Login.WithToken(ctx, anyToken)

	config := &oauth2.Config{}
	success := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		googleUser, err := UserFromContext(ctx)
		assert.NilError(t, err)
		// assert required fields; Userinfo contains other raw response info
		assert.Check(t, is.Equal(googleUser.Id, expectedUser.Id))
		assert.Check(t, is.Equal(googleUser.Id, expectedUser.Id))
		fmt.Fprintf(w, "success handler called")
	}
	failure := testutils.AssertFailureNotCalled(t)

	// GoogleHandler assert that:
	// - Token is read from the ctx and passed to the Google API
	// - google Userinfo is obtained from the Google API
	// - success handler is called
	// - google Userinfo is added to the ctx of the success handler
	googleHandler := googleHandler(config, http.HandlerFunc(success), failure)
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/", nil) // nolint: noctx
	googleHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), "success handler called"))
}

func TestMissingCtxToken(t *testing.T) {
	t.Parallel()

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Error(t, err, "oauth2: context missing token")

		fmt.Fprint(w, ErrFailureHandlerCalled)
	}

	// GoogleHandler called without Token in ctx, assert that:
	// - failure handler is called
	// - error about ctx missing token is added to the failure handler ctx
	googleHandler := googleHandler(config, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/", nil) // nolint: noctx
	googleHandler.ServeHTTP(w, req)
	assert.Check(t, is.Equal(w.Body.String(), ErrFailureHandlerCalled))
}

func TestErrorGettingUser(t *testing.T) {
	t.Parallel()

	proxyClient, server := testutils.NewErrorServer("Google Service Down", http.StatusInternalServerError)
	defer server.Close()
	// oauth2 Client will use the proxy client's base Transport
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, proxyClient)
	anyToken := &oauth2.Token{AccessToken: "any-token"}
	ctx = oauth2Login.WithToken(ctx, anyToken)

	config := &oauth2.Config{}
	success := testutils.AssertSuccessNotCalled(t)
	failure := func(w http.ResponseWriter, req *http.Request) {
		ctx := req.Context()
		err := ErrorFromContext(ctx)

		assert.Check(t, is.ErrorIs(err, ErrUnableToGetGoogleUser))

		fmt.Fprint(w, ErrFailureHandlerCalled)
	}

	// GoogleHandler cannot get Google User, assert that:
	// - failure handler is called
	// - error cannot get Google User added to the failure handler ctx
	googleHandler := googleHandler(config, success, http.HandlerFunc(failure))
	w := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/", nil) // nolint: noctx
	googleHandler.ServeHTTP(w, req.WithContext(ctx))
	assert.Check(t, is.Equal(w.Body.String(), ErrFailureHandlerCalled))
}

func TestValidateResponse(t *testing.T) {
	t.Parallel()

	assert.NilError(t, validateResponse(&google.Userinfo{Id: "123", VerifiedEmail: new(true)}, nil))
	assert.Check(t, is.ErrorIs(validateResponse(&google.Userinfo{Id: "123"}, nil), ErrEmailNotVerified))
	assert.Check(t, is.ErrorIs(validateResponse(&google.Userinfo{Id: "123", VerifiedEmail: new(false)}, nil), ErrEmailNotVerified))
	assert.Check(t, is.ErrorIs(validateResponse(nil, ErrServerError), ErrUnableToGetGoogleUser))
	assert.Check(t, is.ErrorIs(validateResponse(nil, nil), ErrCannotValidateGoogleUser))
	assert.Check(t, is.ErrorIs(validateResponse(&google.Userinfo{Name: "Ben"}, nil), ErrCannotValidateGoogleUser))
}
