package auth

import (
	"errors"
)

var (
	// ErrNoClaims is returned when no claims are found on the request context
	ErrNoClaims = errors.New("no claims found on the request context")
	// ErrNoUserInfo is returned when no user info is found on the request context
	ErrNoUserInfo = errors.New("no user info found on the request context")
	// ErrNoAuthUser is returned when no authenticated user is found on the request context
	ErrNoAuthUser = errors.New("could not identify authenticated user in request")
	// ErrUnverifiedUser is returned when the user is not verified
	ErrUnverifiedUser = errors.New("user is not verified")
	// ErrParseBearer is returned when the bearer token could not be parsed from the authorization header
	ErrParseBearer = errors.New("could not parse bearer token from authorization header")
	// ErrNoAuthorization is returned when no authorization header is found in the request
	ErrNoAuthorization = errors.New("no authorization header in request")
	// ErrNoAPIKey is returned when no API key is found in the request
	ErrNoAPIKey = errors.New("no API key found in request")
	// ErrNoRequest is returned when no request is found on the context
	ErrNoRequest = errors.New("no request found on the context")
	// ErrNoRefreshToken is returned when no refresh token is found on the request
	ErrNoRefreshToken = errors.New("no refresh token available on request")
	// ErrRefreshDisabled is returned when re-authentication with refresh tokens is disabled
	ErrRefreshDisabled = errors.New("re-authentication with refresh tokens disabled")
	// ErrUnableToConstructValidator is returned when the validator cannot be constructed
	ErrUnableToConstructValidator = errors.New("unable to construct validator")
	// ErrPasswordTooWeak is returned when the password is too weak
	ErrPasswordTooWeak = errors.New("password is too weak: use a combination of upper and lower case letters, numbers, and special characters")
	// ErrCouldNotFetchSubscription is returned when the subscription could not be fetched
	ErrCouldNotFetchSubscription = errors.New("could not fetch subscription")
	// ErrNoOrganizationID is returned when no organization ID can be resolved from the context or input
	ErrNoOrganizationID = errors.New("no organization ID found in context or input")
	// ErrUnauthorizedOrg is returned when the provided organization ID is not in the caller's authorized list
	ErrUnauthorizedOrg = errors.New("organization is not authorized for the current caller")
	// ErrRandomStateGeneration is returned when random OAuth state generation fails
	ErrRandomStateGeneration = errors.New("oauth state generation failed")
	// ErrSecondFactorRequired is returned when a login must complete two factor validation before a session is issued
	ErrSecondFactorRequired = errors.New("second factor required")
	// ErrTFAEnrollmentRequired is returned when the organization enforces two factor authentication and the user has not enrolled
	ErrTFAEnrollmentRequired = errors.New("two factor enrollment required")
	// ErrSSOSessionRestricted is returned when an SSO session is used outside its organization
	ErrSSOSessionRestricted = errors.New("session is restricted to the organization that authenticated it, sign in again to continue")
)
