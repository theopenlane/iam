package oauthserver

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp/cmpopts"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"

	"github.com/theopenlane/iam/tokens"
)

func newTestKeyring(t *testing.T) (*tokens.APITokenKeyring, []byte) {
	t.Helper()

	secret := make([]byte, tokens.MinAPITokenSecretLength)
	_, err := rand.Read(secret)
	assert.NilError(t, err)

	keyring, err := tokens.NewAPITokenKeyring(tokens.APITokenKey{Version: "v1", Secret: secret, Status: tokens.KeyStatusActive})
	assert.NilError(t, err)

	return keyring, secret
}

func newTestIssuer(t *testing.T) *TokenIssuer {
	t.Helper()

	keyring, _ := newTestKeyring(t)

	issuer, err := NewTokenIssuer((&tokens.TokenManager{}).WithAPITokenKeyring(keyring))
	assert.NilError(t, err)

	return issuer
}

func stored(tok *Token) StoredToken {
	return StoredToken{ID: tok.ID.String(), Kind: tok.Kind, Hash: tok.Hash, KeyVersion: tok.KeyVersion}
}

func TestTokenKindPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		kind TokenKind
		want string
	}{
		{name: "request", kind: KindRequest, want: RequestPrefix},
		{name: "code", kind: KindCode, want: CodePrefix},
		{name: "access", kind: KindAccess, want: AccessTokenPrefix},
		{name: "refresh", kind: KindRefresh, want: RefreshTokenPrefix},
		{name: "unknown", kind: "BOGUS", want: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(tc.kind.Prefix(), tc.want))
		})
	}
}

func TestTokenKindValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		kind TokenKind
		want bool
	}{
		{name: "request", kind: KindRequest, want: true},
		{name: "code", kind: KindCode, want: true},
		{name: "access", kind: KindAccess, want: true},
		{name: "refresh", kind: KindRefresh, want: true},
		{name: "unknown", kind: "BOGUS"},
		{name: "empty", kind: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(tc.kind.Valid(), tc.want))
		})
	}
}

func TestTokenKindValues(t *testing.T) {
	t.Parallel()

	values := TokenKind("").Values()

	assert.Check(t, is.DeepEqual(values, []string{"REQUEST", "CODE", "ACCESS", "REFRESH"}, cmpopts.SortSlices(strings.Compare)))

	for _, v := range values {
		assert.Check(t, TokenKind(v).Valid(), v)
	}
}

func TestTokenKindMarshalGQL(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	KindAccess.MarshalGQL(&buf)

	assert.Check(t, is.Equal(buf.String(), `"ACCESS"`))
}

func TestTokenKindUnmarshalGQL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		value   any
		want    TokenKind
		wantErr bool
	}{
		{name: "known kind", value: "REFRESH", want: KindRefresh},
		{name: "unknown kind", value: "BOGUS", wantErr: true},
		{name: "not a string", value: 1, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var k TokenKind

			err := k.UnmarshalGQL(tc.value)
			if tc.wantErr {
				assert.Check(t, is.ErrorIs(err, ErrInvalidTokenKind))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(k, tc.want))
		})
	}
}

func TestKindOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want TokenKind
	}{
		{name: "request", raw: RequestPrefix + "x", want: KindRequest},
		{name: "code", raw: CodePrefix + "x", want: KindCode},
		{name: "access", raw: AccessTokenPrefix + "x", want: KindAccess},
		{name: "refresh", raw: RefreshTokenPrefix + "x", want: KindRefresh},
		{name: "api token", raw: "tola_api-token"},
		{name: "empty", raw: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(KindOf(tc.raw), tc.want))
		})
	}
}

func TestIsAccessToken(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  string
		want bool
	}{
		{name: "access token", raw: AccessTokenPrefix + "x", want: true},
		{name: "refresh token", raw: RefreshTokenPrefix + "x"},
		{name: "api token", raw: "tola_api-token"},
		{name: "empty", raw: ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, is.Equal(IsAccessToken(tc.raw), tc.want))
		})
	}
}

func TestNewTokenIssuer(t *testing.T) {
	t.Parallel()

	keyring, _ := newTestKeyring(t)

	tests := []struct {
		name    string
		tm      *tokens.TokenManager
		wantErr error
	}{
		{name: "nil token manager", wantErr: ErrKeyringRequired},
		{name: "no keyring", tm: &tokens.TokenManager{}, wantErr: ErrKeyringRequired},
		{name: "keyring with an active key", tm: (&tokens.TokenManager{}).WithAPITokenKeyring(keyring)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			issuer, err := NewTokenIssuer(tc.tm)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, issuer != nil)
		})
	}
}

func TestIssue(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		kind          TokenKind
		removeKeyring bool
		wantErr       error
	}{
		{name: "request", kind: KindRequest},
		{name: "code", kind: KindCode},
		{name: "access", kind: KindAccess},
		{name: "refresh", kind: KindRefresh},
		{name: "unknown kind", kind: "BOGUS", wantErr: ErrTokenInvalid},
		{name: "keyring removed after startup", kind: KindAccess, removeKeyring: true, wantErr: tokens.ErrAPITokenKeyringNotConfigured},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			keyring, _ := newTestKeyring(t)
			tm := (&tokens.TokenManager{}).WithAPITokenKeyring(keyring)

			issuer, err := NewTokenIssuer(tm)
			assert.NilError(t, err)

			if tc.removeKeyring {
				tm.WithAPITokenKeyring(nil)
			}

			tok, err := issuer.Issue(tc.kind)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(tok.Kind, tc.kind))
			assert.Check(t, strings.HasPrefix(tok.Value, tc.kind.Prefix()), tok.Value)
			assert.Check(t, is.Equal(KindOf(tok.Value), tc.kind))
			assert.Check(t, !strings.Contains(tok.Hash, tok.Value))
			assert.Check(t, tok.ExpiresAt.After(time.Now()))

			other, err := issuer.Issue(tc.kind)
			assert.NilError(t, err)
			assert.Check(t, tok.Value != other.Value)
		})
	}
}

func TestIssueWithExpiresAt(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)
	expiresAt := time.Now().Add(90 * 24 * time.Hour)

	tests := []struct {
		name string
		kind TokenKind
	}{
		{name: "access", kind: KindAccess},
		{name: "refresh", kind: KindRefresh},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := issuer.Issue(tc.kind, WithExpiresAt(expiresAt))
			assert.NilError(t, err)

			assert.Check(t, tok.ExpiresAt.Equal(expiresAt))
			assert.Check(t, is.Equal(KindOf(tok.Value), tc.kind))
			assert.NilError(t, issuer.Verify(tok.Value, stored(tok)))
		})
	}

	t.Run("unknown kind", func(t *testing.T) {
		_, err := issuer.Issue("BOGUS", WithExpiresAt(expiresAt))
		assert.Check(t, is.ErrorIs(err, ErrTokenInvalid))
	})
}

func TestLookup(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)

	access, err := issuer.Issue(KindAccess)
	assert.NilError(t, err)

	refresh, err := issuer.Issue(KindRefresh)
	assert.NilError(t, err)

	_, secret, ok := strings.Cut(access.Value, ".")
	assert.Assert(t, ok)

	tests := []struct {
		name     string
		raw      string
		wantKind TokenKind
		wantID   string
		wantErr  error
	}{
		{name: "access token", raw: access.Value, wantKind: KindAccess, wantID: access.ID.String()},
		{name: "refresh token", raw: refresh.Value, wantKind: KindRefresh, wantID: refresh.ID.String()},
		{name: "refresh token renamed to access keys on the presented kind", raw: AccessTokenPrefix + strings.TrimPrefix(refresh.Value, RefreshTokenPrefix), wantKind: KindAccess, wantID: refresh.ID.String()},
		{name: "empty", raw: "", wantErr: ErrTokenInvalid},
		{name: "prefix only", raw: AccessTokenPrefix, wantErr: ErrTokenInvalid},
		{name: "garbage after prefix", raw: AccessTokenPrefix + "garbage", wantErr: ErrTokenInvalid},
		{name: "unknown prefix", raw: "nope_" + secret, wantErr: ErrTokenInvalid},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, id, err := issuer.Lookup(tc.raw)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
			assert.Check(t, is.Equal(kind, tc.wantKind))
			assert.Check(t, is.Equal(id.String(), tc.wantID))
		})
	}
}

func TestVerify(t *testing.T) {
	t.Parallel()

	issuer := newTestIssuer(t)

	tok, err := issuer.Issue(KindAccess)
	assert.NilError(t, err)

	other, err := issuer.Issue(KindAccess)
	assert.NilError(t, err)

	refresh, err := issuer.Issue(KindRefresh)
	assert.NilError(t, err)

	idPart, _, ok := strings.Cut(tok.Value, ".")
	assert.Assert(t, ok)

	withID := stored(tok)
	withID.ID = other.ID.String()

	withKeyVersion := stored(tok)
	withKeyVersion.KeyVersion = "v2"

	withMalformedID := stored(tok)
	withMalformedID.ID = "not-a-ulid"

	tests := []struct {
		name    string
		raw     string
		stored  StoredToken
		wantErr error
	}{
		{name: "matching record", raw: tok.Value, stored: stored(tok)},
		{name: "another token's record", raw: tok.Value, stored: stored(other), wantErr: ErrTokenInvalid},
		{name: "forged secret", raw: idPart + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), stored: stored(tok), wantErr: ErrTokenInvalid},
		{name: "stored id differs", raw: tok.Value, stored: withID, wantErr: ErrTokenInvalid},
		{name: "unknown key version", raw: tok.Value, stored: withKeyVersion, wantErr: ErrTokenInvalid},
		{name: "malformed stored id", raw: tok.Value, stored: withMalformedID, wantErr: ErrTokenInvalid},
		{name: "refresh token renamed to access", raw: AccessTokenPrefix + strings.TrimPrefix(refresh.Value, RefreshTokenPrefix), stored: stored(refresh), wantErr: ErrTokenKindMismatch},
		{name: "unknown prefix", raw: "nope_x", stored: stored(tok), wantErr: ErrTokenKindMismatch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := issuer.Verify(tc.raw, tc.stored)
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))
				return
			}

			assert.NilError(t, err)
		})
	}

	t.Run("key rotation", func(t *testing.T) {
		keyring, v1 := newTestKeyring(t)

		rotated, err := NewTokenIssuer((&tokens.TokenManager{}).WithAPITokenKeyring(keyring))
		assert.NilError(t, err)

		old, err := rotated.Issue(KindRefresh)
		assert.NilError(t, err)

		v2 := make([]byte, tokens.MinAPITokenSecretLength)
		_, err = rand.Read(v2)
		assert.NilError(t, err)

		assert.NilError(t, keyring.Upsert(tokens.APITokenKey{Version: "v2", Secret: v2, Status: tokens.KeyStatusActive}))
		assert.NilError(t, rotated.Verify(old.Value, stored(old)))

		fresh, err := rotated.Issue(KindRefresh)
		assert.NilError(t, err)
		assert.Check(t, is.Equal(fresh.KeyVersion, "v2"))

		assert.NilError(t, keyring.Upsert(tokens.APITokenKey{Version: "v1", Secret: v1, Status: tokens.KeyStatusRevoked}))
		assert.Check(t, is.ErrorIs(rotated.Verify(old.Value, stored(old)), ErrTokenInvalid))
		assert.NilError(t, rotated.Verify(fresh.Value, stored(fresh)))
	})
}
