package tokens

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/oklog/ulid/v2"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

const (
	errCreateKeyring   = "failed to create keyring"
	errTokenGeneration = "expected token generation to succeed"
)

func TestNewAPITokenKeyring(t *testing.T) {
	key1 := APITokenKey{
		Version: "v1",
		Secret:  bytes.Repeat([]byte{0x01}, 32),
		Status:  KeyStatusActive,
	}

	key2 := APITokenKey{
		Version: "v2",
		Secret:  bytes.Repeat([]byte{0x02}, 32),
		Status:  KeyStatusDeprecated,
	}

	keyring, err := NewAPITokenKeyring(key1, key2)
	assert.NilError(t, err, "expected keyring to be created")

	version, err := keyring.CurrentVersion()
	assert.NilError(t, err, "expected current version")
	assert.Check(t, is.Equal(version, "v1"), "expected active version v1")

	v2, err := keyring.Get("v2")
	assert.NilError(t, err, "expected to retrieve deprecated key")
	assert.Check(t, is.Equal(v2.Status, KeyStatusDeprecated), "expected key v2 to remain deprecated")

	err = keyring.Upsert(APITokenKey{
		Version: "v3",
		Secret:  bytes.Repeat([]byte{0x03}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, "upsert active key failed")

	version, err = keyring.CurrentVersion()
	assert.NilError(t, err, "expected current version after upsert")
	assert.Check(t, is.Equal(version, "v3"), "expected active version v3")

	v1, err := keyring.Get("v1")
	assert.NilError(t, err, "expected to retrieve deprecated key v1")
	assert.Check(t, is.Equal(v1.Status, KeyStatusDeprecated), "expected key v1 to be deprecated after rotation")
}

func TestNewAPITokenKeyringValidation(t *testing.T) {
	_, err := NewAPITokenKeyring()
	assert.Check(t, is.ErrorIs(err, ErrAPITokenNoActiveKey))

	_, err = NewAPITokenKeyring(
		APITokenKey{
			Version: "v1",
			Secret:  bytes.Repeat([]byte{0x01}, 32),
			Status:  KeyStatusActive,
		},
		APITokenKey{
			Version: "v2",
			Secret:  bytes.Repeat([]byte{0x02}, 32),
			Status:  KeyStatusActive,
		},
	)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenMultipleActiveKeys))

	_, err = NewAPITokenKeyring(
		APITokenKey{
			Version: "v1",
			Secret:  nil,
			Status:  KeyStatusActive,
		},
	)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenSecretMissing))

	_, err = NewAPITokenKeyring(
		APITokenKey{
			Version: "",
			Secret:  bytes.Repeat([]byte{0x01}, 32),
			Status:  KeyStatusActive,
		},
	)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenMissingKeyVersion))

	_, err = NewAPITokenKeyring(
		APITokenKey{
			Version: "v1",
			Secret:  bytes.Repeat([]byte{0x01}, 32),
			Status:  KeyStatusDeprecated,
		},
		APITokenKey{
			Version: "v1",
			Secret:  bytes.Repeat([]byte{0x02}, 32),
		},
	)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenDuplicateKeyVersion))

	_, err = NewAPITokenKeyring(
		APITokenKey{
			Version: "v1",
			Secret:  bytes.Repeat([]byte{0x01}, 32),
			Status:  KeyStatusDeprecated,
		},
		APITokenKey{
			Version: "v2",
			Secret:  bytes.Repeat([]byte{0x02}, 32),
			Status:  KeyStatusDeprecated,
		},
	)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenNoActiveKey), "expected ErrAPITokenNoActiveKey when no key is active")
}

func TestGenerateAndVerifyAPIToken(t *testing.T) {
	keyring, err := NewAPITokenKeyring(APITokenKey{
		Version: "v1",
		Secret:  bytes.Repeat([]byte{0xAA}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, errCreateKeyring)

	tm := &TokenManager{}
	tm.WithAPITokenKeyring(keyring)
	tm.WithAPITokenConfig(defaultRuntimeAPITokenConfig())
	tm.withAPITokenEntropySource(bytes.NewReader(bytes.Repeat([]byte{0xBB}, 64)))

	token, err := tm.GenerateAPIToken()
	assert.NilError(t, err, errTokenGeneration)
	assert.Check(t, token.TokenID.Compare(ulid.ULID{}) != 0, "expected token ID to be set")
	assert.Check(t, is.Equal(token.KeyVersion, "v1"))

	id, secretBytes, err := parseOpaqueTokenWithConfig(token.Value, defaultRuntimeAPITokenConfig())
	assert.NilError(t, err, "expected to parse token")
	assert.Check(t, is.Equal(id, token.TokenID), "expected parsed token ID to match generated ID")
	assert.Check(t, is.Equal(opaqueEncoding.EncodeToString(secretBytes), token.Secret), "expected secret to match token")

	expected := computeAPITokenDigest(bytes.Repeat([]byte{0xAA}, 32), token.TokenID, secretBytes)
	assert.Check(t, is.DeepEqual(token.SecretDigest, expected), "expected digest bytes to be returned for convenience")
	assert.Check(t, is.Equal(token.Hash, opaqueEncoding.EncodeToString(expected)), "expected stored hash to match computed")

	returnedID, err := tm.VerifyAPIToken(token.Value, token.Hash, token.KeyVersion)
	assert.NilError(t, err, "expected token verification to succeed")
	assert.Check(t, is.Equal(returnedID, token.TokenID), "expected verification to return token ID")
}

func TestAPITokenCustomFormat(t *testing.T) {
	keyring, err := NewAPITokenKeyring(APITokenKey{
		Version: "v1",
		Secret:  bytes.Repeat([]byte{0xAB}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, errCreateKeyring)

	tm := &TokenManager{}
	tm.WithAPITokenKeyring(keyring)
	tm.WithAPITokenConfig(defaultRuntimeAPITokenConfig())
	tm.withAPITokenEntropySource(bytes.NewReader(bytes.Repeat([]byte{0xCD}, 128)))

	options := []APITokenOption{
		WithAPITokenSecretSize(48),
		WithAPITokenDelimiter("-"),
		WithAPITokenPrefix("ol_"),
	}

	token, err := tm.GenerateAPIToken(options...)
	assert.NilError(t, err, errTokenGeneration)

	runtimeCfg := defaultRuntimeAPITokenConfig()

	for _, opt := range options {
		if opt == nil {
			continue
		}

		assert.NilError(t, opt(&runtimeCfg), "failed applying option")
	}

	id, secretBytes, err := parseOpaqueTokenWithConfig(token.Value, runtimeCfg)
	assert.NilError(t, err, "expected custom token to parse")
	assert.Check(t, strings.HasPrefix(token.Value, "ol_"), "expected custom prefix, got %s", token.Value)
	assert.Check(t, is.Equal(opaqueEncoding.EncodeToString(secretBytes), token.Secret), "expected stored secret to remain unchanged")

	returnedID, err := tm.VerifyAPIToken(token.Value, token.Hash, token.KeyVersion, options...)
	assert.NilError(t, err, "verification with custom format failed")
	assert.Check(t, is.Equal(returnedID, id), "expected verification to return custom token ID")
}

func TestAPITokenInvalidOptions(t *testing.T) {
	keyring, err := NewAPITokenKeyring(APITokenKey{
		Version: "v1",
		Secret:  bytes.Repeat([]byte{0x01}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, errCreateKeyring)

	tm := &TokenManager{}
	tm.WithAPITokenKeyring(keyring)
	tm.WithAPITokenConfig(defaultRuntimeAPITokenConfig())

	_, err = tm.GenerateAPIToken(WithAPITokenSecretSize(0))
	assert.Check(t, is.ErrorIs(err, ErrAPITokenSecretSizeInvalid))

	_, err = tm.GenerateAPIToken(WithAPITokenDelimiter(""))
	assert.Check(t, is.ErrorIs(err, ErrAPITokenDelimiterInvalid))
}

func TestVerifyAPITokenFailures(t *testing.T) {
	keyring, err := NewAPITokenKeyring(APITokenKey{
		Version: "v1",
		Secret:  bytes.Repeat([]byte{0xAA}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, errCreateKeyring)

	tm := &TokenManager{}
	tm.WithAPITokenKeyring(keyring)
	tm.WithAPITokenConfig(defaultRuntimeAPITokenConfig())
	tm.withAPITokenEntropySource(bytes.NewReader(bytes.Repeat([]byte{0xCC}, 32)))

	token, err := tm.GenerateAPIToken()
	assert.NilError(t, err, errTokenGeneration)

	_, err = tm.VerifyAPIToken(token.Value, token.Hash, "missing")
	assert.Check(t, is.ErrorIs(err, ErrAPITokenKeyVersionUnknown))

	_, err = tm.VerifyAPIToken("bad-format", token.Hash, token.KeyVersion)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenInvalidFormat))

	_, err = tm.VerifyAPIToken(token.Value, "*not-base64*", token.KeyVersion)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenHashInvalid))

	_, secretBytes, err := parseOpaqueTokenWithConfig(token.Value, defaultRuntimeAPITokenConfig())
	assert.NilError(t, err, "failed to parse token")

	modified := append([]byte(nil), secretBytes...)
	modified[0] ^= 0xFF

	cfg := defaultRuntimeAPITokenConfig()
	invalidValue := token.TokenID.String() + cfg.Delimiter + opaqueEncoding.EncodeToString(modified)

	_, err = tm.VerifyAPIToken(invalidValue, token.Hash, token.KeyVersion)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenVerificationFailed))

	err = keyring.Upsert(APITokenKey{
		Version: "v2",
		Secret:  bytes.Repeat([]byte{0xDD}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, "failed to promote new active key")

	err = keyring.Upsert(APITokenKey{
		Version: token.KeyVersion,
		Secret:  bytes.Repeat([]byte{0xAA}, 32),
		Status:  KeyStatusRevoked,
	})
	assert.NilError(t, err, "failed to revoke previous key")

	_, err = tm.VerifyAPIToken(token.Value, token.Hash, token.KeyVersion)
	assert.Check(t, is.ErrorIs(err, ErrAPITokenKeyRevoked))
}

func TestHashAPITokenComponents(t *testing.T) {
	keyring, err := NewAPITokenKeyring(APITokenKey{
		Version: "v1",
		Secret:  bytes.Repeat([]byte{0xAA}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, errCreateKeyring)

	tm := &TokenManager{}
	tm.WithAPITokenKeyring(keyring)
	tm.WithAPITokenConfig(defaultRuntimeAPITokenConfig())
	tm.withAPITokenEntropySource(bytes.NewReader(bytes.Repeat([]byte{0xDD}, 32)))

	token, err := tm.GenerateAPIToken()
	assert.NilError(t, err, errTokenGeneration)

	err = keyring.Upsert(APITokenKey{
		Version: "v2",
		Secret:  bytes.Repeat([]byte{0xEE}, 32),
		Status:  KeyStatusActive,
	})
	assert.NilError(t, err, "failed to rotate key")

	newHash, err := tm.HashAPITokenComponents(token.TokenID, token.Secret, "v2")
	assert.NilError(t, err, "expected rehash to succeed")
	assert.Check(t, newHash != "", "expected new hash to be returned")

	_, err = tm.VerifyAPIToken(token.Value, newHash, "v2")
	assert.NilError(t, err, "expected verification with rotated key to succeed")
}

func TestParseAPITokenID(t *testing.T) {
	keyring, err := NewAPITokenKeyring(APITokenKey{Version: "v1", Secret: make([]byte, MinAPITokenSecretLength), Status: KeyStatusActive})
	assert.NilError(t, err, errCreateKeyring)

	tm := (&TokenManager{}).WithAPITokenKeyring(keyring)

	generated, err := tm.GenerateAPIToken(WithAPITokenPrefix("tst_"))
	assert.NilError(t, err, errTokenGeneration)
	assert.Assert(t, len(generated.Secret)%4 != 0, "expected the encoded secret to carry padding bits")

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

	last := strings.IndexByte(alphabet, generated.Secret[len(generated.Secret)-1])
	paddingChanged := generated.Secret[:len(generated.Secret)-1] + string(alphabet[last^1])

	tests := []struct {
		name    string
		value   string
		prefix  string
		wantID  ulid.ULID
		wantErr error
	}{
		{name: "matching prefix", value: generated.Value, prefix: "tst_", wantID: generated.TokenID},
		{name: "wrong prefix", value: generated.Value, prefix: "other_", wantErr: ErrAPITokenInvalidFormat},
		{name: "malformed token", value: "tst_not-a-token", prefix: "tst_", wantErr: ErrAPITokenInvalidFormat},
		{name: "lowercase id", value: "tst_" + strings.ToLower(generated.TokenID.String()) + "." + generated.Secret, prefix: "tst_", wantErr: ErrAPITokenInvalidFormat},
		{name: "secret with changed padding bits", value: "tst_" + generated.TokenID.String() + "." + paddingChanged, prefix: "tst_", wantErr: ErrAPITokenInvalidFormat},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, err := tm.ParseAPITokenID(tc.value, WithAPITokenPrefix(tc.prefix))
			if tc.wantErr != nil {
				assert.Check(t, is.ErrorIs(err, tc.wantErr))

				return
			}

			assert.NilError(t, err, "expected parse to succeed")
			assert.Check(t, is.Equal(id, tc.wantID))
		})
	}
}

func TestLoadAPITokenKeyringFromEnv(t *testing.T) {
	secretActive := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x10}, 32))
	secretDeprecated := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x20}, 32))

	t.Setenv("IAM_API_TOKEN_KEY_v1", "active:"+secretActive)
	t.Setenv("IAM_API_TOKEN_KEY_v2", secretDeprecated)

	keyring, err := LoadAPITokenKeyringFromEnv(DefaultAPITokenEnvPrefix)
	assert.NilError(t, err, "expected keyring to load from env")

	version, err := keyring.CurrentVersion()
	assert.NilError(t, err, "failed to get current version")
	assert.Check(t, is.Equal(version, "v1"), "expected active version from env to be v1")

	v2, err := keyring.Get("v2")
	assert.NilError(t, err, "expected to retrieve deprecated key")
	assert.Check(t, is.Equal(v2.Status, KeyStatusDeprecated), "expected key v2 to be deprecated")
}

func TestLoadAPITokenKeyringFromEnvErrors(t *testing.T) {
	t.Run("prefix required", func(t *testing.T) {
		_, err := LoadAPITokenKeyringFromEnv("")
		assert.Check(t, is.ErrorIs(err, ErrAPITokenEnvPrefixRequired))
	})

	t.Run("no keys found", func(t *testing.T) {
		_, err := LoadAPITokenKeyringFromEnv(DefaultAPITokenEnvPrefix)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenNoKeysFound))
	})

	t.Run("invalid status", func(t *testing.T) {
		secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x30}, 32))
		t.Setenv("IAM_API_TOKEN_KEY_v1", "unknown:"+secret)

		_, err := LoadAPITokenKeyringFromEnv(DefaultAPITokenEnvPrefix)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenInvalidStatus))
	})

	t.Run("invalid secret", func(t *testing.T) {
		t.Setenv("IAM_API_TOKEN_KEY_v1", "active:!!!")

		_, err := LoadAPITokenKeyringFromEnv(DefaultAPITokenEnvPrefix)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenSecretInvalid))
	})

	t.Run("missing version suffix", func(t *testing.T) {
		secret := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x40}, 32))
		t.Setenv(DefaultAPITokenEnvPrefix, "active:"+secret)

		_, err := LoadAPITokenKeyringFromEnv(DefaultAPITokenEnvPrefix)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenVersionFromEnvMissing))
	})
}

func TestNewAPITokenKeyringFromConfig(t *testing.T) {
	cfg := APITokenConfig{
		Keys: map[string]APITokenKeyConfig{
			"2024-10": {
				Secret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32)),
				Status: "deprecated",
			},
			"2025-01": {
				Secret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32)),
				Status: "active",
			},
		},
	}

	keyring, err := NewAPITokenKeyringFromConfig(cfg)
	assert.NilError(t, err, "expected keyring from config")

	version, err := keyring.CurrentVersion()
	assert.NilError(t, err, "failed to get active version")
	assert.Check(t, is.Equal(version, "2025-01"))

	deprecated, err := keyring.Get("2024-10")
	assert.NilError(t, err, "expected to get deprecated key")
	assert.Check(t, is.Equal(deprecated.Status, KeyStatusDeprecated))
}

func TestNewAPITokenKeyringFromConfigErrors(t *testing.T) {
	t.Run("no keys", func(t *testing.T) {
		cfg := APITokenConfig{}
		_, err := NewAPITokenKeyringFromConfig(cfg)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenNoKeysFound))
	})

	t.Run("invalid status", func(t *testing.T) {
		cfg := APITokenConfig{
			Keys: map[string]APITokenKeyConfig{
				"v1": {
					Secret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32)),
					Status: "invalid",
				},
			},
		}

		_, err := NewAPITokenKeyringFromConfig(cfg)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenInvalidStatus))
	})

	t.Run("invalid secret", func(t *testing.T) {
		cfg := APITokenConfig{
			Keys: map[string]APITokenKeyConfig{
				"v1": {
					Secret: "!!!",
					Status: "active",
				},
			},
		}

		_, err := NewAPITokenKeyringFromConfig(cfg)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenSecretInvalid))
	})

	t.Run("missing version", func(t *testing.T) {
		cfg := APITokenConfig{
			Keys: map[string]APITokenKeyConfig{
				"": {
					Secret: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 32)),
					Status: "active",
				},
			},
		}

		_, err := NewAPITokenKeyringFromConfig(cfg)
		assert.Check(t, is.ErrorIs(err, ErrAPITokenMissingKeyVersion))
	})
}

func TestGenerateAPITokenKeyMaterial(t *testing.T) {
	version, secret, err := GenerateAPITokenKeyMaterial()
	assert.NilError(t, err, "expected key material generation to succeed")
	assert.Check(t, is.Len(secret, DefaultAPITokenSecretSize))

	_, err = ulid.Parse(version)
	assert.NilError(t, err, "expected version to be ULID-compatible, got %s", version)
}
