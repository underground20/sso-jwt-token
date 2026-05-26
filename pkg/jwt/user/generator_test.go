package user

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testSecret = "test-secret"
	testIssuer = "my-app"
)

func TestTokenGenerator(t *testing.T) {
	t.Run("invalid TTL", func(t *testing.T) {
		_, err := NewTokenGenerator(0)
		assert.Equal(t, ErrInvalidTTL, err)
	})

	t.Run("success generate and parse token", func(t *testing.T) {
		userInfo := Info{
			Email:  "test@example.com",
			Roles:  []string{"admin"},
			Scopes: []string{"read", "write"},
		}
		ttl := time.Hour

		gen, err := NewTokenGenerator(ttl)
		require.NoError(t, err)

		tokenString, err := gen.Generate(userInfo.Email, testIssuer, userInfo, testSecret)
		require.NoError(t, err)
		assert.NotEmpty(t, tokenString)

		parsedClaims, err := gen.Parse(tokenString, testSecret)
		require.NoError(t, err)

		assert.Equal(t, userInfo.Email, parsedClaims.Subject)
		assert.Equal(t, userInfo.Email, parsedClaims.Email)
		assert.Equal(t, testIssuer, parsedClaims.Issuer)
		assert.Equal(t, userInfo.Roles, parsedClaims.Roles)
		assert.Equal(t, userInfo.Scopes, parsedClaims.Scopes)

		expectedExp := time.Now().Add(ttl).Unix()
		assert.InDelta(t, expectedExp, parsedClaims.ExpiresAt.Unix(), 2, "exp claim не в пределах ожидаемого")
	})
}
