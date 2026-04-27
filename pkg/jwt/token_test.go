package jwt

import (
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	secret = "test-secret"
	appID  = 1
)

func TestNewGeneratorWithInvalidTtl(t *testing.T) {
	_, err := NewGenerator(secret, 0)

	assert.Equal(t, ErrInvalidTTL, err)
}

func TestGenerateAndParse(t *testing.T) {
	tests := []struct {
		name     string
		userID   any
		email    string
		roles    []string
		scopes   []string
		duration time.Duration
	}{
		{
			name:     "Successful token generation",
			userID:   "1",
			email:    "test@example.com",
			duration: time.Hour,
		},
		{
			name:     "User with empty email",
			userID:   "4",
			email:    "",
			duration: time.Hour,
		},
		{
			name:     "User with roles and permissions",
			userID:   "1",
			roles:    []string{"admin"},
			scopes:   []string{"read", "write"},
			email:    "test@example.com",
			duration: time.Hour,
		},
		{
			name:     "User with string ID",
			userID:   "55824723-c4b4-499b-8d71-07839ddd34e9",
			email:    "test@example.com",
			duration: time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			generator, _ := NewGenerator(secret, tt.duration)
			tokenString, err := generator.Generate(tt.userID, appID, tt.email, tt.roles, tt.scopes)

			require.NoError(t, err)
			assert.NotEmpty(t, tokenString)

			claims, err := Parse(tokenString, secret)
			require.NoError(t, err)

			assert.Equal(t, tt.roles, claims.Roles)
			assert.Equal(t, tt.scopes, claims.Scopes)

			parsedAppID, _ := strconv.Atoi(claims.Issuer)
			assert.Equal(t, tt.userID, claims.Subject)
			assert.Equal(t, tt.email, claims.Email)
			assert.Equal(t, appID, parsedAppID)
			expectedExp := time.Now().Add(tt.duration).Unix()
			assert.InDelta(t, expectedExp, claims.ExpiresAt.Unix(), 1, "exp claim is not within a second of expected")
		})
	}
}
