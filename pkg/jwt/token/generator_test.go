package token

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	testSecret = "test-secret"
	testIssuer = "my-app"
)

func TestGenerator(t *testing.T) {
	t.Run("create generator with custom signing method", func(t *testing.T) {
		gen, err := NewGenerator(WithSigningMethod(jwt.SigningMethodHS512))
		require.NoError(t, err)
		assert.Equal(t, jwt.SigningMethodHS512, gen.signingMethod)
	})

	t.Run("generate and parse token", func(t *testing.T) {
		gen, err := NewGenerator()
		require.NoError(t, err)

		claims := jwt.MapClaims{
			"sub":  "12345",
			"iss":  testIssuer,
			"exp":  jwt.NewNumericDate(time.Now().Add(time.Hour)),
			"data": "custom-data",
		}

		tokenString, err := gen.Generate(claims, testSecret)
		require.NoError(t, err)
		assert.NotEmpty(t, tokenString)

		parsedClaims := jwt.MapClaims{}
		token, err := gen.Parse(tokenString, parsedClaims, testSecret)
		require.NoError(t, err)
		require.True(t, token.Valid)

		assert.Equal(t, "12345", parsedClaims["sub"])
		assert.Equal(t, "custom-data", parsedClaims["data"])
	})
}
