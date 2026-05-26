package token

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	secret        = "secret"
	signingMethod = jwt.SigningMethodHS256
)

type myClaims struct {
	jwt.RegisteredClaims
}

func TestCreateAndParse(t *testing.T) {
	claims := myClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "user",
			Issuer:    "app",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	token, err := Create(claims, signingMethod, secret)

	require.NoError(t, err)
	assert.NotEmpty(t, token)

	parsedClaims := &myClaims{}
	parsedToken, err := Parse(token, secret, parsedClaims)
	require.NoError(t, err)

	assert.True(t, parsedToken.Valid)
	assert.Equal(t, claims.Subject, parsedClaims.Subject)
	assert.Equal(t, claims.Issuer, parsedClaims.Issuer)
}
