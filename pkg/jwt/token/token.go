package token

import "github.com/golang-jwt/jwt/v5"

// Create creates new token with claims, signing method and secret
func Create(claims jwt.Claims, signingMethod jwt.SigningMethod, secret string) (string, error) {
	token := jwt.NewWithClaims(signingMethod, claims)
	return token.SignedString([]byte(secret))
}

// Parse parses and validates token string
func Parse(tokenString string, secret string, claims jwt.Claims) (*jwt.Token, error) {
	token, err := jwt.ParseWithClaims(tokenString, claims, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(jwt.SigningMethod); !ok {
			return nil, jwt.ErrInvalidKey
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, err
	}

	return token, nil
}
