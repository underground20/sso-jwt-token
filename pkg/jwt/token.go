package jwt

import (
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidTTL = fmt.Errorf("ttl must be greater than zero")
)

type Generator struct {
	TTL    time.Duration
	secret []byte
}

// NewGenerator create new generator for generate jwt token
func NewGenerator(secret string, ttl time.Duration) (*Generator, error) {
	if ttl <= 0 {
		return nil, ErrInvalidTTL
	}

	return &Generator{
		TTL:    ttl,
		secret: []byte(secret),
	}, nil
}

// Generate generate new jwt token with default claims
func (m *Generator) Generate(
	userID any,
	appID any,
	email string,
	roles []string,
	scopes []string,
) (string, error) {
	subject, err := toString(userID)
	if err != nil {
		return "", err
	}

	issuer, err := toString(appID)
	if err != nil {
		return "", err
	}

	claims := UserClaims{
		Email:  email,
		Roles:  roles,
		Scopes: scopes,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(m.TTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   subject,
			Issuer:    issuer,
		},
	}

	return m.GenerateFromClaims(&claims)
}

// GenerateFromClaims generate new jwt token with claims
func (m *Generator) GenerateFromClaims(claims *UserClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(m.secret)
}

// Parse parses, validates, and returns claims for a token
func Parse(tokenString string, secret string) (*UserClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &UserClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, jwt.ErrInvalidKey
		}
		return []byte(secret), nil
	})

	if err != nil {
		return nil, err
	}

	if !token.Valid {
		return nil, jwt.ErrSignatureInvalid
	}

	claims, ok := token.Claims.(*UserClaims)
	if !ok {
		return nil, jwt.ErrTokenInvalidClaims
	}

	return claims, nil
}

func toString(id any) (string, error) {
	switch v := id.(type) {
	case string:
		return v, nil
	case int:
		return strconv.Itoa(v), nil
	default:
		return "", fmt.Errorf("unsupported ID type: %T", id)
	}
}
