package user

import (
	"fmt"
	"time"

	"github.com/underground20/sso-jwt-token/pkg/jwt/token"
)

var (
	ErrInvalidTTL = fmt.Errorf("ttl must be greater than zero")
)

// TokenGenerator — specified generator for create user tokens.
type TokenGenerator struct {
	generator *token.Generator
	ttl       time.Duration
}

// NewTokenGenerator create new token generator with ttl and options.
func NewTokenGenerator(ttl time.Duration, opts ...token.Option) (*TokenGenerator, error) {
	if ttl <= 0 {
		return nil, ErrInvalidTTL
	}

	generator, err := token.NewGenerator(opts...)
	if err != nil {
		return nil, err
	}

	return &TokenGenerator{
		generator: generator,
		ttl:       ttl,
	}, nil
}

// Generate create new token.
func (g *TokenGenerator) Generate(subject, issuer string, userInfo Info, secret string) (string, error) {
	claims := NewUserClaims(g.ttl, subject, issuer, userInfo)
	return g.generator.Generate(claims, secret)
}

// Parse validate and parse token string, return claims.
func (g *TokenGenerator) Parse(tokenString string, secret string) (*Claims, error) {
	claims := &Claims{}
	_, err := g.generator.Parse(tokenString, claims, secret)
	if err != nil {
		return nil, err
	}
	return claims, nil
}
