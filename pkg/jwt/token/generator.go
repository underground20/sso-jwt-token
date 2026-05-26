package token

import (
	"fmt"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidSigningMethod = fmt.Errorf("signing method is required")
)

// Generator — common generator for JWT tokens
type Generator struct {
	signingMethod jwt.SigningMethod
}

// Option - function for configure Generator
type Option func(*Generator)

// NewGenerator create new Generator with default signing method HS256.
func NewGenerator(opts ...Option) (*Generator, error) {
	g := &Generator{
		signingMethod: jwt.SigningMethodHS256,
	}

	for _, opt := range opts {
		opt(g)
	}

	if g.signingMethod == nil {
		return nil, ErrInvalidSigningMethod
	}

	return g, nil
}

// WithSigningMethod set signing method for Generator.
func WithSigningMethod(method jwt.SigningMethod) Option {
	return func(g *Generator) {
		g.signingMethod = method
	}
}

// Generate create new token with custom claims and secret.
func (g *Generator) Generate(claims jwt.Claims, secret string) (string, error) {
	return Create(claims, g.signingMethod, secret)
}

// Parse validate and parse token string, return jwt.Token.
func (g *Generator) Parse(tokenString string, claims jwt.Claims, secret string) (*jwt.Token, error) {
	return Parse(tokenString, secret, claims)
}
