package jwt

import "github.com/golang-jwt/jwt/v5"

type UserClaims struct {
	Email  string   `json:"email"`
	Roles  []string `json:"roles,omitempty"`
	Scopes []string `json:"scopes,omitempty"`
	jwt.RegisteredClaims
}
