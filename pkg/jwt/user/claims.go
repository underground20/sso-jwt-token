package user

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Claims include jwt.RegisteredClaims and custom fields
type Claims struct {
	Info
	jwt.RegisteredClaims
}

type Info struct {
	Email  string   `json:"email"`
	Roles  []string `json:"roles,omitempty"`
	Scopes []string `json:"scopes,omitempty"`
}

// NewUserClaims create claims with preset values
func NewUserClaims(duration time.Duration, subject, issuer string, userInfo Info) Claims {
	return Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(duration)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   subject,
			Issuer:    issuer,
		},
		Info: userInfo,
	}
}
