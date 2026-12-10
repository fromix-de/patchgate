package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"

	"github.com/fromix-de/patchgate/internal/store"
)

const (
	csrfField  = "csrf_token"
	csrfHeader = "X-CSRF-Token"
)

// CSRF issues and verifies synchronizer tokens. A token is an HMAC over the
// user's id and name under a random per-process key, so it is bound to the
// authenticated user and invalidated by a restart.
type CSRF struct {
	key []byte
}

// NewCSRF creates a CSRF protector with a fresh random key.
func NewCSRF() (*CSRF, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate csrf key: %w", err)
	}
	return &CSRF{key: key}, nil
}

// Token returns the token for user.
func (c *CSRF) Token(user store.User) string {
	return base64.RawURLEncoding.EncodeToString(c.mac(user))
}

// Valid reports whether token belongs to user.
func (c *CSRF) Valid(user store.User, token string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return false
	}
	return hmac.Equal(decoded, c.mac(user))
}

func (c *CSRF) mac(user store.User) []byte {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte("csrf\x00"))
	mac.Write([]byte(strconv.FormatInt(user.ID, 10)))
	mac.Write([]byte{0})
	mac.Write([]byte(user.Username))
	return mac.Sum(nil)
}
