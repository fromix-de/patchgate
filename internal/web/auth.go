package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/fromix-de/patchgate/internal/store"
)

// errUnauthorized is returned for wrong or missing credentials.
var errUnauthorized = errors.New("unauthorized")

// Authenticator verifies HTTP Basic credentials against the user table.
//
// bcrypt is deliberately slow, so successful logins are cached for a short
// time. The cache stores an HMAC of the credentials under a random
// per-process key, never the password itself. The number of concurrent
// bcrypt checks is limited and failures are delayed to slow down guessing.
type Authenticator struct {
	store        *store.Store
	cacheTTL     time.Duration
	failureDelay time.Duration
	slots        chan struct{}
	cacheKey     []byte
	dummyHash    []byte

	mu    sync.Mutex
	cache map[string]cachedLogin
}

type cachedLogin struct {
	digest  []byte
	user    store.User
	expires time.Time
}

// NewAuthenticator creates an Authenticator.
func NewAuthenticator(db *store.Store, cacheTTL, failureDelay time.Duration, maxConcurrent, bcryptCost int) (*Authenticator, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate cache key: %w", err)
	}
	dummy, err := bcrypt.GenerateFromPassword(key, bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("generate dummy hash: %w", err)
	}
	return &Authenticator{
		store:        db,
		cacheTTL:     cacheTTL,
		failureDelay: failureDelay,
		slots:        make(chan struct{}, maxConcurrent),
		cacheKey:     key,
		dummyHash:    dummy,
		cache:        map[string]cachedLogin{},
	}, nil
}

// Authenticate returns the user for valid credentials.
func (a *Authenticator) Authenticate(ctx context.Context, username, password string) (store.User, error) {
	digest := a.digest(username, password)
	if user, ok := a.cached(username, digest); ok {
		return user, nil
	}
	user, err := a.verify(ctx, username, password)
	if err != nil {
		a.delay(ctx)
		return store.User{}, err
	}
	a.mu.Lock()
	a.cache[username] = cachedLogin{digest: digest, user: user, expires: time.Now().Add(a.cacheTTL)}
	a.mu.Unlock()
	return user, nil
}

// Forget removes cached logins of username, for example after a password
// or role change.
func (a *Authenticator) Forget(username string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.cache, username)
}

func (a *Authenticator) digest(username, password string) []byte {
	mac := hmac.New(sha256.New, a.cacheKey)
	mac.Write([]byte(username))
	mac.Write([]byte{0})
	mac.Write([]byte(password))
	return mac.Sum(nil)
}

func (a *Authenticator) cached(username string, digest []byte) (store.User, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.cache[username]
	if !ok || time.Now().After(entry.expires) {
		delete(a.cache, username)
		return store.User{}, false
	}
	if subtle.ConstantTimeCompare(entry.digest, digest) != 1 {
		return store.User{}, false
	}
	return entry.user, true
}

// verify checks the password with bcrypt. Unknown users are compared
// against a dummy hash so that response times do not reveal valid names.
func (a *Authenticator) verify(ctx context.Context, username, password string) (store.User, error) {
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-ctx.Done():
		return store.User{}, ctx.Err()
	}
	user, err := a.store.Q().UserByName(ctx, username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return store.User{}, err
	}
	hash := a.dummyHash
	if err == nil {
		hash = []byte(user.PasswordHash)
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil || err != nil {
		return store.User{}, errUnauthorized
	}
	return user, nil
}

func (a *Authenticator) delay(ctx context.Context) {
	timer := time.NewTimer(a.failureDelay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// HashPassword returns a bcrypt hash of password.
func HashPassword(password string, cost int) (string, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), cost)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hash), nil
}

// CheckPassword reports whether password matches hash.
func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
