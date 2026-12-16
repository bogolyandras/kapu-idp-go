// Package service holds the business rules (validation, credential handling)
// shared by the CLI, the web handlers and, later, the admin API.
package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"kapu-idp-go/internal/crypto"
	"kapu-idp-go/internal/store"
)

var (
	// ErrInvalidCredentials is the only failure Authenticate reports for a
	// bad username or password, so callers cannot leak which one was wrong.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrConflict means the user, client or key already exists.
	ErrConflict = errors.New("already exists")
	// ErrNotFound means the referenced client or key does not exist.
	ErrNotFound = errors.New("not found")
)

// ValidationError describes input that violates a business rule.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

func invalid(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// Service implements the use cases on top of the store.
type Service struct {
	st *store.Store
}

// New returns a Service backed by st.
func New(st *store.Store) *Service { return &Service{st: st} }

// CreateUserParams are the inputs of CreateUser.
type CreateUserParams struct {
	Username string
	Email    string
	Password string
	IsAdmin  bool
}

// CreateUser validates the input, hashes the password with argon2id and
// stores the user.
func (s *Service) CreateUser(ctx context.Context, p CreateUserParams) (store.User, error) {
	if err := validateUsername(p.Username); err != nil {
		return store.User{}, err
	}
	if err := validateEmail(p.Email); err != nil {
		return store.User{}, err
	}
	if err := validatePassword(p.Password); err != nil {
		return store.User{}, err
	}
	hash, err := crypto.HashPassword(p.Password)
	if err != nil {
		return store.User{}, err
	}
	u, err := s.st.CreateUser(ctx, p.Username, p.Email, hash, p.IsAdmin)
	if errors.Is(err, store.ErrConflict) {
		return store.User{}, fmt.Errorf("user with that username or email: %w", ErrConflict)
	}
	return u, err
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// Authenticate checks a username and password. Every failure, including an
// unknown user, returns ErrInvalidCredentials, and an unknown user still costs
// one argon2id verification so response time does not reveal which usernames exist.
func (s *Service) Authenticate(ctx context.Context, username, password string) (store.User, error) {
	if len(password) > maxPasswordLen || len(username) > maxUsernameLen {
		return store.User{}, ErrInvalidCredentials
	}
	u, err := s.st.UserByUsername(ctx, username)
	if errors.Is(err, store.ErrNotFound) {
		dummyOnce.Do(func() { dummyHash, _ = crypto.HashPassword("kapu-dummy-password") })
		crypto.VerifyPassword(password, dummyHash)
		return store.User{}, ErrInvalidCredentials
	}
	if err != nil {
		return store.User{}, err
	}
	ok, err := crypto.VerifyPassword(password, u.PasswordHash)
	if err != nil || !ok {
		return store.User{}, ErrInvalidCredentials
	}
	return u, nil
}

// CreateClientParams are the inputs of CreateClient.
type CreateClientParams struct {
	ID           string
	Name         string // defaults to ID
	RedirectURIs []string
	Scopes       []string // must include "openid"
	Confidential bool     // true: a client secret is generated
}

// CreateClient validates and stores a client. For confidential clients it
// returns the generated secret, which is not stored and cannot be retrieved later.
func (s *Service) CreateClient(ctx context.Context, p CreateClientParams) (store.Client, string, error) {
	if err := validateIdentifier("client id", p.ID); err != nil {
		return store.Client{}, "", err
	}
	if p.Name == "" {
		p.Name = p.ID
	}
	if len(p.Name) > 128 {
		return store.Client{}, "", invalid("client name must be at most 128 characters")
	}
	uris, err := validateRedirectURIs(p.RedirectURIs)
	if err != nil {
		return store.Client{}, "", err
	}
	scopes, err := validateScopes(p.Scopes)
	if err != nil {
		return store.Client{}, "", err
	}

	c := store.Client{ID: p.ID, Name: p.Name, Scopes: scopes, RedirectURIs: uris}
	var secret string
	if p.Confidential {
		if secret, err = crypto.RandomToken(32); err != nil {
			return store.Client{}, "", err
		}
		c.SecretHash = crypto.HashToken(secret)
	}
	c, err = s.st.CreateClient(ctx, c)
	if errors.Is(err, store.ErrConflict) {
		return store.Client{}, "", fmt.Errorf("client %q: %w", p.ID, ErrConflict)
	}
	return c, secret, err
}

// ListClients returns all clients.
func (s *Service) ListClients(ctx context.Context) ([]store.Client, error) {
	return s.st.ListClients(ctx)
}

// DeleteClient removes a client.
func (s *Service) DeleteClient(ctx context.Context, id string) error {
	err := s.st.DeleteClient(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("client %q: %w", id, ErrNotFound)
	}
	return err
}

// KeyPrefix starts every admin key so leaked keys are recognisable.
const KeyPrefix = "kapu_"

// CreateAdminKey creates a key named name. ttl <= 0 means it never expires.
// The returned key is shown once; only its hash is stored.
func (s *Service) CreateAdminKey(ctx context.Context, name string, ttl time.Duration) (string, store.AdminKey, error) {
	if err := validateIdentifier("key name", name); err != nil {
		return "", store.AdminKey{}, err
	}
	if ttl < 0 {
		return "", store.AdminKey{}, invalid("expiry must be positive")
	}
	tok, err := crypto.RandomToken(32)
	if err != nil {
		return "", store.AdminKey{}, err
	}
	key := KeyPrefix + tok
	var exp *time.Time
	if ttl > 0 {
		t := time.Now().Add(ttl)
		exp = &t
	}
	k, err := s.st.CreateAdminKey(ctx, name, crypto.HashToken(key), exp)
	if errors.Is(err, store.ErrConflict) {
		return "", store.AdminKey{}, fmt.Errorf("admin key %q: %w", name, ErrConflict)
	}
	if err != nil {
		return "", store.AdminKey{}, err
	}
	return key, k, nil
}

// ListAdminKeys returns all admin keys (metadata only).
func (s *Service) ListAdminKeys(ctx context.Context) ([]store.AdminKey, error) {
	return s.st.ListAdminKeys(ctx)
}

// RevokeAdminKey revokes the named key.
func (s *Service) RevokeAdminKey(ctx context.Context, name string) error {
	err := s.st.RevokeAdminKey(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("admin key %q: %w", name, ErrNotFound)
	}
	return err
}
