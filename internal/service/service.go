// Package service holds the business rules (validation, credential handling)
// shared by the CLI, the web handlers and, later, the admin API.
package service

import (
	"context"
	"errors"
	"fmt"
	"sync"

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
	st     *store.Store
	issuer string
	keys   keyring
	// defaultAlg signs the tokens of clients that choose no algorithm; empty
	// means DefaultSigningAlg. Set it before serving requests.
	defaultAlg string
}

// New returns a Service backed by st. issuer is the public base URL (the "iss"
// of every token), without a trailing slash.
func New(st *store.Store, issuer string) *Service { return &Service{st: st, issuer: issuer} }

// Issuer returns the issuer URL.
func (s *Service) Issuer() string { return s.issuer }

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
	// PostLogoutRedirectURIs are where RP-initiated logout may redirect to; same
	// rules as redirect URIs, but optional.
	PostLogoutRedirectURIs []string
	Scopes                 []string // must include "openid" for the authorization code flow
	GrantTypes             []string // default: derived from the scopes (see defaultGrants)
	Confidential           bool     // true: a client secret is generated
	// SigningAlg is ES256 or RS256; empty uses the server default.
	SigningAlg string
}

// CreateClient validates and stores a client. For confidential clients it
// returns the generated secret, which is not stored and cannot be retrieved later.
func (s *Service) CreateClient(ctx context.Context, p CreateClientParams) (store.Client, string, error) {
	c, err := s.validateClient(ctx, p)
	if err != nil {
		return store.Client{}, "", err
	}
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
