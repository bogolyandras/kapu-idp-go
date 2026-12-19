package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
)

// Client is a registered OAuth client (relying party).
type Client struct {
	ID           string
	Name         string
	SecretHash   string // empty for public clients
	Scopes       []string
	GrantTypes   []string // authorization_code, refresh_token, client_credentials
	RedirectURIs []string
	// PostLogoutRedirectURIs are where RP-initiated logout may redirect to.
	PostLogoutRedirectURIs []string
	// SigningAlg is the algorithm of the client's tokens (ES256 or RS256); empty
	// means the server default.
	SigningAlg string
	CreatedAt  time.Time
}

// nullableAlg stores an empty algorithm as NULL.
func nullableAlg(alg string) any {
	if alg == "" {
		return nil
	}
	return alg
}

// Public reports whether the client has no secret (PKCE only).
func (c Client) Public() bool { return c.SecretHash == "" }

// CreateClient inserts a client and its redirect URIs atomically. secretHash is
// empty for public clients. Returns ErrConflict if the ID is taken.
func (s *Store) CreateClient(ctx context.Context, c Client) (Client, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Client{}, err
	}
	defer tx.Rollback()

	var secret any
	if c.SecretHash != "" {
		secret = c.SecretHash
	}
	now := time.Now().UTC().Unix()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO clients (id, name, secret_hash, scopes, grant_types, signing_alg, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Name, secret, strings.Join(c.Scopes, " "), strings.Join(c.GrantTypes, " "), nullableAlg(c.SigningAlg), now); err != nil {
		if isConflict(err) {
			return Client{}, ErrConflict
		}
		return Client{}, err
	}
	for _, uri := range c.RedirectURIs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_redirect_uris (client_id, uri) VALUES (?, ?)`, c.ID, uri); err != nil {
			if isConflict(err) { // duplicate URI in the input
				continue
			}
			return Client{}, err
		}
	}
	if err := insertPostLogoutURIs(ctx, tx, c); err != nil {
		return Client{}, err
	}
	if err := tx.Commit(); err != nil {
		return Client{}, err
	}
	return s.ClientByID(ctx, c.ID)
}

func insertPostLogoutURIs(ctx context.Context, tx *sql.Tx, c Client) error {
	for _, uri := range c.PostLogoutRedirectURIs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO client_post_logout_uris (client_id, uri) VALUES (?, ?)`, c.ID, uri); err != nil {
			return err
		}
	}
	return nil
}

// ClientByID returns the client with its redirect URIs, or ErrNotFound.
func (s *Store) ClientByID(ctx context.Context, id string) (Client, error) {
	var c Client
	var secret, alg sql.NullString
	var scopes, grants string
	var created int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, secret_hash, scopes, grant_types, signing_alg, created_at FROM clients WHERE id = ?`, id).
		Scan(&c.ID, &c.Name, &secret, &scopes, &grants, &alg, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Client{}, ErrNotFound
	}
	if err != nil {
		return Client{}, err
	}
	c.SecretHash = secret.String
	c.SigningAlg = alg.String
	c.Scopes = strings.Fields(scopes)
	c.GrantTypes = strings.Fields(grants)
	c.CreatedAt = time.Unix(created, 0).UTC()
	if c.RedirectURIs, err = s.uriList(ctx, "client_redirect_uris", id); err != nil {
		return Client{}, err
	}
	c.PostLogoutRedirectURIs, err = s.uriList(ctx, "client_post_logout_uris", id)
	return c, err
}

// ListClients returns all clients ordered by ID.
func (s *Store) ListClients(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close() // the pool has a single connection: release it before the next queries
	if err := rows.Err(); err != nil {
		return nil, err
	}
	clients := make([]Client, 0, len(ids))
	for _, id := range ids {
		c, err := s.ClientByID(ctx, id)
		if err != nil {
			return nil, err
		}
		clients = append(clients, c)
	}
	return clients, nil
}

// DeleteClient removes a client; its redirect URIs, codes and refresh tokens
// cascade. Returns ErrNotFound if it does not exist.
func (s *Store) DeleteClient(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM clients WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// uriList reads one of the per-client URI tables (a fixed name, never input).
func (s *Store) uriList(ctx context.Context, table, clientID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT uri FROM `+table+` WHERE client_id = ? ORDER BY uri`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var uris []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		uris = append(uris, u)
	}
	return uris, rows.Err()
}

// HasGrant reports whether the client may use the given grant type.
func (c Client) HasGrant(g string) bool { return slices.Contains(c.GrantTypes, g) }

// OriginAllowed reports whether origin (scheme://host[:port]) is the origin of
// any registered redirect URI. It decides which browser apps may call /token
// cross-origin.
func (s *Store) OriginAllowed(ctx context.Context, origin string) (bool, error) {
	var ok bool
	err := s.db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM client_redirect_uris
		                WHERE uri = ?1 OR substr(uri, 1, length(?1) + 1) = ?1 || '/')`, origin).Scan(&ok)
	return ok, err
}

// UpdateClient replaces a client's name, scopes, grant types and redirect URIs
// atomically. The secret is not touched (see SetClientSecretHash). Returns
// ErrNotFound if the client does not exist.
func (s *Store) UpdateClient(ctx context.Context, c Client) (Client, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Client{}, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx,
		`UPDATE clients SET name = ?, scopes = ?, grant_types = ?, signing_alg = ? WHERE id = ?`,
		c.Name, strings.Join(c.Scopes, " "), strings.Join(c.GrantTypes, " "), nullableAlg(c.SigningAlg), c.ID)
	if err != nil {
		return Client{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Client{}, err
	} else if n == 0 {
		return Client{}, ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM client_redirect_uris WHERE client_id = ?`, c.ID); err != nil {
		return Client{}, err
	}
	for _, uri := range c.RedirectURIs {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO client_redirect_uris (client_id, uri) VALUES (?, ?)`, c.ID, uri); err != nil {
			return Client{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM client_post_logout_uris WHERE client_id = ?`, c.ID); err != nil {
		return Client{}, err
	}
	if err := insertPostLogoutURIs(ctx, tx, c); err != nil {
		return Client{}, err
	}
	if err := tx.Commit(); err != nil {
		return Client{}, err
	}
	return s.ClientByID(ctx, c.ID)
}

// SetClientSecretHash replaces the secret of a confidential client. Returns
// ErrNotFound if the client does not exist or is public.
func (s *Store) SetClientSecretHash(ctx context.Context, id, hash string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE clients SET secret_hash = ? WHERE id = ? AND secret_hash IS NOT NULL`, hash, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ClientSigningAlg returns a client's signing algorithm, empty if it uses the
// server default. Returns ErrNotFound if the client does not exist.
func (s *Store) ClientSigningAlg(ctx context.Context, id string) (string, error) {
	var alg sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT signing_alg FROM clients WHERE id = ?`, id).Scan(&alg)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return alg.String, err
}
