package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/pkg/jwt"
)

// Store implements identity.Store backed by PostgreSQL via sqlx + pgx.
type Store struct {
	db *sqlx.DB
}

var pgTypeMap = pgtype.NewMap()

// Open connects to PostgreSQL using the pgx stdlib driver and verifies connectivity.
func Open(dsn string, maxOpen, maxIdle int, connMaxLife time.Duration) (*Store, error) {
	db, err := sqlx.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(connMaxLife)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) Close() error {
	return s.db.Close()
}

// textArray adapts []string to PostgreSQL TEXT[] using pgx/v5/pgtype for RFC-safe escaping.
type textArray []string

func (a textArray) Value() (driver.Value, error) {
	buf, err := pgTypeMap.Encode(pgtype.TextArrayOID, pgtype.TextFormatCode, []string(a), nil)
	if err != nil {
		return nil, err
	}
	if buf == nil {
		return "{}", nil
	}
	return string(buf), nil
}

func (a *textArray) Scan(src any) error {
	if src == nil {
		*a = []string{}
		return nil
	}
	var slice []string
	scanner := pgTypeMap.SQLScanner(&slice)
	if err := scanner.Scan(src); err != nil {
		return err
	}
	if slice == nil {
		slice = []string{}
	}
	*a = slice
	return nil
}

func (s *Store) CreateUser(ctx context.Context, user identity.User, passwordHash string) (identity.User, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.User{}, err
	}
	defer func() { _ = tx.Rollback() }()

	created, err := insertUserTx(ctx, tx, user, passwordHash)
	if err != nil {
		return identity.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return identity.User{}, err
	}
	return created, nil
}

func (s *Store) CreateUserWithInvite(ctx context.Context, user identity.User, passwordHash, inviteTokenHash string) (identity.User, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.User{}, err
	}
	defer func() { _ = tx.Rollback() }()

	normEmail := identity.NormalizeEmail(user.Email)
	now := time.Now().UTC()

	var inv identity.RegistrationInvite
	err = tx.GetContext(ctx, &inv,
		`SELECT id, normalized_email, token_hash, invited_by, expires_at, used_at, created_at
		 FROM registration_invites
		 WHERE token_hash = $1 FOR UPDATE`,
		inviteTokenHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.User{}, identity.ErrInvalidInvite
	}
	if err != nil {
		return identity.User{}, err
	}
	if inv.UsedAt != nil || !inv.ExpiresAt.After(now) || inv.NormalizedEmail != normEmail {
		return identity.User{}, identity.ErrInvalidInvite
	}

	if _, err := tx.ExecContext(ctx, `UPDATE registration_invites SET used_at = $1 WHERE id = $2`, now, inv.ID); err != nil {
		return identity.User{}, err
	}

	created, err := insertUserTx(ctx, tx, user, passwordHash)
	if err != nil {
		return identity.User{}, err
	}
	if err := tx.Commit(); err != nil {
		return identity.User{}, err
	}
	return created, nil
}

func insertUserTx(ctx context.Context, tx *sqlx.Tx, user identity.User, passwordHash string) (identity.User, error) {
	if user.ID == "" {
		user.ID = uuid.NewString()
	}
	if user.TenantID == "" {
		user.TenantID = identity.DefaultTenantID
	}
	if user.Status == "" {
		user.Status = identity.UserStatusActive
	}
	now := time.Now().UTC()
	user.CreatedAt = now
	user.UpdatedAt = now
	user.Normalized = identity.NormalizeEmail(user.Email)

	var exists int
	if err := tx.GetContext(ctx, &exists, `SELECT 1 FROM user_emails WHERE normalized_email = $1`, user.Normalized); err == nil {
		return identity.User{}, identity.ErrAlreadyExists
	} else if !errors.Is(err, sql.ErrNoRows) {
		return identity.User{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (id, tenant_id, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $5)`,
		user.ID, user.TenantID, string(user.Status), now, now,
	); err != nil {
		return identity.User{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_profiles (user_id, display_name, given_name, family_name, updated_at) VALUES ($1, $2, $3, $4, $5)`,
		user.ID, user.DisplayName, user.GivenName, user.FamilyName, now,
	); err != nil {
		return identity.User{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_emails (id, user_id, email, normalized_email, is_primary, is_verified, created_at)
		 VALUES ($1, $2, $3, $4, TRUE, $5, $6)`,
		uuid.NewString(), user.ID, strings.TrimSpace(user.Email), user.Normalized, user.EmailVerified, now,
	); err != nil {
		return identity.User{}, err
	}

	if passwordHash != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_passwords (user_id, password_hash, algorithm, updated_at) VALUES ($1, $2, 'argon2id', $3)`,
			user.ID, passwordHash, now,
		); err != nil {
			return identity.User{}, err
		}
	}

	user.PasswordHash = ""
	return user, nil
}

func (s *Store) CreateRegistrationInvite(ctx context.Context, inv identity.RegistrationInvite) (identity.RegistrationInvite, error) {
	if inv.ID == "" {
		inv.ID = uuid.NewString()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO registration_invites (id, normalized_email, token_hash, invited_by, expires_at, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		inv.ID, inv.NormalizedEmail, inv.TokenHash, inv.InvitedBy, inv.ExpiresAt, inv.CreatedAt,
	)
	return inv, err
}

// LEFT JOIN user_passwords ensures passwordless/social users remain queryable.
const userSelectQuery = `
SELECT
	u.id,
	u.tenant_id,
	u.status,
	e.email,
	e.normalized_email,
	e.is_verified,
	p.display_name,
	p.given_name,
	p.family_name,
	COALESCE(pw.password_hash, '') AS password_hash,
	u.created_at,
	u.updated_at
FROM users u
JOIN user_emails e ON e.user_id = u.id AND e.is_primary = TRUE
JOIN user_profiles p ON p.user_id = u.id
LEFT JOIN user_passwords pw ON pw.user_id = u.id
`

func (s *Store) GetUserByID(ctx context.Context, id string) (identity.User, error) {
	var u identity.User
	err := s.db.GetContext(ctx, &u, userSelectQuery+`WHERE u.id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.User{}, identity.ErrNotFound
	}
	return u, err
}

func (s *Store) GetUserByEmail(ctx context.Context, normalizedEmail string) (identity.User, error) {
	var u identity.User
	err := s.db.GetContext(ctx, &u, userSelectQuery+`WHERE e.normalized_email = $1`, identity.NormalizeEmail(normalizedEmail))
	if errors.Is(err, sql.ErrNoRows) {
		return identity.User{}, identity.ErrNotFound
	}
	return u, err
}

func (s *Store) ListUsers(ctx context.Context, limit, offset int) ([]identity.User, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var users []identity.User
	err := s.db.SelectContext(ctx, &users, userSelectQuery+`ORDER BY u.created_at DESC LIMIT $1 OFFSET $2`, limit, offset)
	if err != nil {
		return nil, err
	}
	for i := range users {
		users[i].PasswordHash = ""
	}
	return users, nil
}

func (s *Store) UpdateUserProfile(ctx context.Context, userID, displayName, givenName, familyName string) (identity.User, error) {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_profiles SET display_name = $1, given_name = $2, family_name = $3, updated_at = $4 WHERE user_id = $5`,
		displayName, givenName, familyName, now, userID,
	)
	if err != nil {
		return identity.User{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return identity.User{}, identity.ErrNotFound
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE users SET updated_at = $1 WHERE id = $2`, now, userID)
	u, err := s.GetUserByID(ctx, userID)
	u.PasswordHash = ""
	return u, err
}

func (s *Store) UpdateUserStatus(ctx context.Context, userID string, status identity.UserStatus, reason, changedBy string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var prev string
	if err := tx.GetContext(ctx, &prev, `SELECT status FROM users WHERE id = $1 FOR UPDATE`, userID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return identity.ErrNotFound
		}
		return err
	}

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `UPDATE users SET status = $1, updated_at = $2 WHERE id = $3`, string(status), now, userID); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_status_history (id, user_id, previous_status, new_status, reason, changed_by, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		uuid.NewString(), userID, prev, string(status), reason, changedBy, now,
	); err != nil {
		return err
	}

	return tx.Commit()
}

func (s *Store) CreateApplication(ctx context.Context, app identity.Application) (identity.Application, error) {
	if app.ID == "" {
		app.ID = uuid.NewString()
	}
	if app.TenantID == "" {
		app.TenantID = identity.DefaultTenantID
	}
	if app.Status == "" {
		app.Status = "active"
	}
	now := time.Now().UTC()
	app.CreatedAt = now
	app.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO applications (id, tenant_id, slug, name, description, status, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		app.ID, app.TenantID, app.Slug, app.Name, app.Description, app.Status, now, now,
	)
	return app, err
}

func (s *Store) GetApplicationBySlug(ctx context.Context, slug string) (identity.Application, error) {
	var app identity.Application
	err := s.db.GetContext(ctx, &app, `SELECT id, tenant_id, slug, name, description, status, created_at, updated_at FROM applications WHERE slug = $1`, slug)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Application{}, identity.ErrNotFound
	}
	return app, err
}

func (s *Store) GetApplicationByID(ctx context.Context, id string) (identity.Application, error) {
	var app identity.Application
	err := s.db.GetContext(ctx, &app, `SELECT id, tenant_id, slug, name, description, status, created_at, updated_at FROM applications WHERE id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Application{}, identity.ErrNotFound
	}
	return app, err
}

func (s *Store) CreateClient(ctx context.Context, client identity.OAuthClient, initialSecret *identity.ClientSecret) (identity.OAuthClient, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if client.ID == "" {
		client.ID = uuid.NewString()
	}
	if client.Status == "" {
		client.Status = "active"
	}
	now := time.Now().UTC()
	client.CreatedAt = now
	client.UpdatedAt = now

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO oauth_clients (
			id, application_id, client_id, name, client_type, auth_method,
			allowed_grant_types, default_scopes, allowed_audiences, access_token_ttl_seconds,
			refresh_token_ttl_seconds, rate_limit_per_min, status, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		client.ID, client.ApplicationID, client.ClientID, client.Name, string(client.ClientType), client.AuthMethod,
		textArray(client.AllowedGrantTypes), textArray(client.DefaultScopes), textArray(client.AllowedAudiences),
		client.AccessTokenTTLSeconds, client.RefreshTokenTTLSeconds, client.RateLimitPerMin,
		client.Status, now, now,
	); err != nil {
		return identity.OAuthClient{}, err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO client_policies (client_uuid, require_mfa, require_verified_email, require_dpop, allow_refresh_rotation, max_sessions_per_user, updated_at)
		 VALUES ($1, $2, $3, $4, $5, 10, $6)`,
		client.ID, client.RequireMFA, client.RequireVerifiedEmail, client.RequireDPoP, client.AllowRefreshRotation, now,
	); err != nil {
		return identity.OAuthClient{}, err
	}

	for _, uri := range client.RedirectURIs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_redirect_uris (id, client_uuid, redirect_uri, created_at) VALUES ($1, $2, $3, $4)`,
			uuid.NewString(), client.ID, uri, now,
		); err != nil {
			return identity.OAuthClient{}, err
		}
	}

	for _, sc := range client.AllowedScopes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_scopes (id, client_uuid, scope, created_at) VALUES ($1, $2, $3, $4)`,
			uuid.NewString(), client.ID, sc, now,
		); err != nil {
			return identity.OAuthClient{}, err
		}
	}

	if initialSecret != nil {
		if initialSecret.ID == "" {
			initialSecret.ID = uuid.NewString()
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO client_secrets (id, client_uuid, secret_hash, key_prefix, status, created_at, expires_at)
			 VALUES ($1, $2, $3, $4, 'active', $5, $6)`,
			initialSecret.ID, client.ID, initialSecret.SecretHash, initialSecret.KeyPrefix, now, initialSecret.ExpiresAt,
		); err != nil {
			return identity.OAuthClient{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return identity.OAuthClient{}, err
	}
	return client, nil
}

type clientRow struct {
	ID                     string    `db:"id"`
	ApplicationID          string    `db:"application_id"`
	ClientID               string    `db:"client_id"`
	Name                   string    `db:"name"`
	ClientType             string    `db:"client_type"`
	AuthMethod             string    `db:"auth_method"`
	AllowedGrantTypes      textArray `db:"allowed_grant_types"`
	DefaultScopes          textArray `db:"default_scopes"`
	AllowedAudiences       textArray `db:"allowed_audiences"`
	AccessTokenTTLSeconds  int       `db:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds int       `db:"refresh_token_ttl_seconds"`
	RateLimitPerMin        int       `db:"rate_limit_per_min"`
	Status                 string    `db:"status"`
	RequireMFA             bool      `db:"require_mfa"`
	RequireVerifiedEmail   bool      `db:"require_verified_email"`
	RequireDPoP            bool      `db:"require_dpop"`
	AllowRefreshRotation   bool      `db:"allow_refresh_rotation"`
	CreatedAt              time.Time `db:"created_at"`
	UpdatedAt              time.Time `db:"updated_at"`
}

func (s *Store) hydrateClient(ctx context.Context, row clientRow) (identity.OAuthClient, error) {
	var uris []string
	if err := s.db.SelectContext(ctx, &uris, `SELECT redirect_uri FROM client_redirect_uris WHERE client_uuid = $1 ORDER BY created_at`, row.ID); err != nil {
		return identity.OAuthClient{}, err
	}
	var scopes []string
	if err := s.db.SelectContext(ctx, &scopes, `SELECT scope FROM client_scopes WHERE client_uuid = $1 ORDER BY created_at`, row.ID); err != nil {
		return identity.OAuthClient{}, err
	}
	return identity.OAuthClient{
		ID:                     row.ID,
		ApplicationID:          row.ApplicationID,
		ClientID:               row.ClientID,
		Name:                   row.Name,
		ClientType:             identity.ClientType(row.ClientType),
		AuthMethod:             row.AuthMethod,
		AllowedGrantTypes:      []string(row.AllowedGrantTypes),
		DefaultScopes:          []string(row.DefaultScopes),
		AllowedAudiences:       []string(row.AllowedAudiences),
		AllowedScopes:          scopes,
		RedirectURIs:           uris,
		AccessTokenTTLSeconds:  row.AccessTokenTTLSeconds,
		RefreshTokenTTLSeconds: row.RefreshTokenTTLSeconds,
		RateLimitPerMin:        row.RateLimitPerMin,
		Status:                 row.Status,
		RequireMFA:             row.RequireMFA,
		RequireVerifiedEmail:   row.RequireVerifiedEmail,
		RequireDPoP:            row.RequireDPoP,
		AllowRefreshRotation:   row.AllowRefreshRotation,
		CreatedAt:              row.CreatedAt,
		UpdatedAt:              row.UpdatedAt,
	}, nil
}

const clientSelectBase = `
SELECT
	c.id, c.application_id, c.client_id, c.name, c.client_type, c.auth_method,
	c.allowed_grant_types, c.default_scopes, c.allowed_audiences, c.access_token_ttl_seconds,
	c.refresh_token_ttl_seconds, c.rate_limit_per_min, c.status,
	COALESCE(p.require_mfa, FALSE) AS require_mfa,
	COALESCE(p.require_verified_email, FALSE) AS require_verified_email,
	COALESCE(p.require_dpop, FALSE) AS require_dpop,
	COALESCE(p.allow_refresh_rotation, TRUE) AS allow_refresh_rotation,
	c.created_at, c.updated_at
FROM oauth_clients c
LEFT JOIN client_policies p ON p.client_uuid = c.id
`

func (s *Store) GetClientByClientID(ctx context.Context, clientID string) (identity.OAuthClient, error) {
	var row clientRow
	err := s.db.GetContext(ctx, &row, clientSelectBase+`WHERE c.client_id = $1`, clientID)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.OAuthClient{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.OAuthClient{}, err
	}
	return s.hydrateClient(ctx, row)
}

func (s *Store) GetClientByUUID(ctx context.Context, id string) (identity.OAuthClient, error) {
	var row clientRow
	err := s.db.GetContext(ctx, &row, clientSelectBase+`WHERE c.id = $1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.OAuthClient{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.OAuthClient{}, err
	}
	return s.hydrateClient(ctx, row)
}

func (s *Store) ListClients(ctx context.Context) ([]identity.OAuthClient, error) {
	var rows []clientRow
	if err := s.db.SelectContext(ctx, &rows, clientSelectBase+`ORDER BY c.created_at DESC`); err != nil {
		return nil, err
	}
	out := make([]identity.OAuthClient, 0, len(rows))
	for _, r := range rows {
		c, err := s.hydrateClient(ctx, r)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *Store) UpdateClient(ctx context.Context, client identity.OAuthClient) (identity.OAuthClient, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx,
		`UPDATE oauth_clients SET
			name = $1, auth_method = $2, allowed_grant_types = $3, default_scopes = $4, allowed_audiences = $5,
			access_token_ttl_seconds = $6, refresh_token_ttl_seconds = $7,
			rate_limit_per_min = $8, updated_at = $9
		 WHERE client_id = $10`,
		client.Name, client.AuthMethod, textArray(client.AllowedGrantTypes), textArray(client.DefaultScopes), textArray(client.AllowedAudiences),
		client.AccessTokenTTLSeconds, client.RefreshTokenTTLSeconds, client.RateLimitPerMin, now, client.ClientID,
	)
	if err != nil {
		return identity.OAuthClient{}, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return identity.OAuthClient{}, identity.ErrNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM client_redirect_uris WHERE client_uuid = $1`, client.ID); err != nil {
		return identity.OAuthClient{}, err
	}
	for _, uri := range client.RedirectURIs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO client_redirect_uris (id, client_uuid, redirect_uri, created_at) VALUES ($1, $2, $3, $4)`,
			uuid.NewString(), client.ID, uri, now); err != nil {
			return identity.OAuthClient{}, err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM client_scopes WHERE client_uuid = $1`, client.ID); err != nil {
		return identity.OAuthClient{}, err
	}
	for _, sc := range client.AllowedScopes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO client_scopes (id, client_uuid, scope, created_at) VALUES ($1, $2, $3, $4)`,
			uuid.NewString(), client.ID, sc, now); err != nil {
			return identity.OAuthClient{}, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE client_policies SET require_mfa = $1, require_verified_email = $2, require_dpop = $3, allow_refresh_rotation = $4, updated_at = $5 WHERE client_uuid = $6`,
		client.RequireMFA, client.RequireVerifiedEmail, client.RequireDPoP, client.AllowRefreshRotation, now, client.ID,
	); err != nil {
		return identity.OAuthClient{}, err
	}

	if err := tx.Commit(); err != nil {
		return identity.OAuthClient{}, err
	}
	return s.GetClientByClientID(ctx, client.ClientID)
}

func (s *Store) SetClientStatus(ctx context.Context, clientID, status string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE oauth_clients SET status = $1, updated_at = $2 WHERE client_id = $3`, status, time.Now().UTC(), clientID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) GetActiveClientSecrets(ctx context.Context, clientUUID string) ([]identity.ClientSecret, error) {
	var secrets []identity.ClientSecret
	err := s.db.SelectContext(ctx, &secrets,
		`SELECT id, client_uuid, secret_hash, key_prefix, status, created_at, expires_at, revoked_at
		 FROM client_secrets
		 WHERE client_uuid = $1 AND status = 'active' AND (expires_at IS NULL OR expires_at > NOW())
		 ORDER BY created_at DESC`,
		clientUUID,
	)
	return secrets, err
}

func (s *Store) ListClientSecrets(ctx context.Context, clientUUID string) ([]identity.ClientSecret, error) {
	var secrets []identity.ClientSecret
	err := s.db.SelectContext(ctx, &secrets,
		`SELECT id, client_uuid, secret_hash, key_prefix, status, created_at, expires_at, revoked_at
		 FROM client_secrets WHERE client_uuid = $1 ORDER BY created_at DESC`,
		clientUUID,
	)
	for i := range secrets {
		secrets[i].SecretHash = ""
	}
	return secrets, err
}

func (s *Store) RotateClientSecret(ctx context.Context, clientUUID string, newSecret identity.ClientSecret, revokePrevious bool) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if revokePrevious {
		if _, err := tx.ExecContext(ctx,
			`UPDATE client_secrets SET status = 'revoked', revoked_at = $1 WHERE client_uuid = $2 AND status = 'active'`,
			now, clientUUID,
		); err != nil {
			return err
		}
	}

	if newSecret.ID == "" {
		newSecret.ID = uuid.NewString()
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO client_secrets (id, client_uuid, secret_hash, key_prefix, status, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, 'active', $5, $6)`,
		newSecret.ID, clientUUID, newSecret.SecretHash, newSecret.KeyPrefix, now, newSecret.ExpiresAt,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateSession(ctx context.Context, sess identity.UserSession) (identity.UserSession, error) {
	if sess.ID == "" {
		sess.ID = uuid.NewString()
	}
	if len(sess.AMR) == 0 {
		sess.AMR = []string{"pwd"}
	}
	now := time.Now().UTC()
	sess.CreatedAt = now
	sess.LastSeenAt = now
	if sess.AuthTime.IsZero() {
		sess.AuthTime = now
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_sessions (id, user_id, client_uuid, amr, ip_address, user_agent, device_label, auth_time, created_at, last_seen_at, expires_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		sess.ID, sess.UserID, sess.ClientUUID, textArray(sess.AMR), sess.IPAddress, sess.UserAgent, sess.DeviceLabel, sess.AuthTime, now, now, sess.ExpiresAt,
	)
	return sess, err
}

type sessionRow struct {
	ID           string     `db:"id"`
	UserID       string     `db:"user_id"`
	ClientUUID   string     `db:"client_uuid"`
	ClientID     string     `db:"client_id"`
	AMR          textArray  `db:"amr"`
	IPAddress    string     `db:"ip_address"`
	UserAgent    string     `db:"user_agent"`
	DeviceLabel  string     `db:"device_label"`
	AuthTime     time.Time  `db:"auth_time"`
	CreatedAt    time.Time  `db:"created_at"`
	LastSeenAt   time.Time  `db:"last_seen_at"`
	ExpiresAt    time.Time  `db:"expires_at"`
	RevokedAt    *time.Time `db:"revoked_at"`
	RevokeReason string     `db:"revoke_reason"`
}

func (r sessionRow) toModel() identity.UserSession {
	return identity.UserSession{
		ID:           r.ID,
		UserID:       r.UserID,
		ClientUUID:   r.ClientUUID,
		ClientID:     r.ClientID,
		AMR:          []string(r.AMR),
		IPAddress:    r.IPAddress,
		UserAgent:    r.UserAgent,
		DeviceLabel:  r.DeviceLabel,
		AuthTime:     r.AuthTime,
		CreatedAt:    r.CreatedAt,
		LastSeenAt:   r.LastSeenAt,
		ExpiresAt:    r.ExpiresAt,
		RevokedAt:    r.RevokedAt,
		RevokeReason: r.RevokeReason,
	}
}

func (s *Store) GetSession(ctx context.Context, sessionID string) (identity.UserSession, error) {
	var r sessionRow
	err := s.db.GetContext(ctx, &r,
		`SELECT s.id, s.user_id, s.client_uuid, c.client_id, s.amr, s.ip_address, s.user_agent, s.device_label,
		        s.auth_time, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.revoke_reason
		 FROM user_sessions s
		 JOIN oauth_clients c ON c.id = s.client_uuid
		 WHERE s.id = $1`,
		sessionID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.UserSession{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.UserSession{}, err
	}
	return r.toModel(), nil
}

func (s *Store) ListUserSessions(ctx context.Context, userID string) ([]identity.UserSession, error) {
	var rows []sessionRow
	err := s.db.SelectContext(ctx, &rows,
		`SELECT s.id, s.user_id, s.client_uuid, c.client_id, s.amr, s.ip_address, s.user_agent, s.device_label,
		        s.auth_time, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.revoke_reason
		 FROM user_sessions s
		 JOIN oauth_clients c ON c.id = s.client_uuid
		 WHERE s.user_id = $1
		 ORDER BY s.created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	out := make([]identity.UserSession, len(rows))
	for i := range rows {
		out[i] = rows[i].toModel()
	}
	return out, nil
}

func (s *Store) TouchSession(ctx context.Context, sessionID string, seenAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE user_sessions SET last_seen_at = $1 WHERE id = $2`, seenAt, sessionID)
	return err
}

func (s *Store) RevokeSession(ctx context.Context, sessionID, reason string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE user_sessions SET revoked_at = $1, revoke_reason = $2 WHERE id = $3 AND revoked_at IS NULL`,
		now, reason, sessionID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_token_families SET revoked_at = $1 WHERE session_id = $2 AND revoked_at IS NULL`,
		now, sessionID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = $1 WHERE session_id = $2 AND revoked_at IS NULL`,
		now, sessionID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeUserSessions(ctx context.Context, userID, reason string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE user_sessions SET revoked_at = $1, revoke_reason = $2 WHERE user_id = $3 AND revoked_at IS NULL`,
		now, reason, userID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_token_families SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`,
		now, userID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`,
		now, userID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeUserClientSessions(ctx context.Context, userID, clientUUID, reason string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`UPDATE user_sessions SET revoked_at = $1, revoke_reason = $2 WHERE user_id = $3 AND client_uuid = $4 AND revoked_at IS NULL`,
		now, reason, userID, clientUUID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_token_families SET revoked_at = $1 WHERE user_id = $2 AND client_uuid = $3 AND revoked_at IS NULL`,
		now, userID, clientUUID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = $1 WHERE user_id = $2 AND client_uuid = $3 AND revoked_at IS NULL`,
		now, userID, clientUUID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CreateRefreshTokenFamilyAndInitialToken(ctx context.Context, family identity.RefreshTokenFamily, token identity.RefreshToken) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_token_families (id, user_id, client_uuid, session_id, created_at) VALUES ($1,$2,$3,$4,$5)`,
		family.ID, family.UserID, family.ClientUUID, family.SessionID, family.CreatedAt,
	); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO refresh_tokens (id, family_id, user_id, client_uuid, session_id, token_hash, scopes, dpop_jkt, issued_at, expires_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		token.ID, token.FamilyID, token.UserID, token.ClientUUID, token.SessionID, token.TokenHash, textArray(token.Scopes), token.DPoPJKT, token.IssuedAt, token.ExpiresAt,
	); err != nil {
		return err
	}
	return tx.Commit()
}

// RotateRefreshTokenAtomic performs lookup (FOR UPDATE), family/reuse checks, session/user active checks,
// and rotation inside a single ACID PostgreSQL transaction to eliminate TOCTOU races.
func (s *Store) RotateRefreshTokenAtomic(ctx context.Context, p identity.RotateRefreshParams) (identity.RotateRefreshResult, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.RotateRefreshResult{}, err
	}
	defer func() { _ = tx.Rollback() }()

	type rtRow struct {
		ID                string     `db:"id"`
		FamilyID          string     `db:"family_id"`
		UserID            string     `db:"user_id"`
		ClientUUID        string     `db:"client_uuid"`
		SessionID         string     `db:"session_id"`
		TokenHash         string     `db:"token_hash"`
		ParentTokenID     *string    `db:"parent_token_id"`
		ReplacedByTokenID *string    `db:"replaced_by_token_id"`
		Scopes            textArray  `db:"scopes"`
		DPoPJKT           string     `db:"dpop_jkt"`
		IssuedAt          time.Time  `db:"issued_at"`
		ExpiresAt         time.Time  `db:"expires_at"`
		UsedAt            *time.Time `db:"used_at"`
		RevokedAt         *time.Time `db:"revoked_at"`
	}

	var r rtRow
	err = tx.GetContext(ctx, &r,
		`SELECT id, family_id, user_id, client_uuid, session_id, token_hash,
		        parent_token_id, replaced_by_token_id, scopes, dpop_jkt, issued_at, expires_at, used_at, revoked_at
		 FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE`,
		p.TokenHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.RotateRefreshResult{}, identity.ErrTokenRevoked
	}
	if err != nil {
		return identity.RotateRefreshResult{}, err
	}

	if r.ClientUUID != p.ExpectedClientUUID {
		return identity.RotateRefreshResult{}, identity.ErrUnauthorizedClient
	}
	if r.DPoPJKT != "" && r.DPoPJKT != p.ExpectedDPoPJKT {
		return identity.RotateRefreshResult{}, identity.ErrInvalidDPoP
	}

	var fam identity.RefreshTokenFamily
	if err := tx.GetContext(ctx, &fam,
		`SELECT id, user_id, client_uuid, session_id, compromised_at, revoked_at, created_at
		 FROM refresh_token_families WHERE id = $1 FOR UPDATE`,
		r.FamilyID,
	); err != nil {
		return identity.RotateRefreshResult{}, err
	}
	if fam.RevokedAt != nil || fam.CompromisedAt != nil {
		return identity.RotateRefreshResult{}, identity.ErrTokenRevoked
	}

	var sessRow struct {
		sessionRow
		ClientStatus string `db:"client_status"`
	}
	if err := tx.GetContext(ctx, &sessRow,
		`SELECT s.id, s.user_id, s.client_uuid, c.client_id, c.status AS client_status, s.amr, s.ip_address, s.user_agent, s.device_label,
		        s.auth_time, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, s.revoke_reason
		 FROM user_sessions s
		 JOIN oauth_clients c ON c.id = s.client_uuid
		 WHERE s.id = $1 FOR UPDATE OF s`,
		r.SessionID,
	); err != nil {
		return identity.RotateRefreshResult{}, identity.ErrSessionRevoked
	}
	sess := sessRow.toModel()
	if sessRow.ClientStatus != "active" {
		return identity.RotateRefreshResult{}, identity.ErrClientDisabled
	}

	// Reuse detection: revoke family and session inside the same transaction and commit!
	if r.UsedAt != nil || r.RevokedAt != nil {
		if err := revokeFamilyTx(ctx, tx, fam.ID, p.Now, true); err != nil {
			return identity.RotateRefreshResult{}, err
		}
		if err := tx.Commit(); err != nil {
			return identity.RotateRefreshResult{}, err
		}
		return identity.RotateRefreshResult{Session: sess}, identity.ErrTokenReused
	}

	if !r.ExpiresAt.After(p.Now) {
		return identity.RotateRefreshResult{}, identity.ErrTokenRevoked
	}
	if sess.RevokedAt != nil || !sess.ExpiresAt.After(p.Now) {
		return identity.RotateRefreshResult{}, identity.ErrSessionRevoked
	}

	var user identity.User
	if err := tx.GetContext(ctx, &user, userSelectQuery+`WHERE u.id = $1 FOR UPDATE OF u`, r.UserID); err != nil {
		return identity.RotateRefreshResult{}, identity.ErrUserNotActive
	}
	if user.Status != identity.UserStatusActive {
		return identity.RotateRefreshResult{}, identity.ErrUserNotActive
	}

	if !p.SkipRotation {
		if _, err := tx.ExecContext(ctx,
			`UPDATE refresh_tokens SET used_at = $1, replaced_by_token_id = $2 WHERE id = $3`,
			p.Now, p.NewTokenID, r.ID,
		); err != nil {
			return identity.RotateRefreshResult{}, err
		}

		if _, err := tx.ExecContext(ctx,
			`INSERT INTO refresh_tokens (id, family_id, user_id, client_uuid, session_id, token_hash, parent_token_id, scopes, dpop_jkt, issued_at, expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			p.NewTokenID, fam.ID, user.ID, r.ClientUUID, sess.ID, p.NewTokenHash, r.ID, r.Scopes, r.DPoPJKT, p.Now, p.NewExpiresAt,
		); err != nil {
			return identity.RotateRefreshResult{}, err
		}
	}

	if _, err := tx.ExecContext(ctx, `UPDATE user_sessions SET last_seen_at = $1 WHERE id = $2`, p.Now, sess.ID); err != nil {
		return identity.RotateRefreshResult{}, err
	}

	if err := tx.Commit(); err != nil {
		return identity.RotateRefreshResult{}, err
	}

	user.PasswordHash = ""
	if p.SkipRotation {
		return identity.RotateRefreshResult{
			RotatedToken: identity.RefreshToken{
				ID:         r.ID,
				FamilyID:   fam.ID,
				UserID:     user.ID,
				ClientUUID: r.ClientUUID,
				SessionID:  sess.ID,
				TokenHash:  r.TokenHash,
				Scopes:     []string(r.Scopes),
				DPoPJKT:    r.DPoPJKT,
				IssuedAt:   r.IssuedAt,
				ExpiresAt:  r.ExpiresAt,
			},
			User:    user,
			Session: sess,
		}, nil
	}
	return identity.RotateRefreshResult{
		RotatedToken: identity.RefreshToken{
			ID:         p.NewTokenID,
			FamilyID:   fam.ID,
			UserID:     user.ID,
			ClientUUID: r.ClientUUID,
			SessionID:  sess.ID,
			TokenHash:  p.NewTokenHash,
			Scopes:     []string(r.Scopes),
			DPoPJKT:    r.DPoPJKT,
			IssuedAt:   p.Now,
			ExpiresAt:  p.NewExpiresAt,
		},
		User:    user,
		Session: sess,
	}, nil
}

func (s *Store) RevokeRefreshTokenByHash(ctx context.Context, tokenHash, expectedClientUUID string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var row struct {
		FamilyID   string `db:"family_id"`
		ClientUUID string `db:"client_uuid"`
	}
	if err := tx.GetContext(ctx, &row, `SELECT family_id, client_uuid FROM refresh_tokens WHERE token_hash = $1`, tokenHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return identity.ErrNotFound
		}
		return err
	}
	if expectedClientUUID != "" && row.ClientUUID != expectedClientUUID {
		return identity.ErrUnauthorizedClient
	}
	if err := revokeFamilyTx(ctx, tx, row.FamilyID, time.Now().UTC(), false); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RevokeRefreshTokenFamily(ctx context.Context, familyID string, compromised bool) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if err := revokeFamilyTx(ctx, tx, familyID, time.Now().UTC(), compromised); err != nil {
		return err
	}
	return tx.Commit()
}

func revokeFamilyTx(ctx context.Context, tx *sqlx.Tx, familyID string, now time.Time, compromised bool) error {
	var compAt *time.Time
	if compromised {
		compAt = &now
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, $1), compromised_at = COALESCE(compromised_at, $2) WHERE id = $3`,
		now, compAt, familyID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $1) WHERE family_id = $2`,
		now, familyID,
	); err != nil {
		return err
	}
	if compromised {
		if _, err := tx.ExecContext(ctx,
			`UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, $1), revoke_reason = 'refresh_token_reuse_detected'
			 WHERE id = (SELECT session_id FROM refresh_token_families WHERE id = $2)`,
			now, familyID,
		); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) RevokeAccessTokenJTI(ctx context.Context, revoked identity.RevokedToken) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO revoked_tokens (jti, token_type, subject, client_id, expires_at, revoked_at, reason)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)
		 ON CONFLICT (jti) DO NOTHING`,
		revoked.JTI, revoked.TokenType, revoked.Subject, revoked.ClientID, revoked.ExpiresAt, revoked.RevokedAt, revoked.Reason,
	)
	return err
}

func (s *Store) IsAccessTokenRevoked(ctx context.Context, jti string) (bool, error) {
	var exists int
	err := s.db.GetContext(ctx, &exists, `SELECT 1 FROM revoked_tokens WHERE jti = $1 AND expires_at > NOW()`, jti)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) RecordAuthAttempt(ctx context.Context, attempt identity.AuthenticationAttempt) error {
	if attempt.ID == "" {
		attempt.ID = uuid.NewString()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO authentication_attempts (id, normalized_email, client_id, ip_address, user_agent, succeeded, failure_reason, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		attempt.ID, attempt.NormalizedEmail, attempt.ClientID, attempt.IPAddress, attempt.UserAgent, attempt.Succeeded, attempt.FailureReason, attempt.CreatedAt,
	)
	return err
}

func (s *Store) UpsertSigningKeyMetadata(ctx context.Context, meta jwt.SigningKeyMetadata) error {
	rawJWK, err := json.Marshal(meta.PublicJWK)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO signing_keys (kid, algorithm, public_jwk, status, created_at, rotated_at, expires_at)
		 VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7)
		 ON CONFLICT (kid) DO UPDATE SET
			status = EXCLUDED.status,
			rotated_at = EXCLUDED.rotated_at,
			expires_at = EXCLUDED.expires_at`,
		meta.KID, meta.Algorithm, string(rawJWK), string(meta.Status), meta.CreatedAt, meta.RotatedAt, meta.ExpiresAt,
	)
	return err
}

func (s *Store) CleanupExpiredRecords(ctx context.Context, attemptRetention time.Duration) error {
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM revoked_tokens WHERE expires_at < $1`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM registration_invites WHERE expires_at < $1 AND used_at IS NULL`, now); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM refresh_tokens WHERE expires_at < $1`, now.Add(-24*time.Hour)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM authentication_challenges WHERE expires_at < $1`, now.Add(-24*time.Hour)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM outbox_events WHERE status = 'published' AND published_at < $1`, now.Add(-30*24*time.Hour)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM user_roles WHERE expires_at IS NOT NULL AND expires_at < $1`, now); err != nil {
		return err
	}
	if attemptRetention > 0 {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM authentication_attempts WHERE created_at < $1`, now.Add(-attemptRetention)); err != nil {
			return err
		}
	}
	return nil
}
