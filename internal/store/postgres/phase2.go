package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
)

func (s *Store) UpsertPendingMFAMethod(ctx context.Context, m identity.MFAMethod) (identity.MFAMethod, error) {
	if m.ID == "" {
		m.ID = uuid.NewString()
	}
	if m.KeyVersion <= 0 {
		m.KeyVersion = 1
	}
	now := time.Now().UTC()
	m.CreatedAt = now
	m.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_mfa_methods (id, user_id, method_type, label, credential_id, encrypted_secret, key_version, status, last_used_step, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', 0, $8, $9)
		 ON CONFLICT (user_id) WHERE method_type = 'totp' DO UPDATE SET
			label = EXCLUDED.label,
			encrypted_secret = EXCLUDED.encrypted_secret,
			key_version = EXCLUDED.key_version,
			status = 'pending',
			last_used_step = 0,
			confirmed_at = NULL,
			updated_at = EXCLUDED.updated_at`,
		m.ID, m.UserID, m.MethodType, m.Label, m.CredentialID, m.EncryptedSecret, m.KeyVersion, now, now,
	)
	return m, err
}

func (s *Store) GetMFAMethod(ctx context.Context, userID, methodType string) (identity.MFAMethod, error) {
	var m identity.MFAMethod
	err := s.db.GetContext(ctx, &m,
		`SELECT id, user_id, method_type, label, credential_id, encrypted_secret, key_version, status, last_used_step, created_at, confirmed_at, updated_at
		 FROM user_mfa_methods WHERE user_id = $1 AND method_type = $2`,
		userID, methodType,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.MFAMethod{}, identity.ErrNotFound
	}
	return m, err
}

func (s *Store) ActivateMFAMethodAndSetRecoveryCodes(ctx context.Context, userID, methodType string, step int64, codeHashes []string, outbox *identity.OutboxEvent) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx,
		`UPDATE user_mfa_methods SET status = 'active', last_used_step = $1, confirmed_at = $2, updated_at = $2
		 WHERE user_id = $3 AND method_type = $4`,
		step, now, userID, methodType,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_recovery_codes (id, user_id, code_hash, created_at) VALUES ($1, $2, $3, $4)`,
			uuid.NewString(), userID, h, now,
		); err != nil {
			return err
		}
	}

	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateMFALastUsedStep(ctx context.Context, userID, methodType string, step int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_mfa_methods SET last_used_step = $1, updated_at = $2
		 WHERE user_id = $3 AND method_type = $4 AND status = 'active' AND last_used_step < $1`,
		step, time.Now().UTC(), userID, methodType,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) DisableMFAMethod(ctx context.Context, userID, methodType string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_mfa_methods WHERE user_id = $1 AND method_type = $2`, userID, methodType); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, codeHashes []string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO user_recovery_codes (id, user_id, code_hash, created_at) VALUES ($1, $2, $3, $4)`,
			uuid.NewString(), userID, h, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE user_recovery_codes SET used_at = $1 WHERE user_id = $2 AND code_hash = $3 AND used_at IS NULL`,
		time.Now().UTC(), userID, codeHash,
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) CreateChallengeWithOutbox(ctx context.Context, ch identity.AuthChallenge, invalidatePriorForUser bool, outbox *identity.OutboxEvent) (identity.AuthChallenge, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.AuthChallenge{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if ch.ID == "" {
		ch.ID = uuid.NewString()
	}
	if invalidatePriorForUser && ch.UserID != nil {
		if _, err := tx.ExecContext(ctx,
			`UPDATE authentication_challenges SET consumed_at = $1
			 WHERE user_id = $2 AND challenge_type = $3 AND consumed_at IS NULL`,
			time.Now().UTC(), *ch.UserID, string(ch.ChallengeType),
		); err != nil {
			return identity.AuthChallenge{}, err
		}
	}

	if ch.ResponseMode == "" {
		ch.ResponseMode = "json"
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO authentication_challenges (
			id, challenge_type, token_hash, user_id, client_uuid, provider, nonce, code_verifier_enc,
			code_challenge, code_challenge_method, redirect_uri, response_mode, scopes, ip_address, user_agent, attempts, max_attempts, expires_at, created_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		ch.ID, string(ch.ChallengeType), ch.TokenHash, ch.UserID, ch.ClientUUID, ch.Provider, ch.Nonce, ch.CodeVerifierEnc,
		ch.CodeChallenge, ch.CodeChallengeMethod, ch.RedirectURI, ch.ResponseMode, textArray(ch.Scopes), ch.IPAddress, ch.UserAgent, ch.Attempts, ch.MaxAttempts, ch.ExpiresAt, ch.CreatedAt,
	); err != nil {
		return identity.AuthChallenge{}, err
	}

	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return identity.AuthChallenge{}, err
		}
	}

	if err := tx.Commit(); err != nil {
		return identity.AuthChallenge{}, err
	}
	return ch, nil
}

func (s *Store) GetChallengeByHash(ctx context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, error) {
	type chRow struct {
		ID              string     `db:"id"`
		ChallengeType   string     `db:"challenge_type"`
		TokenHash       string     `db:"token_hash"`
		UserID          *string    `db:"user_id"`
		ClientUUID      *string    `db:"client_uuid"`
		Provider        string     `db:"provider"`
		Nonce               string     `db:"nonce"`
		CodeVerifierEnc     string     `db:"code_verifier_enc"`
		CodeChallenge       string     `db:"code_challenge"`
		CodeChallengeMethod string     `db:"code_challenge_method"`
		RedirectURI         string     `db:"redirect_uri"`
		ResponseMode        string     `db:"response_mode"`
		Scopes              textArray  `db:"scopes"`
		IPAddress           string     `db:"ip_address"`
		UserAgent           string     `db:"user_agent"`
		Attempts            int        `db:"attempts"`
		MaxAttempts         int        `db:"max_attempts"`
		ExpiresAt           time.Time  `db:"expires_at"`
		ConsumedAt          *time.Time `db:"consumed_at"`
		CreatedAt           time.Time  `db:"created_at"`
	}
	var r chRow
	err := s.db.GetContext(ctx, &r,
		`SELECT id, challenge_type, token_hash, user_id, client_uuid, provider, nonce, code_verifier_enc,
		        code_challenge, code_challenge_method, redirect_uri, response_mode, scopes, ip_address, user_agent, attempts, max_attempts, expires_at, consumed_at, created_at
		 FROM authentication_challenges WHERE challenge_type = $1 AND token_hash = $2`,
		string(chType), tokenHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.AuthChallenge{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.AuthChallenge{}, err
	}
	return identity.AuthChallenge{
		ID:                  r.ID,
		ChallengeType:       identity.ChallengeType(r.ChallengeType),
		TokenHash:           r.TokenHash,
		UserID:              r.UserID,
		ClientUUID:          r.ClientUUID,
		Provider:            r.Provider,
		Nonce:               r.Nonce,
		CodeVerifierEnc:     r.CodeVerifierEnc,
		CodeChallenge:       r.CodeChallenge,
		CodeChallengeMethod: r.CodeChallengeMethod,
		RedirectURI:         r.RedirectURI,
		ResponseMode:        r.ResponseMode,
		Scopes:              []string(r.Scopes),
		IPAddress:       r.IPAddress,
		UserAgent:       r.UserAgent,
		Attempts:        r.Attempts,
		MaxAttempts:     r.MaxAttempts,
		ExpiresAt:       r.ExpiresAt,
		ConsumedAt:      r.ConsumedAt,
		CreatedAt:       r.CreatedAt,
	}, nil
}

func (s *Store) IncrementChallengeAttempts(ctx context.Context, id string) (int, error) {
	var attempts int
	err := s.db.GetContext(ctx, &attempts,
		`UPDATE authentication_challenges SET attempts = attempts + 1 WHERE id = $1 RETURNING attempts`,
		id,
	)
	return attempts, err
}

func (s *Store) ConsumeChallenge(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE authentication_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL`,
		time.Now().UTC(), id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrChallengeInvalid
	}
	return nil
}

func (s *Store) ResetPasswordWithChallenge(ctx context.Context, challengeID, userID, newPasswordHash string, outbox *identity.OutboxEvent) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx,
		`UPDATE authentication_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL AND expires_at > $1`,
		now, challengeID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrChallengeInvalid
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_passwords (user_id, password_hash, algorithm, updated_at)
		 VALUES ($1, $2, 'argon2id', $3)
		 ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = EXCLUDED.updated_at`,
		userID, newPasswordHash, now,
	); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, $1), revoke_reason = 'password_reset' WHERE user_id = $2`,
		now, userID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, $1) WHERE user_id = $2`,
		now, userID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $1) WHERE user_id = $2`,
		now, userID,
	); err != nil {
		return err
	}

	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateUserPassword(ctx context.Context, userID, keepSessionID, newPasswordHash string, outbox *identity.OutboxEvent) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO user_passwords (user_id, password_hash, algorithm, updated_at)
		 VALUES ($1, $2, 'argon2id', $3)
		 ON CONFLICT (user_id) DO UPDATE SET password_hash = EXCLUDED.password_hash, updated_at = EXCLUDED.updated_at`,
		userID, newPasswordHash, now,
	); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, $1), revoke_reason = 'password_changed' WHERE user_id = $2 AND id::text <> $3`,
		now, userID, keepSessionID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_token_families SET revoked_at = COALESCE(revoked_at, $1) WHERE user_id = $2 AND session_id::text <> $3`,
		now, userID, keepSessionID,
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $1) WHERE user_id = $2 AND session_id::text <> $3`,
		now, userID, keepSessionID,
	); err != nil {
		return err
	}

	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpgradeSessionAMR(ctx context.Context, sessionID string, addAMR []string) error {
	var current textArray
	if err := s.db.GetContext(ctx, &current, `SELECT amr FROM user_sessions WHERE id = $1`, sessionID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return identity.ErrNotFound
		}
		return err
	}
	seen := make(map[string]bool, len(current))
	merged := append([]string(nil), current...)
	for _, a := range merged {
		seen[a] = true
	}
	for _, a := range addAMR {
		if a != "" && !seen[a] {
			seen[a] = true
			merged = append(merged, a)
		}
	}
	_, err := s.db.ExecContext(ctx, `UPDATE user_sessions SET amr = $1, auth_time = $2 WHERE id = $3`, textArray(merged), time.Now().UTC(), sessionID)
	return err
}

func (s *Store) VerifyEmailWithChallenge(ctx context.Context, challengeID, userID string) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx,
		`UPDATE authentication_challenges SET consumed_at = $1 WHERE id = $2 AND consumed_at IS NULL AND expires_at > $1`,
		now, challengeID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrChallengeInvalid
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE user_emails SET is_verified = TRUE, verified_at = COALESCE(verified_at, $1) WHERE user_id = $2 AND is_primary = TRUE`,
		now, userID,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpsertIdentityProvider(ctx context.Context, p identity.IdentityProviderRecord) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if p.Status == "" {
		p.Status = "active"
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO identity_providers (
			id, name, issuer_url, auth_url, token_url, userinfo_url, jwks_url,
			client_id, encrypted_client_secret, redirect_url, scopes, status, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (name) DO UPDATE SET
			issuer_url = EXCLUDED.issuer_url,
			auth_url = EXCLUDED.auth_url,
			token_url = EXCLUDED.token_url,
			userinfo_url = EXCLUDED.userinfo_url,
			jwks_url = EXCLUDED.jwks_url,
			client_id = EXCLUDED.client_id,
			redirect_url = EXCLUDED.redirect_url,
			scopes = EXCLUDED.scopes,
			status = EXCLUDED.status,
			updated_at = EXCLUDED.updated_at`,
		p.ID, p.Name, p.IssuerURL, p.AuthURL, p.TokenURL, p.UserInfoURL, p.JWKSURL,
		p.ClientID, p.EncryptedClientSecret, p.RedirectURL, textArray(p.Scopes), p.Status, now, now,
	)
	return err
}

func (s *Store) GetExternalIdentity(ctx context.Context, provider, subject string) (identity.ExternalIdentity, error) {
	var ext identity.ExternalIdentity
	err := s.db.GetContext(ctx, &ext,
		`SELECT id, user_id, provider, provider_subject, email, email_verified, created_at, updated_at
		 FROM external_identities WHERE provider = $1 AND provider_subject = $2`,
		provider, subject,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.ExternalIdentity{}, identity.ErrNotFound
	}
	return ext, err
}

func (s *Store) ListExternalIdentities(ctx context.Context, userID string) ([]identity.ExternalIdentity, error) {
	var out []identity.ExternalIdentity
	err := s.db.SelectContext(ctx, &out,
		`SELECT id, user_id, provider, provider_subject, email, email_verified, created_at, updated_at
		 FROM external_identities WHERE user_id = $1 ORDER BY created_at`,
		userID,
	)
	return out, err
}

func (s *Store) LinkExternalIdentity(ctx context.Context, ext identity.ExternalIdentity) (identity.ExternalIdentity, error) {
	if ext.ID == "" {
		ext.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	ext.CreatedAt = now
	ext.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO external_identities (id, user_id, provider, provider_subject, email, email_verified, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		ext.ID, ext.UserID, ext.Provider, ext.ProviderSubject, ext.Email, ext.EmailVerified, now, now,
	)
	return ext, err
}

func (s *Store) UnlinkExternalIdentity(ctx context.Context, userID, provider string, outbox *identity.OutboxEvent) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var exists int
	if err := tx.GetContext(ctx, &exists,
		`SELECT COUNT(*) FROM external_identities WHERE user_id = $1 AND provider = $2`,
		userID, provider,
	); err != nil {
		return err
	}
	if exists == 0 {
		return identity.ErrNotFound
	}

	var pwHash string
	_ = tx.GetContext(ctx, &pwHash, `SELECT password_hash FROM user_passwords WHERE user_id = $1`, userID)
	var otherIdentities int
	if err := tx.GetContext(ctx, &otherIdentities,
		`SELECT COUNT(*) FROM external_identities WHERE user_id = $1 AND provider <> $2`,
		userID, provider,
	); err != nil {
		return err
	}
	if pwHash == "" && otherIdentities == 0 {
		return fmt.Errorf("%w: cannot unlink your only authentication method without setting a password first", identity.ErrValidation)
	}

	res, err := tx.ExecContext(ctx, `DELETE FROM external_identities WHERE user_id = $1 AND provider = $2`, userID, provider)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, outbox.AggregateID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CreateSocialUser(ctx context.Context, user identity.User, ext identity.ExternalIdentity, outbox *identity.OutboxEvent) (identity.User, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.User{}, err
	}
	defer func() { _ = tx.Rollback() }()

	created, err := insertUserTx(ctx, tx, user, "")
	if err != nil {
		return identity.User{}, err
	}
	if ext.ID == "" {
		ext.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO external_identities (id, user_id, provider, provider_subject, email, email_verified, created_at, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		ext.ID, created.ID, ext.Provider, ext.ProviderSubject, ext.Email, ext.EmailVerified, now, now,
	); err != nil {
		return identity.User{}, err
	}
	if outbox != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
			 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
			outbox.ID, outbox.EventType, created.ID, string(outbox.Payload), outbox.CreatedAt,
		); err != nil {
			return identity.User{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return identity.User{}, err
	}
	return created, nil
}

func (s *Store) InsertOutboxEvent(ctx context.Context, ev identity.OutboxEvent) error {
	if ev.ID == "" {
		ev.ID = uuid.NewString()
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO outbox_events (id, event_type, aggregate_id, payload, status, next_retry_at, created_at)
		 VALUES ($1,$2,$3,$4::jsonb,'pending',$5,$5)`,
		ev.ID, ev.EventType, ev.AggregateID, string(ev.Payload), ev.CreatedAt,
	)
	return err
}

// FetchAndLockOutboxBatch atomically claims pending outbox rows using FOR UPDATE SKIP LOCKED
// and sets a lease deadline (locked_until) so multiple worker replicas never double-publish.
func (s *Store) FetchAndLockOutboxBatch(ctx context.Context, limit int, leaseDuration time.Duration) ([]identity.OutboxEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	if leaseDuration <= 0 {
		leaseDuration = 30 * time.Second
	}
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	leaseUntil := now.Add(leaseDuration)

	var out []identity.OutboxEvent
	if err := tx.SelectContext(ctx, &out,
		`SELECT id, event_type, aggregate_id, payload, status, locked_until, next_retry_at, created_at, published_at, attempts, last_error
		 FROM outbox_events
		 WHERE status = 'pending' AND next_retry_at <= $1 AND (locked_until IS NULL OR locked_until < $1)
		 ORDER BY created_at ASC
		 LIMIT $2
		 FOR UPDATE SKIP LOCKED`,
		now, limit,
	); err != nil {
		return nil, err
	}

	for i := range out {
		if _, err := tx.ExecContext(ctx, `UPDATE outbox_events SET locked_until = $1 WHERE id = $2`, leaseUntil, out[i].ID); err != nil {
			return nil, err
		}
		t := leaseUntil
		out[i].LockedUntil = &t
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) MarkOutboxPublished(ctx context.Context, id string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`UPDATE outbox_events SET status = 'published', published_at = $1, locked_until = NULL, attempts = attempts + 1 WHERE id = $2`,
		now, id,
	)
	return err
}

func (s *Store) MarkOutboxFailed(ctx context.Context, id, errMsg string, maxAttempts int) error {
	if maxAttempts <= 0 {
		maxAttempts = 10
	}
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var attempts int
	if err := tx.GetContext(ctx, &attempts, `SELECT attempts FROM outbox_events WHERE id = $1 FOR UPDATE`, id); err != nil {
		return err
	}
	nextAttempts := attempts + 1
	now := time.Now().UTC()
	status := "pending"
	nextRetry := now.Add(outboxBackoff(nextAttempts))
	if nextAttempts >= maxAttempts {
		status = "dead_letter"
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE outbox_events SET status = $1, attempts = $2, last_error = $3, locked_until = NULL, next_retry_at = $4 WHERE id = $5`,
		status, nextAttempts, errMsg, nextRetry, id,
	); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListDeadLetterOutbox(ctx context.Context, limit int) ([]identity.OutboxEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	var out []identity.OutboxEvent
	err := s.db.SelectContext(ctx, &out,
		`SELECT id, event_type, aggregate_id, payload, status, locked_until, next_retry_at, created_at, published_at, attempts, last_error
		 FROM outbox_events
		 WHERE status = 'dead_letter'
		 ORDER BY created_at DESC
		 LIMIT $1`,
		limit,
	)
	return out, err
}

func (s *Store) RequeueDeadLetterOutbox(ctx context.Context, id string) error {
	now := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`UPDATE outbox_events
		 SET status = 'pending', attempts = 0, locked_until = NULL, next_retry_at = $1, last_error = ''
		 WHERE id = $2 AND status = 'dead_letter'`,
		now, id,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func outboxBackoff(attempts int) time.Duration {
	if attempts <= 1 {
		return 5 * time.Second
	}
	shift := attempts - 1
	if shift > 8 {
		shift = 8
	}
	d := (5 * time.Second) << shift
	if d > 15*time.Minute {
		return 15 * time.Minute
	}
	return d
}
