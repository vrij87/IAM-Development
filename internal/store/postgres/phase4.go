package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
)

type webauthnRow struct {
	ID             string     `db:"id"`
	UserID         string     `db:"user_id"`
	CredentialID   string     `db:"credential_id"`
	PublicKeyJSON  []byte     `db:"public_key_cose"`
	Algorithm      int        `db:"algorithm"`
	SignCount      uint32     `db:"sign_count"`
	AAGUID         string     `db:"aaguid"`
	Transports     textArray  `db:"transports"`
	BackupEligible bool       `db:"backup_eligible"`
	BackupState    bool       `db:"backup_state"`
	Label          string     `db:"label"`
	CreatedAt      time.Time  `db:"created_at"`
	LastUsedAt     *time.Time `db:"last_used_at"`
}

func (r webauthnRow) toModel() identity.WebAuthnCredential {
	return identity.WebAuthnCredential{
		ID:             r.ID,
		UserID:         r.UserID,
		CredentialID:   r.CredentialID,
		PublicKeyJSON:  r.PublicKeyJSON,
		Algorithm:      r.Algorithm,
		SignCount:      r.SignCount,
		AAGUID:         r.AAGUID,
		Transports:     []string(r.Transports),
		BackupEligible: r.BackupEligible,
		BackupState:    r.BackupState,
		Label:          r.Label,
		CreatedAt:      r.CreatedAt,
		LastUsedAt:     r.LastUsedAt,
	}
}

func (s *Store) CreateWebAuthnCredential(ctx context.Context, cred identity.WebAuthnCredential) (identity.WebAuthnCredential, error) {
	if cred.ID == "" {
		cred.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	cred.CreatedAt = now
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key_cose, algorithm, sign_count, aaguid, transports, backup_eligible, backup_state, label, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		cred.ID, cred.UserID, cred.CredentialID, cred.PublicKeyJSON, cred.Algorithm, cred.SignCount,
		cred.AAGUID, textArray(cred.Transports), cred.BackupEligible, cred.BackupState, cred.Label, now,
	); err != nil {
		return identity.WebAuthnCredential{}, err
	}
	return cred, nil
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, userID string) ([]identity.WebAuthnCredential, error) {
	var rows []webauthnRow
	err := s.db.SelectContext(ctx, &rows,
		`SELECT id, user_id, credential_id, public_key_cose, algorithm, sign_count, aaguid, transports, backup_eligible, backup_state, label, created_at, last_used_at
		 FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	out := make([]identity.WebAuthnCredential, len(rows))
	for i := range rows {
		out[i] = rows[i].toModel()
	}
	return out, nil
}

func (s *Store) GetWebAuthnCredentialByCredID(ctx context.Context, credentialID string) (identity.WebAuthnCredential, error) {
	var r webauthnRow
	err := s.db.GetContext(ctx, &r,
		`SELECT id, user_id, credential_id, public_key_cose, algorithm, sign_count, aaguid, transports, backup_eligible, backup_state, label, created_at, last_used_at
		 FROM webauthn_credentials WHERE credential_id = $1`,
		credentialID,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.WebAuthnCredential{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.WebAuthnCredential{}, err
	}
	return r.toModel(), nil
}

func (s *Store) UpdateWebAuthnSignCount(ctx context.Context, credentialID string, newCount uint32) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE webauthn_credentials SET sign_count = $1, last_used_at = $2 WHERE credential_id = $3`,
		newCount, time.Now().UTC(), credentialID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

type patRow struct {
	ID          string     `db:"id"`
	UserID      string     `db:"user_id"`
	TenantID    string     `db:"tenant_id"`
	Name        string     `db:"name"`
	TokenPrefix string     `db:"token_prefix"`
	TokenHash   string     `db:"token_hash"`
	Scopes      textArray  `db:"scopes"`
	ExpiresAt   time.Time  `db:"expires_at"`
	LastUsedAt  *time.Time `db:"last_used_at"`
	RevokedAt   *time.Time `db:"revoked_at"`
	CreatedAt   time.Time  `db:"created_at"`
}

func (r patRow) toModel() identity.PersonalAccessToken {
	return identity.PersonalAccessToken{
		ID:          r.ID,
		UserID:      r.UserID,
		TenantID:    r.TenantID,
		Name:        r.Name,
		TokenPrefix: r.TokenPrefix,
		TokenHash:   r.TokenHash,
		Scopes:      []string(r.Scopes),
		ExpiresAt:   r.ExpiresAt,
		LastUsedAt:  r.LastUsedAt,
		RevokedAt:   r.RevokedAt,
		CreatedAt:   r.CreatedAt,
	}
}

func (s *Store) CreatePersonalAccessToken(ctx context.Context, pat identity.PersonalAccessToken) (identity.PersonalAccessToken, error) {
	if pat.ID == "" {
		pat.ID = uuid.NewString()
	}
	if pat.TenantID == "" {
		pat.TenantID = identity.DefaultTenantID
	}
	pat.CreatedAt = time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO personal_access_tokens (id, user_id, tenant_id, name, token_prefix, token_hash, scopes, expires_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		pat.ID, pat.UserID, pat.TenantID, pat.Name, pat.TokenPrefix, pat.TokenHash, textArray(pat.Scopes), pat.ExpiresAt, pat.CreatedAt,
	); err != nil {
		return identity.PersonalAccessToken{}, err
	}
	return pat, nil
}

func (s *Store) GetPersonalAccessTokenByHash(ctx context.Context, tokenHash string) (identity.PersonalAccessToken, error) {
	var r patRow
	err := s.db.GetContext(ctx, &r,
		`SELECT id, user_id, tenant_id, name, token_prefix, token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
		 FROM personal_access_tokens WHERE token_hash = $1`,
		tokenHash,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.PersonalAccessToken{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.PersonalAccessToken{}, err
	}
	return r.toModel(), nil
}

func (s *Store) ListPersonalAccessTokens(ctx context.Context, userID string) ([]identity.PersonalAccessToken, error) {
	var rows []patRow
	err := s.db.SelectContext(ctx, &rows,
		`SELECT id, user_id, tenant_id, name, token_prefix, '' AS token_hash, scopes, expires_at, last_used_at, revoked_at, created_at
		 FROM personal_access_tokens WHERE user_id = $1 ORDER BY created_at DESC`,
		userID,
	)
	if err != nil {
		return nil, err
	}
	out := make([]identity.PersonalAccessToken, len(rows))
	for i := range rows {
		out[i] = rows[i].toModel()
	}
	return out, nil
}

func (s *Store) TouchPersonalAccessToken(ctx context.Context, id string, usedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE personal_access_tokens SET last_used_at = $1 WHERE id = $2`, usedAt, id)
	return err
}

func (s *Store) RevokePersonalAccessToken(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE personal_access_tokens SET revoked_at = $1 WHERE id = $2 AND user_id = $3 AND revoked_at IS NULL`,
		time.Now().UTC(), id, userID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return identity.ErrNotFound
	}
	return nil
}

func (s *Store) CreateAdminApprovalRequest(ctx context.Context, req identity.AdminApprovalRequest) (identity.AdminApprovalRequest, error) {
	if req.ID == "" {
		req.ID = uuid.NewString()
	}
	req.Status = "pending"
	req.CreatedAt = time.Now().UTC()
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO admin_approval_requests (id, action, target_id, requested_by, status, reason, expires_at, created_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		req.ID, req.Action, req.TargetID, req.RequestedBy, req.Status, req.Reason, req.ExpiresAt, req.CreatedAt,
	); err != nil {
		return identity.AdminApprovalRequest{}, err
	}
	return req, nil
}

func (s *Store) GetAdminApprovalRequest(ctx context.Context, id string) (identity.AdminApprovalRequest, error) {
	var req identity.AdminApprovalRequest
	err := s.db.GetContext(ctx, &req,
		`SELECT id, action, target_id, requested_by, approved_by, status, reason, expires_at, approved_at, consumed_at, created_at
		 FROM admin_approval_requests WHERE id = $1`,
		id,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.AdminApprovalRequest{}, identity.ErrNotFound
	}
	return req, err
}

func (s *Store) ListAdminApprovalRequests(ctx context.Context, status string) ([]identity.AdminApprovalRequest, error) {
	var rows []identity.AdminApprovalRequest
	query := `SELECT id, action, target_id, requested_by, approved_by, status, reason, expires_at, approved_at, consumed_at, created_at FROM admin_approval_requests`
	var err error
	if status != "" {
		err = s.db.SelectContext(ctx, &rows, query+` WHERE status = $1 ORDER BY created_at DESC`, status)
	} else {
		err = s.db.SelectContext(ctx, &rows, query+` ORDER BY created_at DESC`)
	}
	return rows, err
}

func (s *Store) ApproveAdminApprovalRequest(ctx context.Context, id, approverActor string) (identity.AdminApprovalRequest, error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return identity.AdminApprovalRequest{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var req identity.AdminApprovalRequest
	err = tx.GetContext(ctx, &req,
		`SELECT id, action, target_id, requested_by, approved_by, status, reason, expires_at, approved_at, consumed_at, created_at
		 FROM admin_approval_requests WHERE id = $1 FOR UPDATE`,
		id,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.AdminApprovalRequest{}, identity.ErrNotFound
	}
	if err != nil {
		return identity.AdminApprovalRequest{}, err
	}
	now := time.Now().UTC()
	if !req.ExpiresAt.After(now) {
		_, _ = tx.ExecContext(ctx, `UPDATE admin_approval_requests SET status = 'expired' WHERE id = $1`, id)
		_ = tx.Commit()
		return identity.AdminApprovalRequest{}, identity.ErrChallengeInvalid
	}
	if req.Status != "pending" {
		return identity.AdminApprovalRequest{}, identity.ErrChallengeInvalid
	}
	if req.RequestedBy == approverActor {
		return identity.AdminApprovalRequest{}, identity.ErrForbidden
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE admin_approval_requests SET approved_by = $1, status = 'approved', approved_at = $2 WHERE id = $3`,
		approverActor, now, id,
	); err != nil {
		return identity.AdminApprovalRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return identity.AdminApprovalRequest{}, err
	}
	req.ApprovedBy = approverActor
	req.Status = "approved"
	req.ApprovedAt = &now
	return req, nil
}

func (s *Store) ConsumeAdminApprovalRequest(ctx context.Context, id, action, targetID, executorActor string) (identity.AdminApprovalRequest, error) {
	now := time.Now().UTC()
	var existing identity.AdminApprovalRequest
	err := s.db.GetContext(ctx, &existing,
		`SELECT id, action, target_id, requested_by, approved_by, status, reason, expires_at, approved_at, consumed_at, created_at
		 FROM admin_approval_requests WHERE id = $1`,
		id,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.AdminApprovalRequest{}, identity.ErrDualControlRequired
	}
	if err != nil {
		return identity.AdminApprovalRequest{}, err
	}
	if existing.ApprovedBy == executorActor {
		return identity.AdminApprovalRequest{}, identity.ErrForbidden
	}
	var req identity.AdminApprovalRequest
	err = s.db.GetContext(ctx, &req,
		`UPDATE admin_approval_requests
		 SET status = 'consumed', consumed_at = $1
		 WHERE id = $2 AND status = 'approved' AND expires_at > $1 AND action = $3 AND (target_id = $4 OR target_id = '*') AND approved_by <> $5
		 RETURNING id, action, target_id, requested_by, approved_by, status, reason, expires_at, approved_at, consumed_at, created_at`,
		now, id, action, targetID, executorActor,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.AdminApprovalRequest{}, identity.ErrDualControlRequired
	}
	return req, err
}
