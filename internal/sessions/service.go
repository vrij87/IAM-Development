package sessions

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
)

type Service struct {
	store          identity.Store
	revCache       cache.RevocationCache
	sessionTTL     time.Duration
	accessTokenTTL time.Duration
}

func NewService(store identity.Store, revCache cache.RevocationCache, sessionTTL, accessTokenTTL time.Duration) *Service {
	return &Service{
		store:          store,
		revCache:       revCache,
		sessionTTL:     sessionTTL,
		accessTokenTTL: accessTokenTTL,
	}
}

func (s *Service) Create(ctx context.Context, userID, clientUUID, clientID, ipAddress, userAgent, deviceLabel string) (identity.UserSession, error) {
	return s.CreateWithAMR(ctx, userID, clientUUID, clientID, []string{"pwd"}, ipAddress, userAgent, deviceLabel)
}

func (s *Service) CreateWithAMR(ctx context.Context, userID, clientUUID, clientID string, amr []string, ipAddress, userAgent, deviceLabel string) (identity.UserSession, error) {
	if len(amr) == 0 {
		amr = []string{"pwd"}
	}
	now := time.Now().UTC()
	sess := identity.UserSession{
		ID:          uuid.NewString(),
		UserID:      userID,
		ClientUUID:  clientUUID,
		ClientID:    clientID,
		AMR:         append([]string(nil), amr...),
		IPAddress:   ipAddress,
		UserAgent:   userAgent,
		DeviceLabel: deviceLabel,
		ExpiresAt:   now.Add(s.sessionTTL),
	}
	created, err := s.store.CreateSession(ctx, sess)
	if err != nil {
		return identity.UserSession{}, err
	}
	if s.revCache != nil {
		s.revCache.CacheSessionActive(ctx, created.ID, time.Until(created.ExpiresAt))
	}
	return created, nil
}

func (s *Service) ListForUser(ctx context.Context, userID string) ([]identity.UserSession, error) {
	return s.store.ListUserSessions(ctx, userID)
}

func (s *Service) RevokeOwnedSession(ctx context.Context, userID, sessionID, reason string) error {
	sess, err := s.store.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if sess.UserID != userID {
		return identity.ErrNotFound
	}
	return s.RevokeSession(ctx, sessionID, reason)
}

func (s *Service) RevokeSession(ctx context.Context, sessionID, reason string) error {
	if err := s.store.RevokeSession(ctx, sessionID, reason); err != nil {
		return err
	}
	if s.revCache != nil {
		s.revCache.MarkSessionRevoked(ctx, sessionID, s.sessionTTL)
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(events.EventUserSessionRevoked, sessionID, map[string]any{
		"session_id": sessionID,
		"reason":     reason,
	}))
	return nil
}

func (s *Service) RevokeAllForUser(ctx context.Context, userID, reason string) error {
	if err := s.store.RevokeUserSessions(ctx, userID, reason); err != nil {
		return err
	}
	if s.revCache != nil {
		ttl := s.accessTokenTTL
		if ttl <= 0 {
			ttl = time.Hour
		}
		s.revCache.SetUserRevokedAfter(ctx, userID, time.Now().UTC(), ttl)
	}
	_ = s.store.InsertOutboxEvent(ctx, events.NewEvent(events.EventUserSessionRevoked, userID, map[string]any{
		"user_id": userID,
		"scope":   "all_sessions",
		"reason":  reason,
	}))
	return nil
}

func (s *Service) RevokeByClient(ctx context.Context, userID, clientID, reason string) error {
	c, err := s.store.GetClientByClientID(ctx, clientID)
	if err != nil {
		return err
	}
	sessions, _ := s.store.ListUserSessions(ctx, userID)
	if err := s.store.RevokeUserClientSessions(ctx, userID, c.ID, reason); err != nil {
		return err
	}
	if s.revCache != nil {
		for _, sess := range sessions {
			if sess.ClientUUID == c.ID {
				s.revCache.MarkSessionRevoked(ctx, sess.ID, s.sessionTTL)
			}
		}
	}
	return nil
}
