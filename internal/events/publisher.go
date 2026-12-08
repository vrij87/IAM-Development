package events

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
	"github.com/segmentio/kafka-go"
)

const (
	EventUserRegistered                  = "user.registered.v1"
	EventUserEmailVerificationRequested  = "user.email_verification_requested.v1"
	EventUserPasswordResetRequested      = "user.password_reset_requested.v1"
	EventUserPasswordChanged             = "user.password_changed.v1"
	EventUserMFAEnabled                  = "user.mfa_enabled.v1"
	EventUserMFARecoveryCodeUsed         = "user.mfa_recovery_code_used.v1"
	EventUserIdentityUnlinked            = "user.identity_unlinked.v1"
	EventUserLoginSucceeded              = "user.login_succeeded.v1"
	EventUserLoginFailed                 = "user.login_failed.v1"
	EventUserSessionRevoked              = "user.session_revoked.v1"
	EventClientSecretRotated             = "client.secret_rotated.v1"
	EventRoleCreated                     = "rbac.role_created.v1"
	EventRoleAssigned                    = "rbac.role_assigned.v1"
	EventRoleRevoked                     = "rbac.role_revoked.v1"
	EventGroupCreated                    = "rbac.group_created.v1"
	EventGroupUpdated                    = "rbac.group_updated.v1"
	EventAuditAnchored                   = "audit.anchor.v1"
)

// Publisher delivers persisted outbox events to an external broker (e.g. Kafka).
type Publisher interface {
	Publish(ctx context.Context, ev identity.OutboxEvent) error
	Close() error
}

// NewEvent builds a sanitized versioned outbox event. Sensitive credential keys are stripped defensively.
func NewEvent(eventType, aggregateID string, data map[string]any) identity.OutboxEvent {
	clean := make(map[string]any, len(data))
	for k, v := range data {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "secret") || strings.Contains(lk, "refresh_token") || strings.Contains(lk, "access_token") {
			continue
		}
		clean[k] = v
	}
	raw, _ := json.Marshal(clean)
	return identity.OutboxEvent{
		ID:          uuid.NewString(),
		EventType:   eventType,
		AggregateID: aggregateID,
		Payload:     raw,
		CreatedAt:   time.Now().UTC(),
	}
}

// KafkaPublisher publishes outbox events to Apache Kafka / Redpanda.
type KafkaPublisher struct {
	writer *kafka.Writer
}

func NewKafkaPublisher(brokers []string, topic string) *KafkaPublisher {
	return &KafkaPublisher{
		writer: &kafka.Writer{
			Addr:         kafka.TCP(brokers...),
			Topic:        topic,
			Balancer:     &kafka.Hash{},
			RequiredAcks: kafka.RequireAll,
		},
	}
}

func (k *KafkaPublisher) Publish(ctx context.Context, ev identity.OutboxEvent) error {
	envelope, _ := json.Marshal(map[string]any{
		"event_id":     ev.ID,
		"event_type":   ev.EventType,
		"aggregate_id": ev.AggregateID,
		"occurred_at":  ev.CreatedAt,
		"data":         json.RawMessage(ev.Payload),
	})
	return k.writer.WriteMessages(ctx, kafka.Message{
		Key:   []byte(ev.AggregateID),
		Value: envelope,
		Headers: []kafka.Header{
			{Key: "event_type", Value: []byte(ev.EventType)},
			{Key: "event_id", Value: []byte(ev.ID)},
		},
	})
}

func (k *KafkaPublisher) Close() error {
	return k.writer.Close()
}

// LogPublisher logs outbox events via slog when Kafka is disabled in local development.
type LogPublisher struct {
	logger *slog.Logger
}

func NewLogPublisher(logger *slog.Logger) *LogPublisher {
	return &LogPublisher{logger: logger}
}

func (l *LogPublisher) Publish(_ context.Context, ev identity.OutboxEvent) error {
	l.logger.Info("outbox_event_published", "event_id", ev.ID, "event_type", ev.EventType, "aggregate_id", ev.AggregateID)
	return nil
}

func (l *LogPublisher) Close() error { return nil }
