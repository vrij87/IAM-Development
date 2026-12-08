package outbox

import (
	"context"
	"log/slog"
	"time"

	"github.com/org/identity-service/internal/events"
	"github.com/org/identity-service/internal/identity"
)

const (
	defaultLeaseDuration = 30 * time.Second
	defaultMaxAttempts   = 10
)

// Relay polls unpublished transactional outbox events with leases and delivers them at-least-once to Kafka.
type Relay struct {
	store       identity.Store
	publisher   events.Publisher
	logger      *slog.Logger
	batchSize   int
	leaseDur    time.Duration
	maxAttempts int
}

func NewRelay(store identity.Store, publisher events.Publisher, logger *slog.Logger, batchSize int) *Relay {
	if batchSize <= 0 {
		batchSize = 50
	}
	return &Relay{
		store:       store,
		publisher:   publisher,
		logger:      logger,
		batchSize:   batchSize,
		leaseDur:    defaultLeaseDuration,
		maxAttempts: defaultMaxAttempts,
	}
}

// SetRetryPolicy overrides the lease duration and max attempts (useful for testing dead-letter behavior).
func (r *Relay) SetRetryPolicy(leaseDur time.Duration, maxAttempts int) {
	if leaseDur > 0 {
		r.leaseDur = leaseDur
	}
	if maxAttempts > 0 {
		r.maxAttempts = maxAttempts
	}
}

// ProcessOnce claims a batch of pending outbox events and publishes them.
func (r *Relay) ProcessOnce(ctx context.Context) (int, error) {
	batch, err := r.store.FetchAndLockOutboxBatch(ctx, r.batchSize, r.leaseDur)
	if err != nil {
		return 0, err
	}
	published := 0
	for _, ev := range batch {
		if err := r.publisher.Publish(ctx, ev); err != nil {
			r.logger.Warn("outbox_publish_failed", "event_id", ev.ID, "event_type", ev.EventType, "attempts", ev.Attempts+1, "err", err)
			_ = r.store.MarkOutboxFailed(ctx, ev.ID, err.Error(), r.maxAttempts)
			continue
		}
		if err := r.store.MarkOutboxPublished(ctx, ev.ID); err != nil {
			r.logger.Warn("outbox_mark_published_failed", "event_id", ev.ID, "err", err)
			continue
		}
		published++
	}
	return published, nil
}

// Run blocks until ctx is cancelled, polling on interval.
func (r *Relay) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := r.ProcessOnce(ctx); err != nil {
				r.logger.Warn("outbox_relay_tick_error", "err", err)
			}
		}
	}
}
