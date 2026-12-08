package cache

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// ResilientLimiter wraps a primary RateLimiter + LockoutStore (typically Redis) and automatically
// falls back to a local in-memory limiter if the primary backend returns an error, so brute-force
// and spraying protections never fail open during transient cache outages.
type ResilientLimiter struct {
	primaryRate  RateLimiter
	primaryLock  LockoutStore
	fallback     *MemoryCache
	logger       *slog.Logger
	mu           sync.Mutex
	lastWarnTime time.Time
}

func NewResilientLimiter(primaryRate RateLimiter, primaryLock LockoutStore, logger *slog.Logger) *ResilientLimiter {
	return &ResilientLimiter{
		primaryRate: primaryRate,
		primaryLock: primaryLock,
		fallback:    NewMemoryCache(),
		logger:      logger,
	}
}

func (r *ResilientLimiter) warnFallback(op string, err error) {
	if r.logger == nil {
		return
	}
	now := time.Now().UTC()
	r.mu.Lock()
	shouldLog := r.lastWarnTime.IsZero() || now.Sub(r.lastWarnTime) >= 15*time.Second
	if shouldLog {
		r.lastWarnTime = now
	}
	r.mu.Unlock()
	if shouldLog {
		r.logger.Warn("cache_primary_unavailable_using_local_fallback", "op", op, "err", err)
	}
}

func (r *ResilientLimiter) Allow(ctx context.Context, key string, maxAttempts int, window time.Duration) (bool, int, error) {
	if r.primaryRate != nil {
		allowed, count, err := r.primaryRate.Allow(ctx, key, maxAttempts, window)
		if err == nil {
			return allowed, count, nil
		}
		r.warnFallback("allow", err)
	}
	return r.fallback.Allow(ctx, key, maxAttempts, window)
}

func (r *ResilientLimiter) Reset(ctx context.Context, key string) error {
	_ = r.fallback.Reset(ctx, key)
	if r.primaryRate != nil {
		return r.primaryRate.Reset(ctx, key)
	}
	return nil
}

func (r *ResilientLimiter) IsLockedOut(ctx context.Context, key string) (bool, time.Duration, error) {
	if r.primaryLock != nil {
		locked, rem, err := r.primaryLock.IsLockedOut(ctx, key)
		if err == nil {
			return locked, rem, nil
		}
		r.warnFallback("is_locked_out", err)
	}
	return r.fallback.IsLockedOut(ctx, key)
}

func (r *ResilientLimiter) RecordFailureAndMaybeLockout(ctx context.Context, key string, threshold int, window, baseDuration time.Duration) (bool, error) {
	if r.primaryLock != nil {
		locked, err := r.primaryLock.RecordFailureAndMaybeLockout(ctx, key, threshold, window, baseDuration)
		if err == nil {
			return locked, nil
		}
		r.warnFallback("record_failure", err)
	}
	return r.fallback.RecordFailureAndMaybeLockout(ctx, key, threshold, window, baseDuration)
}

func (r *ResilientLimiter) ClearLockout(ctx context.Context, key string) error {
	_ = r.fallback.ClearLockout(ctx, key)
	if r.primaryLock != nil {
		return r.primaryLock.ClearLockout(ctx, key)
	}
	return nil
}
