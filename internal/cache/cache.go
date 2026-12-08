package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/org/identity-service/internal/identity"
	"github.com/redis/go-redis/v9"
)

const (
	maxProgressiveLockout = time.Hour
	sessionActiveCacheTTL = 30 * time.Second
)

// RateLimiter tracks login, registration, and sensitive endpoint attempt windows.
type RateLimiter interface {
	Allow(ctx context.Context, key string, maxAttempts int, window time.Duration) (allowed bool, remaining int, err error)
	Reset(ctx context.Context, key string) error
}

// LockoutStore manages progressive account lockouts across distributed IPs.
type LockoutStore interface {
	IsLockedOut(ctx context.Context, key string) (bool, time.Duration, error)
	RecordFailureAndMaybeLockout(ctx context.Context, key string, maxAttempts int, window, baseLockout time.Duration) (bool, error)
	ClearLockout(ctx context.Context, key string) error
}

// ClientCache caches non-secret client configurations with a short TTL.
type ClientCache interface {
	GetClient(ctx context.Context, clientID string) (identity.OAuthClient, bool)
	SetClient(ctx context.Context, client identity.OAuthClient, ttl time.Duration)
	InvalidateClient(ctx context.Context, clientID string)
}

// RevocationCache caches revoked JTIs, session revocation/active state, and user-wide token cutoffs.
type RevocationCache interface {
	MarkJTIRevoked(ctx context.Context, jti string, ttl time.Duration)
	IsJTIRevoked(ctx context.Context, jti string) bool
	MarkSessionRevoked(ctx context.Context, sessionID string, ttl time.Duration)
	IsSessionRevoked(ctx context.Context, sessionID string) bool
	CacheSessionActive(ctx context.Context, sessionID string, ttl time.Duration)
	IsSessionKnownActive(ctx context.Context, sessionID string) bool
	SetUserRevokedAfter(ctx context.Context, userID string, revokedAt time.Time, ttl time.Duration)
	GetUserRevokedAfter(ctx context.Context, userID string) (time.Time, bool)
	SetClientRevokedAfter(ctx context.Context, clientID string, revokedAt time.Time, ttl time.Duration)
	GetClientRevokedAfter(ctx context.Context, clientID string) (time.Time, bool)
	ConsumeDPoPJTI(ctx context.Context, jti string, ttl time.Duration) bool
}

// ChallengeCache stores short-lived ephemeral challenges (MFA, social_state) in Redis with native TTL
// and atomic single-use consumption via GETDEL.
type ChallengeCache interface {
	PutChallenge(ctx context.Context, ch identity.AuthChallenge, ttl time.Duration) error
	GetChallenge(ctx context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, bool, error)
	IncrementChallengeAttempts(ctx context.Context, chType identity.ChallengeType, tokenHash string, maxAttempts int, ttl time.Duration) (attempts int, exhausted bool, err error)
	ConsumeChallenge(ctx context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, bool, error)
}

// RedisStore implements RateLimiter, LockoutStore, ClientCache, and RevocationCache backed by Redis.
type RedisStore struct {
	client *redis.Client
}

func NewRedisStore(addr, password string, db int) (*RedisStore, error) {
	rdb := redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: password,
		DB:       db,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return &RedisStore{client: rdb}, nil
}

func (r *RedisStore) Ping(ctx context.Context) error {
	return r.client.Ping(ctx).Err()
}

func (r *RedisStore) Close() error {
	return r.client.Close()
}

func (r *RedisStore) Allow(ctx context.Context, key string, maxAttempts int, window time.Duration) (bool, int, error) {
	if maxAttempts <= 0 {
		return true, 0, nil
	}
	redisKey := "rl:" + key
	pipe := r.client.TxPipeline()
	incr := pipe.Incr(ctx, redisKey)
	pipe.Expire(ctx, redisKey, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, 0, err
	}
	count := int(incr.Val())
	if count > maxAttempts {
		return false, 0, nil
	}
	return true, maxAttempts - count, nil
}

func (r *RedisStore) Reset(ctx context.Context, key string) error {
	return r.client.Del(ctx, "rl:"+key).Err()
}

func (r *RedisStore) IsLockedOut(ctx context.Context, key string) (bool, time.Duration, error) {
	ttl, err := r.client.TTL(ctx, "lockout:"+key).Result()
	if err != nil {
		return false, 0, err
	}
	if ttl > 0 {
		return true, ttl, nil
	}
	return false, 0, nil
}

func (r *RedisStore) RecordFailureAndMaybeLockout(ctx context.Context, key string, maxAttempts int, window, baseLockout time.Duration) (bool, error) {
	if maxAttempts <= 0 || baseLockout <= 0 {
		return false, nil
	}
	failKey := "fail:" + key
	pipe := r.client.TxPipeline()
	incr := pipe.Incr(ctx, failKey)
	pipe.Expire(ctx, failKey, window)
	if _, err := pipe.Exec(ctx); err != nil {
		return false, err
	}
	if int(incr.Val()) < maxAttempts {
		return false, nil
	}

	strikeKey := "strike:" + key
	strikes, err := r.client.Incr(ctx, strikeKey).Result()
	if err != nil {
		return false, err
	}
	_ = r.client.Expire(ctx, strikeKey, 24*time.Hour).Err()

	dur := progressiveDuration(baseLockout, int(strikes))
	if err := r.client.Set(ctx, "lockout:"+key, "1", dur).Err(); err != nil {
		return false, err
	}
	_ = r.client.Del(ctx, failKey).Err()
	return true, nil
}

func (r *RedisStore) ClearLockout(ctx context.Context, key string) error {
	return r.client.Del(ctx, "fail:"+key, "strike:"+key, "lockout:"+key).Err()
}

func (r *RedisStore) GetClient(ctx context.Context, clientID string) (identity.OAuthClient, bool) {
	raw, err := r.client.Get(ctx, "client:"+clientID).Bytes()
	if err != nil {
		return identity.OAuthClient{}, false
	}
	var c identity.OAuthClient
	if err := json.Unmarshal(raw, &c); err != nil {
		return identity.OAuthClient{}, false
	}
	return c, true
}

func (r *RedisStore) SetClient(ctx context.Context, client identity.OAuthClient, ttl time.Duration) {
	raw, err := json.Marshal(client)
	if err != nil {
		return
	}
	_ = r.client.Set(ctx, "client:"+client.ClientID, raw, ttl).Err()
}

func (r *RedisStore) InvalidateClient(ctx context.Context, clientID string) {
	_ = r.client.Del(ctx, "client:"+clientID).Err()
}

func (r *RedisStore) MarkJTIRevoked(ctx context.Context, jti string, ttl time.Duration) {
	if jti == "" || ttl <= 0 {
		return
	}
	_ = r.client.Set(ctx, "rev_jti:"+jti, "1", ttl).Err()
}

func (r *RedisStore) IsJTIRevoked(ctx context.Context, jti string) bool {
	if jti == "" {
		return false
	}
	n, err := r.client.Exists(ctx, "rev_jti:"+jti).Result()
	return err == nil && n > 0
}

func (r *RedisStore) ConsumeDPoPJTI(ctx context.Context, jti string, ttl time.Duration) bool {
	if jti == "" {
		return false
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	ok, err := r.client.SetNX(ctx, "dpop_jti:"+jti, "1", ttl).Result()
	return err == nil && ok
}

func (r *RedisStore) MarkSessionRevoked(ctx context.Context, sessionID string, ttl time.Duration) {
	if sessionID == "" {
		return
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	_ = r.client.Del(ctx, "act_sess:"+sessionID).Err()
	_ = r.client.Set(ctx, "rev_sess:"+sessionID, "1", ttl).Err()
}

func (r *RedisStore) IsSessionRevoked(ctx context.Context, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	n, err := r.client.Exists(ctx, "rev_sess:"+sessionID).Result()
	return err == nil && n > 0
}

func (r *RedisStore) CacheSessionActive(ctx context.Context, sessionID string, ttl time.Duration) {
	if sessionID == "" {
		return
	}
	if ttl <= 0 || ttl > sessionActiveCacheTTL {
		ttl = sessionActiveCacheTTL
	}
	_ = r.client.Set(ctx, "act_sess:"+sessionID, "1", ttl).Err()
}

func (r *RedisStore) IsSessionKnownActive(ctx context.Context, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	n, err := r.client.Exists(ctx, "act_sess:"+sessionID).Result()
	return err == nil && n > 0
}

func (r *RedisStore) SetUserRevokedAfter(ctx context.Context, userID string, revokedAt time.Time, ttl time.Duration) {
	if userID == "" {
		return
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	_ = r.client.Set(ctx, "user_rev_after:"+userID, strconv.FormatInt(revokedAt.UTC().Unix(), 10), ttl).Err()
}

func (r *RedisStore) GetUserRevokedAfter(ctx context.Context, userID string) (time.Time, bool) {
	if userID == "" {
		return time.Time{}, false
	}
	val, err := r.client.Get(ctx, "user_rev_after:"+userID).Result()
	if err != nil {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0).UTC(), true
}

func (r *RedisStore) SetClientRevokedAfter(ctx context.Context, clientID string, revokedAt time.Time, ttl time.Duration) {
	if clientID == "" {
		return
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	_ = r.client.Set(ctx, "client_rev_after:"+clientID, strconv.FormatInt(revokedAt.UTC().Unix(), 10), ttl).Err()
}

func (r *RedisStore) GetClientRevokedAfter(ctx context.Context, clientID string) (time.Time, bool) {
	if clientID == "" {
		return time.Time{}, false
	}
	val, err := r.client.Get(ctx, "client_rev_after:"+clientID).Result()
	if err != nil {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(sec, 0).UTC(), true
}

func challengeCacheKey(chType identity.ChallengeType, tokenHash string) string {
	return "ch:" + string(chType) + ":" + tokenHash
}

func challengeAttemptKey(chType identity.ChallengeType, tokenHash string) string {
	return "ch_att:" + string(chType) + ":" + tokenHash
}

func (r *RedisStore) PutChallenge(ctx context.Context, ch identity.AuthChallenge, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = time.Until(ch.ExpiresAt)
	}
	if ttl <= 0 {
		return nil
	}
	raw, err := json.Marshal(ch)
	if err != nil {
		return err
	}
	return r.client.Set(ctx, challengeCacheKey(ch.ChallengeType, ch.TokenHash), raw, ttl).Err()
}

func (r *RedisStore) GetChallenge(ctx context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, bool, error) {
	raw, err := r.client.Get(ctx, challengeCacheKey(chType, tokenHash)).Bytes()
	if err == redis.Nil {
		return identity.AuthChallenge{}, false, nil
	}
	if err != nil {
		return identity.AuthChallenge{}, false, err
	}
	var ch identity.AuthChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		return identity.AuthChallenge{}, false, err
	}
	if attStr, err := r.client.Get(ctx, challengeAttemptKey(chType, tokenHash)).Result(); err == nil {
		if att, convErr := strconv.Atoi(attStr); convErr == nil {
			ch.Attempts = att
		}
	}
	return ch, true, nil
}

func (r *RedisStore) IncrementChallengeAttempts(ctx context.Context, chType identity.ChallengeType, tokenHash string, maxAttempts int, ttl time.Duration) (int, bool, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	attKey := challengeAttemptKey(chType, tokenHash)
	pipe := r.client.TxPipeline()
	incr := pipe.Incr(ctx, attKey)
	pipe.Expire(ctx, attKey, ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		return 0, false, err
	}
	attempts := int(incr.Val())
	if maxAttempts > 0 && attempts >= maxAttempts {
		_ = r.client.Del(ctx, challengeCacheKey(chType, tokenHash), attKey).Err()
		return attempts, true, nil
	}
	return attempts, false, nil
}

func (r *RedisStore) ConsumeChallenge(ctx context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, bool, error) {
	raw, err := r.client.GetDel(ctx, challengeCacheKey(chType, tokenHash)).Bytes()
	if err == redis.Nil {
		return identity.AuthChallenge{}, false, nil
	}
	if err != nil {
		return identity.AuthChallenge{}, false, err
	}
	_ = r.client.Del(ctx, challengeAttemptKey(chType, tokenHash)).Err()
	var ch identity.AuthChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		return identity.AuthChallenge{}, false, err
	}
	return ch, true, nil
}

// MemoryCache provides an in-memory cache/rate-limiter/revocation-cache for tests and dev without Redis.
type MemoryCache struct {
	mu           sync.Mutex
	attempts     map[string]rateBucket
	failures     map[string]rateBucket
	strikes      map[string]strikeEntry
	lockouts     map[string]time.Time
	clients      map[string]cachedClient
	revokedJTIs  map[string]time.Time
	revokedSess  map[string]time.Time
	activeSess     map[string]time.Time
	userRevAfter   map[string]revokedAfterEntry
	clientRevAfter map[string]revokedAfterEntry
	challenges     map[string]identity.AuthChallenge
	dpopJTIs       map[string]time.Time
}

type rateBucket struct {
	count     int
	expiresAt time.Time
}

type strikeEntry struct {
	count     int
	expiresAt time.Time
}

type cachedClient struct {
	client    identity.OAuthClient
	expiresAt time.Time
}

type revokedAfterEntry struct {
	revokedAt time.Time
	expiresAt time.Time
}

func NewMemoryCache() *MemoryCache {
	return &MemoryCache{
		attempts:     make(map[string]rateBucket),
		failures:     make(map[string]rateBucket),
		strikes:      make(map[string]strikeEntry),
		lockouts:     make(map[string]time.Time),
		clients:      make(map[string]cachedClient),
		revokedJTIs:  make(map[string]time.Time),
		revokedSess:  make(map[string]time.Time),
		activeSess:     make(map[string]time.Time),
		userRevAfter:   make(map[string]revokedAfterEntry),
		clientRevAfter: make(map[string]revokedAfterEntry),
		challenges:     make(map[string]identity.AuthChallenge),
		dpopJTIs:       make(map[string]time.Time),
	}
}

func (m *MemoryCache) Allow(_ context.Context, key string, maxAttempts int, window time.Duration) (bool, int, error) {
	if maxAttempts <= 0 {
		return true, 0, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	b, ok := m.attempts[key]
	if !ok || now.After(b.expiresAt) {
		b = rateBucket{count: 0, expiresAt: now.Add(window)}
	}
	b.count++
	m.attempts[key] = b
	if b.count > maxAttempts {
		return false, 0, nil
	}
	return true, maxAttempts - b.count, nil
}

func (m *MemoryCache) Reset(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.attempts, key)
	return nil
}

func (m *MemoryCache) IsLockedOut(_ context.Context, key string) (bool, time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.lockouts[key]
	if !ok {
		return false, 0, nil
	}
	now := time.Now().UTC()
	if !exp.After(now) {
		delete(m.lockouts, key)
		return false, 0, nil
	}
	return true, exp.Sub(now), nil
}

func (m *MemoryCache) RecordFailureAndMaybeLockout(_ context.Context, key string, maxAttempts int, window, baseLockout time.Duration) (bool, error) {
	if maxAttempts <= 0 || baseLockout <= 0 {
		return false, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now().UTC()
	b, ok := m.failures[key]
	if !ok || now.After(b.expiresAt) {
		b = rateBucket{count: 0, expiresAt: now.Add(window)}
	}
	b.count++
	m.failures[key] = b
	if b.count < maxAttempts {
		return false, nil
	}

	st, ok := m.strikes[key]
	if !ok || now.After(st.expiresAt) {
		st = strikeEntry{count: 0, expiresAt: now.Add(24 * time.Hour)}
	}
	st.count++
	m.strikes[key] = st
	m.lockouts[key] = now.Add(progressiveDuration(baseLockout, st.count))
	delete(m.failures, key)
	return true, nil
}

func (m *MemoryCache) ClearLockout(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.failures, key)
	delete(m.strikes, key)
	delete(m.lockouts, key)
	return nil
}

func (m *MemoryCache) GetClient(_ context.Context, clientID string) (identity.OAuthClient, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.clients[clientID]
	if !ok || time.Now().UTC().After(item.expiresAt) {
		delete(m.clients, clientID)
		return identity.OAuthClient{}, false
	}
	return item.client, true
}

func (m *MemoryCache) SetClient(_ context.Context, client identity.OAuthClient, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clients[client.ClientID] = cachedClient{
		client:    client,
		expiresAt: time.Now().UTC().Add(ttl),
	}
}

func (m *MemoryCache) InvalidateClient(_ context.Context, clientID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, clientID)
}

func (m *MemoryCache) MarkJTIRevoked(_ context.Context, jti string, ttl time.Duration) {
	if jti == "" || ttl <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokedJTIs[jti] = time.Now().UTC().Add(ttl)
}

func (m *MemoryCache) IsJTIRevoked(_ context.Context, jti string) bool {
	if jti == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.revokedJTIs[jti]
	if !ok {
		return false
	}
	if !exp.After(time.Now().UTC()) {
		delete(m.revokedJTIs, jti)
		return false
	}
	return true
}

func (m *MemoryCache) ConsumeDPoPJTI(_ context.Context, jti string, ttl time.Duration) bool {
	if jti == "" {
		return false
	}
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	if exp, ok := m.dpopJTIs[jti]; ok && exp.After(now) {
		return false
	}
	if len(m.dpopJTIs) > 10000 {
		for k, exp := range m.dpopJTIs {
			if !exp.After(now) {
				delete(m.dpopJTIs, k)
			}
		}
	}
	m.dpopJTIs[jti] = now.Add(ttl)
	return true
}

func (m *MemoryCache) MarkSessionRevoked(_ context.Context, sessionID string, ttl time.Duration) {
	if sessionID == "" {
		return
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.activeSess, sessionID)
	m.revokedSess[sessionID] = time.Now().UTC().Add(ttl)
}

func (m *MemoryCache) IsSessionRevoked(_ context.Context, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.revokedSess[sessionID]
	if !ok {
		return false
	}
	if !exp.After(time.Now().UTC()) {
		delete(m.revokedSess, sessionID)
		return false
	}
	return true
}

func (m *MemoryCache) CacheSessionActive(_ context.Context, sessionID string, ttl time.Duration) {
	if sessionID == "" {
		return
	}
	if ttl <= 0 || ttl > sessionActiveCacheTTL {
		ttl = sessionActiveCacheTTL
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activeSess[sessionID] = time.Now().UTC().Add(ttl)
}

func (m *MemoryCache) IsSessionKnownActive(_ context.Context, sessionID string) bool {
	if sessionID == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.activeSess[sessionID]
	if !ok {
		return false
	}
	if !exp.After(time.Now().UTC()) {
		delete(m.activeSess, sessionID)
		return false
	}
	return true
}

func (m *MemoryCache) SetUserRevokedAfter(_ context.Context, userID string, revokedAt time.Time, ttl time.Duration) {
	if userID == "" {
		return
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.userRevAfter[userID] = revokedAfterEntry{
		revokedAt: revokedAt.UTC(),
		expiresAt: time.Now().UTC().Add(ttl),
	}
}

func (m *MemoryCache) GetUserRevokedAfter(_ context.Context, userID string) (time.Time, bool) {
	if userID == "" {
		return time.Time{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.userRevAfter[userID]
	if !ok {
		return time.Time{}, false
	}
	if !e.expiresAt.After(time.Now().UTC()) {
		delete(m.userRevAfter, userID)
		return time.Time{}, false
	}
	return e.revokedAt, true
}

func (m *MemoryCache) SetClientRevokedAfter(_ context.Context, clientID string, revokedAt time.Time, ttl time.Duration) {
	if clientID == "" {
		return
	}
	if ttl <= 0 {
		ttl = time.Hour
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clientRevAfter[clientID] = revokedAfterEntry{
		revokedAt: revokedAt.UTC(),
		expiresAt: time.Now().UTC().Add(ttl),
	}
}

func (m *MemoryCache) GetClientRevokedAfter(_ context.Context, clientID string) (time.Time, bool) {
	if clientID == "" {
		return time.Time{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.clientRevAfter[clientID]
	if !ok {
		return time.Time{}, false
	}
	if !e.expiresAt.After(time.Now().UTC()) {
		delete(m.clientRevAfter, clientID)
		return time.Time{}, false
	}
	return e.revokedAt, true
}

func (m *MemoryCache) PutChallenge(_ context.Context, ch identity.AuthChallenge, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges[challengeCacheKey(ch.ChallengeType, ch.TokenHash)] = ch
	return nil
}

func (m *MemoryCache) GetChallenge(_ context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := challengeCacheKey(chType, tokenHash)
	ch, ok := m.challenges[k]
	if !ok {
		return identity.AuthChallenge{}, false, nil
	}
	if !ch.ExpiresAt.After(time.Now().UTC()) {
		delete(m.challenges, k)
		return identity.AuthChallenge{}, false, nil
	}
	return ch, true, nil
}

func (m *MemoryCache) IncrementChallengeAttempts(_ context.Context, chType identity.ChallengeType, tokenHash string, maxAttempts int, _ time.Duration) (int, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := challengeCacheKey(chType, tokenHash)
	ch, ok := m.challenges[k]
	if !ok {
		return 0, true, nil
	}
	ch.Attempts++
	if maxAttempts > 0 && ch.Attempts >= maxAttempts {
		delete(m.challenges, k)
		return ch.Attempts, true, nil
	}
	m.challenges[k] = ch
	return ch.Attempts, false, nil
}

func (m *MemoryCache) ConsumeChallenge(_ context.Context, chType identity.ChallengeType, tokenHash string) (identity.AuthChallenge, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := challengeCacheKey(chType, tokenHash)
	ch, ok := m.challenges[k]
	if !ok {
		return identity.AuthChallenge{}, false, nil
	}
	delete(m.challenges, k)
	if !ch.ExpiresAt.After(time.Now().UTC()) {
		return identity.AuthChallenge{}, false, nil
	}
	return ch, true, nil
}

func progressiveDuration(base time.Duration, strikes int) time.Duration {
	if strikes <= 1 {
		return base
	}
	shift := strikes - 1
	if shift > 6 {
		shift = 6
	}
	d := base << shift
	if d > maxProgressiveLockout {
		return maxProgressiveLockout
	}
	return d
}
