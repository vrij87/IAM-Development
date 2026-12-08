package cache_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/cache"
)

func TestRedisStore_MultiInstanceRevocationAndRateLimits(t *testing.T) {
	addr := os.Getenv("IAM_TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("IAM_TEST_REDIS_ADDR not set")
	}
	pass := os.Getenv("IAM_TEST_REDIS_PASSWORD")

	nodeA, err := cache.NewRedisStore(addr, pass, 0)
	if err != nil {
		t.Fatalf("NewRedisStore nodeA: %v", err)
	}
	defer nodeA.Close()

	nodeB, err := cache.NewRedisStore(addr, pass, 0)
	if err != nil {
		t.Fatalf("NewRedisStore nodeB: %v", err)
	}
	defer nodeB.Close()

	ctx := context.Background()
	jti := "jti-" + uuid.NewString()
	nodeA.MarkJTIRevoked(ctx, jti, time.Minute)
	if !nodeB.IsJTIRevoked(ctx, jti) {
		t.Fatal("expected JTI revocation written on nodeA to be visible on nodeB")
	}

	uid := "user-" + uuid.NewString()
	cutoff := time.Now().UTC().Truncate(time.Second)
	nodeA.SetUserRevokedAfter(ctx, uid, cutoff, time.Minute)
	if got, ok := nodeB.GetUserRevokedAfter(ctx, uid); !ok || got.Unix() != cutoff.Unix() {
		t.Fatalf("expected user revocation cutoff %v on nodeB, got %v (ok=%v)", cutoff, got, ok)
	}

	rlKey := "rl-test-" + uuid.NewString()
	allowed1, _, err := nodeA.Allow(ctx, rlKey, 2, time.Minute)
	allowed2, _, _ := nodeB.Allow(ctx, rlKey, 2, time.Minute)
	allowed3, _, _ := nodeA.Allow(ctx, rlKey, 2, time.Minute)
	if err != nil || !allowed1 || !allowed2 || allowed3 {
		t.Fatalf("expected distributed 2-attempt limit across nodes, got %v %v %v err=%v", allowed1, allowed2, allowed3, err)
	}
}
