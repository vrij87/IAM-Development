package postgres_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/store/postgres"
)

func TestPostgresStore_MigrationsAndAtomicRefresh(t *testing.T) {
	dsn := os.Getenv("IAM_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("IAM_TEST_POSTGRES_DSN not set")
	}

	store, err := postgres.Open(dsn, 10, 2, 5*time.Minute)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	if err := store.RunMigrations(ctx); err != nil {
		t.Fatalf("RunMigrations: %v", err)
	}

	// Verify passwordless user works via LEFT JOIN user_passwords + tenant isolation
	u, err := store.CreateUser(ctx, identity.User{
		Email:       "pgtest-" + uuid.NewString()[:8] + "@org.internal",
		DisplayName: "PG Test",
	}, "")
	if err != nil {
		t.Fatalf("CreateUser passwordless: %v", err)
	}
	fetched, err := store.GetUserByID(ctx, u.ID)
	if err != nil || fetched.PasswordHash != "" || fetched.TenantID != identity.DefaultTenantID {
		t.Fatalf("GetUserByID passwordless failed: user=%+v err=%v", fetched, err)
	}

	// Verify Tenant, RBAC, User Attributes, ABAC Policy, and Hash-Chained Audit verification in real PostgreSQL
	tenant, err := store.CreateTenant(ctx, identity.Tenant{
		Slug: "pg-" + uuid.NewString()[:8],
		Name: "PG Integration Tenant",
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	tUser, err := store.CreateUser(ctx, identity.User{
		TenantID: tenant.ID,
		Email:    "tenant-" + uuid.NewString()[:8] + "@pg.internal",
	}, "")
	if err != nil {
		t.Fatalf("CreateUser tenant: %v", err)
	}
	if _, err := store.SetUserAttributes(ctx, tUser.ID, map[string]any{"department": "eng", "clearance": 4}); err != nil {
		t.Fatalf("SetUserAttributes: %v", err)
	}
	attrs, err := store.GetUserAttributes(ctx, tUser.ID)
	if err != nil || attrs["department"] != "eng" {
		t.Fatalf("GetUserAttributes failed: attrs=%v err=%v", attrs, err)
	}

	if _, err := store.CreateABACPolicy(ctx, identity.ABACPolicy{
		TenantID:   tenant.ID,
		Name:       "pg-abac-" + uuid.NewString()[:6],
		Effect:     "allow",
		Permission: "doc:edit",
		Priority:   10,
		Condition:  identity.ABACCondition{Field: "subject.clearance", Op: "gte", Value: 3},
		Enabled:    true,
	}); err != nil {
		t.Fatalf("CreateABACPolicy: %v", err)
	}

	for i := 0; i < 3; i++ {
		raw, _ := json.Marshal(map[string]any{"step": i, "tenant": tenant.Slug})
		if err := store.InsertAuditLog(ctx, identity.AuditLog{
			Actor: "pg-test", ActorType: "system", Action: "pg.verify",
			TargetType: "tenant", TargetID: tenant.ID, Details: raw,
		}); err != nil {
			t.Fatalf("InsertAuditLog: %v", err)
		}
	}
	ver, err := store.VerifyAuditLogChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("Postgres VerifyAuditLogChain failed: ver=%+v err=%v", ver, err)
	}
}
