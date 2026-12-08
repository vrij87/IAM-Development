package httpapi_test

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/identity"
	"github.com/org/identity-service/internal/store/memory"
)

func TestPriority3_AuditTamperingMissingRowsAndExternalAnchor(t *testing.T) {
	memStore := memory.NewStore()
	h := newTestHarness(t, config.RegistrationAdminOnly, memStore)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	// Generate several chained audit records
	for i := 0; i < 4; i++ {
		name := "perm:audit:" + string(rune('a'+i))
		res := h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": name}, bootstrap)
		if res.Code != http.StatusCreated {
			t.Fatalf("create permission %s failed: %d", name, res.Code)
		}
	}

	// 1. Clean chain passes verification & produces cryptographically signed external anchor + outbox event
	verClean := h.doAdmin(t, "GET", "/v1/admin/audit-logs/verify", nil, bootstrap)
	if verClean.Code != http.StatusOK || decodeMap(t, verClean)["valid"] != true {
		t.Fatalf("expected valid chain, got %d: %s", verClean.Code, verClean.Body.String())
	}

	anchRes := h.doAdmin(t, "POST", "/v1/admin/audit-logs/anchor", nil, bootstrap)
	if anchRes.Code != http.StatusCreated {
		t.Fatalf("anchor expected 201, got %d: %s", anchRes.Code, anchRes.Body.String())
	}
	anchMap := decodeMap(t, anchRes)
	sig, _ := anchMap["signature"].(string)
	kid, _ := anchMap["kid"].(string)
	if sig == "" || kid == "" {
		t.Fatalf("expected signed JWS anchor with kid, got %v", anchMap)
	}

	// Verify JWS anchor externally using /.well-known/jwks.json
	jwksRes := h.doPublic(t, "GET", "/.well-known/jwks.json", nil, nil)
	var jwkSet jose.JSONWebKeySet
	if err := json.Unmarshal(jwksRes.Body.Bytes(), &jwkSet); err != nil {
		t.Fatalf("unmarshal JWKS: %v", err)
	}
	jwsObj, err := jose.ParseSigned(sig, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	if err != nil {
		t.Fatalf("ParseSigned anchor: %v", err)
	}
	matchedKeys := jwkSet.Key(kid)
	if len(matchedKeys) == 0 {
		t.Fatalf("JWKS missing signing kid %s", kid)
	}
	verifiedBytes, err := jwsObj.Verify(matchedKeys[0].Key)
	if err != nil {
		t.Fatalf("external JWKS verification of audit anchor failed: %v", err)
	}
	var verifiedAnchor identity.AuditAnchor
	if err := json.Unmarshal(verifiedBytes, &verifiedAnchor); err != nil || verifiedAnchor.HeadEntryHash != anchMap["head_entry_hash"] {
		t.Fatalf("unexpected verified anchor payload: %s err=%v", string(verifiedBytes), err)
	}

	// Outbox must hold audit.anchor.v1 event for Kafka/Redpanda delivery
	outboxBatch, err := memStore.FetchAndLockOutboxBatch(t.Context(), 50, 10)
	if err != nil {
		t.Fatalf("FetchAndLockOutboxBatch: %v", err)
	}
	foundAnchorOutbox := false
	for _, ev := range outboxBatch {
		if ev.EventType == "audit.anchor.v1" && ev.AggregateID == verifiedAnchor.AnchorID {
			foundAnchorOutbox = true
		}
	}
	if !foundAnchorOutbox {
		t.Fatal("expected audit.anchor.v1 outbox event for external sink")
	}

	// 2. Simulate row tampering on entry #1 -> detects entry_hash mismatch
	memStoreTamper := memory.NewStore()
	hTamper := newTestHarness(t, config.RegistrationAdminOnly, memStoreTamper)
	hTamper.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "p:one"}, bootstrap)
	hTamper.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "p:two"}, bootstrap)
	hTamper.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "p:three"}, bootstrap)

	if !memStoreTamper.TamperAuditLogReplaceDetails(1, []byte(`{"name":"tampered"}`)) {
		t.Fatal("failed to inject tamper")
	}
	verTampered := hTamper.doAdmin(t, "GET", "/v1/admin/audit-logs/verify", nil, bootstrap)
	tamperMap := decodeMap(t, verTampered)
	if tamperMap["valid"] != false || tamperMap["reason"] != "entry_hash mismatch" || tamperMap["broken_index"].(float64) != 1 {
		t.Fatalf("expected entry_hash mismatch at index 1, got %v", tamperMap)
	}
	if ancFail := hTamper.doAdmin(t, "POST", "/v1/admin/audit-logs/anchor", nil, bootstrap); ancFail.Code != http.StatusBadRequest {
		t.Fatalf("anchoring a tampered chain must fail closed (400), got %d", ancFail.Code)
	}

	// 3. Simulate missing row (deletion) -> detects prev_hash mismatch
	memStoreDel := memory.NewStore()
	hDel := newTestHarness(t, config.RegistrationAdminOnly, memStoreDel)
	hDel.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "p:a"}, bootstrap)
	hDel.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "p:b"}, bootstrap)
	hDel.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": "p:c"}, bootstrap)
	if !memStoreDel.TamperAuditLogDeleteIndex(1) {
		t.Fatal("failed to delete middle audit row")
	}
	verMissing := hDel.doAdmin(t, "GET", "/v1/admin/audit-logs/verify", nil, bootstrap)
	missingMap := decodeMap(t, verMissing)
	if missingMap["valid"] != false || missingMap["reason"] != "prev_hash mismatch" {
		t.Fatalf("expected prev_hash mismatch after missing row deletion, got %v", missingMap)
	}
}

func TestPriority3_ConcurrentAuditWritesMaintainHashChain(t *testing.T) {
	h := newTestHarness(t, config.RegistrationAdminOnly, nil)
	bootstrap := map[string]string{"X-Admin-Secret": testAdminSecret}

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := "perm:conc:" + string(rune('a'+(idx%26))) + ":" + string(rune('0'+(idx%10)))
			_ = h.doAdmin(t, "POST", "/v1/admin/permissions", map[string]any{"name": name}, bootstrap)
		}(i)
	}
	wg.Wait()

	verRes := h.doAdmin(t, "GET", "/v1/admin/audit-logs/verify", nil, bootstrap)
	verMap := decodeMap(t, verRes)
	if verMap["valid"] != true || int(verMap["checked_rows"].(float64)) < 20 {
		t.Fatalf("expected valid concurrent audit chain with >=20 rows, got %v", verMap)
	}
}
