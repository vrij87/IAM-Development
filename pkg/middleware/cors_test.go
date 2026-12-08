package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWithCORS_StrictAllowlistAndPreflight(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := WithCORS([]string{"https://app.example.com", "*"}, false, okHandler)

	// 1. Allowed preflight succeeds with 204 and exact origin (never '*')
	req := httptest.NewRequest(http.MethodOptions, "/v1/auth/login", nil)
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "Authorization, DPoP, Content-Type")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight expected 204, got %d", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("expected exact Access-Control-Allow-Origin, got %q", got)
	}
	if rec.Header().Get("Access-Control-Allow-Methods") != "GET, POST, PATCH, DELETE, OPTIONS" {
		t.Fatalf("unexpected allow methods: %q", rec.Header().Get("Access-Control-Allow-Methods"))
	}
	if rec.Header().Get("Access-Control-Allow-Headers") != "Authorization, DPoP, Content-Type" {
		t.Fatalf("unexpected allow headers: %q", rec.Header().Get("Access-Control-Allow-Headers"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("expected Access-Control-Allow-Credentials unset when allowCredentials=false")
	}

	// 2. Wildcard in config was ignored (literal '*' origin must be denied)
	reqWild := httptest.NewRequest(http.MethodOptions, "/v1/auth/login", nil)
	reqWild.Header.Set("Origin", "*")
	reqWild.Header.Set("Access-Control-Request-Method", "POST")
	recWild := httptest.NewRecorder()
	h.ServeHTTP(recWild, reqWild)
	if recWild.Code != http.StatusForbidden || recWild.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("wildcard origin must be denied with no allow header, got status=%d acao=%q", recWild.Code, recWild.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Disallowed origin on preflight -> 403 and no Access-Control-Allow-Origin
	reqEvil := httptest.NewRequest(http.MethodOptions, "/v1/oauth/token", nil)
	reqEvil.Header.Set("Origin", "https://evil.example.com")
	reqEvil.Header.Set("Access-Control-Request-Method", "POST")
	recEvil := httptest.NewRecorder()
	h.ServeHTTP(recEvil, reqEvil)
	if recEvil.Code != http.StatusForbidden || recEvil.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("evil preflight expected 403 without ACAO, got %d (%q)", recEvil.Code, recEvil.Header().Get("Access-Control-Allow-Origin"))
	}

	// 4. Disallowed method (PUT / TRACE) on preflight -> 405
	reqMethod := httptest.NewRequest(http.MethodOptions, "/v1/auth/login", nil)
	reqMethod.Header.Set("Origin", "https://app.example.com")
	reqMethod.Header.Set("Access-Control-Request-Method", "PUT")
	recMethod := httptest.NewRecorder()
	h.ServeHTTP(recMethod, reqMethod)
	if recMethod.Code != http.StatusMethodNotAllowed || recMethod.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed method PUT expected 405 without ACAO, got %d", recMethod.Code)
	}

	// 5. Disallowed request header (X-Admin-Secret) -> 403 without ACAO
	reqHdr := httptest.NewRequest(http.MethodOptions, "/v1/auth/login", nil)
	reqHdr.Header.Set("Origin", "https://app.example.com")
	reqHdr.Header.Set("Access-Control-Request-Method", "POST")
	reqHdr.Header.Set("Access-Control-Request-Headers", "Authorization, X-Admin-Secret")
	recHdr := httptest.NewRecorder()
	h.ServeHTTP(recHdr, reqHdr)
	if recHdr.Code != http.StatusForbidden || recHdr.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed header X-Admin-Secret expected 403 without ACAO, got %d", recHdr.Code)
	}
}
