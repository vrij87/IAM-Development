package httpapi_test

import (
	"net/http"
	"testing"

	"github.com/org/identity-service/internal/config"
	"github.com/org/identity-service/internal/httpapi"
)

func TestPublicListenerCORS_AndAdminListenerIsolation(t *testing.T) {
	h := newTestHarnessWithOptions(t, config.RegistrationAdminOnly, nil, func(opts *httpapi.ServerOptions) {
		opts.CORSAllowedOrigins = []string{"https://app.example.com"}
	})

	// 1. Public listener responds to allowed SPA preflight with Authorization + DPoP + Content-Type
	pre := h.doPublic(t, http.MethodOptions, "/v1/oauth/token", nil, map[string]string{
		"Origin":                         "https://app.example.com",
		"Access-Control-Request-Method":  "POST",
		"Access-Control-Request-Headers": "Authorization, DPoP, Content-Type",
	})
	if pre.Code != http.StatusNoContent {
		t.Fatalf("public preflight expected 204, got %d: %s", pre.Code, pre.Body.String())
	}
	if pre.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("expected exact origin reflection on public listener, got %q", pre.Header().Get("Access-Control-Allow-Origin"))
	}

	// 2. Public listener sets Access-Control-Allow-Origin on actual cross-origin GET
	disc := h.doPublic(t, http.MethodGet, "/.well-known/openid-configuration", nil, map[string]string{
		"Origin": "https://app.example.com",
	})
	if disc.Code != http.StatusOK || disc.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("public cross-origin GET failed: status=%d acao=%q", disc.Code, disc.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Public listener denies disallowed origin preflight with 403 and emits no allow headers
	badPre := h.doPublic(t, http.MethodOptions, "/v1/oauth/token", nil, map[string]string{
		"Origin":                        "https://attacker.example",
		"Access-Control-Request-Method": "POST",
	})
	if badPre.Code != http.StatusForbidden || badPre.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed origin expected 403 with no ACAO, got %d (%q)", badPre.Code, badPre.Header().Get("Access-Control-Allow-Origin"))
	}

	// 4. Admin listener MUST NEVER emit CORS headers even for an origin listed in public CORS allowlist
	admOpts := h.doAdmin(t, http.MethodOptions, "/v1/admin/users", nil, map[string]string{
		"Origin":                         "https://app.example.com",
		"Access-Control-Request-Method":  "GET",
		"Access-Control-Request-Headers": "Authorization",
	})
	if admOpts.Header().Get("Access-Control-Allow-Origin") != "" || admOpts.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Fatalf("admin listener MUST NOT emit CORS headers, got ACAO=%q ACAM=%q",
			admOpts.Header().Get("Access-Control-Allow-Origin"), admOpts.Header().Get("Access-Control-Allow-Methods"))
	}
	admGet := h.doAdmin(t, http.MethodGet, "/v1/admin/users", nil, map[string]string{
		"X-Admin-Secret": testAdminSecret,
		"Origin":         "https://app.example.com",
	})
	if admGet.Code != http.StatusOK || admGet.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("admin GET must succeed without ACAO header, got %d acao=%q", admGet.Code, admGet.Header().Get("Access-Control-Allow-Origin"))
	}
}
