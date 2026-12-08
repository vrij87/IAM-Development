package middleware

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTrustedProxyResolver_RightToLeftXFF(t *testing.T) {
	resolver, err := NewTrustedProxyResolver([]string{"10.0.0.0/8", "172.16.0.10"})
	if err != nil {
		t.Fatalf("NewTrustedProxyResolver: %v", err)
	}

	t.Run("untrusted_peer_ignores_xff", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", nil)
		req.RemoteAddr = "198.51.100.42:54321"
		req.Header.Set("X-Forwarded-For", "1.2.3.4")

		ip, err := resolver.ResolveClientIP(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ip != "198.51.100.42" {
			t.Fatalf("expected peer IP 198.51.100.42 (ignoring spoofed XFF), got %s", ip)
		}
	})

	t.Run("trusted_peer_right_to_left_skips_trusted_proxies", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", nil)
		req.RemoteAddr = "10.1.2.3:443"
		// Leftmost 1.1.1.1 is attacker-spoofed before the edge proxy; 203.0.113.9 is the real client;
		// 172.16.0.10 and 10.0.0.5 are trusted proxy hops.
		req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.9, 172.16.0.10, 10.0.0.5")

		ip, err := resolver.ResolveClientIP(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ip != "203.0.113.9" {
			t.Fatalf("expected first untrusted IP from right (203.0.113.9), got %s", ip)
		}
	})

	t.Run("trusted_peer_rejects_malformed_chain", func(t *testing.T) {
		badHeaders := []string{
			"203.0.113.9, invalid-ip, 10.0.0.5",
			"203.0.113.9, ",
			"203.0.113.9:8080",
			"",
		}
		for _, hdr := range badHeaders {
			req := httptest.NewRequest(http.MethodPost, "/v1/auth/login", nil)
			req.RemoteAddr = "10.1.2.3:443"
			req.Header.Set("X-Forwarded-For", hdr)

			if _, err := resolver.ResolveClientIP(req); !errors.Is(err, ErrInvalidForwardedFor) {
				t.Fatalf("expected ErrInvalidForwardedFor for %q, got %v", hdr, err)
			}

			rec := httptest.NewRecorder()
			WithClientIP(resolver, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 Bad Request for malformed XFF %q, got %d", hdr, rec.Code)
			}
		}
	})
}

func TestWithSecurityHeaders_TLSAndCSP(t *testing.T) {
	recNoTLS := httptest.NewRecorder()
	WithSecurityHeaders(false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recNoTLS, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recNoTLS.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("expected CSP header")
	}
	if recNoTLS.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("expected no HSTS header when TLS is disabled")
	}

	recTLS := httptest.NewRecorder()
	WithSecurityHeaders(true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(recTLS, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recTLS.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("expected HSTS header when TLS is enabled")
	}
}

func TestAdminAudienceAndDisabledBootstrapSecret(t *testing.T) {
	if hasAdminAudience(nil) || hasAdminAudience([]string{}) {
		t.Fatal("empty audience must not be authorized for admin plane")
	}
	if hasAdminAudience([]string{"crm-api", "billing"}) {
		t.Fatal("non-admin audience must not be authorized")
	}
	if !hasAdminAudience([]string{"crm-api", "iam-admin"}) || !hasAdminAudience([]string{"iam"}) {
		t.Fatal("expected iam-admin and iam audiences to be authorized")
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/admin/users", nil)
	req.Header.Set("X-Admin-Secret", "any-secret")
	rec := httptest.NewRecorder()
	RequireAdminAuth("", nil, 0, 0, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when bootstrap secret is disabled/empty, got %d", rec.Code)
	}
}
