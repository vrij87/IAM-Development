package middleware

import (
	"net/http"
	"strings"
)

const (
	corsAllowedMethodsValue = "GET, POST, PATCH, DELETE, OPTIONS"
	corsAllowedHeadersValue = "Authorization, DPoP, Content-Type"
)

var corsAllowedMethodsSet = map[string]bool{
	http.MethodGet:     true,
	http.MethodPost:    true,
	http.MethodPatch:   true,
	http.MethodDelete:  true,
	http.MethodOptions: true,
}

var corsAllowedHeadersSet = map[string]bool{
	"authorization": true,
	"dpop":          true,
	"content-type":  true,
}

// WithCORS enforces a strict explicit-origin CORS allowlist (never '*'),
// restricting methods to GET, POST, PATCH, DELETE, OPTIONS and headers to Authorization, DPoP, Content-Type.
// Mount ONLY on the public listener — never on the admin listener.
func WithCORS(allowedOrigins []string, allowCredentials bool, next http.Handler) http.Handler {
	allowMap := make(map[string]string, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		norm := normalizeOrigin(raw)
		if norm == "" || strings.Contains(norm, "*") {
			continue
		}
		allowMap[norm] = rawOriginPreserveCaseSchemeHost(raw)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		w.Header().Add("Vary", "Access-Control-Request-Method")
		w.Header().Add("Vary", "Access-Control-Request-Headers")

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}

		normOrigin := normalizeOrigin(origin)
		if _, ok := allowMap[normOrigin]; !ok {
			if r.Method == http.MethodOptions {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"cors_origin_denied","message":"origin not in cors allowlist"}`))
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if r.Method == http.MethodOptions {
			if reqMethod := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method"))); reqMethod != "" {
				if !corsAllowedMethodsSet[reqMethod] {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
			}
			if !areRequestedHeadersAllowed(r.Header.Get("Access-Control-Request-Headers")) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"cors_header_denied","message":"requested header not allowed"}`))
				return
			}
		}

		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", corsAllowedMethodsValue)
		w.Header().Set("Access-Control-Allow-Headers", corsAllowedHeadersValue)
		w.Header().Set("Access-Control-Max-Age", "600")
		if allowCredentials {
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func normalizeOrigin(raw string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), "/"))
}

func rawOriginPreserveCaseSchemeHost(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func areRequestedHeadersAllowed(headerVal string) bool {
	if strings.TrimSpace(headerVal) == "" {
		return true
	}
	for _, part := range strings.Split(headerVal, ",") {
		name := strings.ToLower(strings.TrimSpace(part))
		if name == "" {
			continue
		}
		if !corsAllowedHeadersSet[name] {
			return false
		}
	}
	return true
}
