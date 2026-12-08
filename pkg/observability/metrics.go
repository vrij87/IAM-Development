package observability

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// SecurityMetrics records security-critical counters exposed solely on the authenticated admin listener.
type SecurityMetrics struct {
	mu           sync.Mutex
	httpRequests map[string]*atomic.Uint64
	authLogins   map[string]*atomic.Uint64
	tokenRefresh map[string]*atomic.Uint64
	adminDenials map[string]*atomic.Uint64
	auditVerify  map[string]*atomic.Uint64
}

// NewSecurityMetrics initializes an empty security telemetry registry.
func NewSecurityMetrics() *SecurityMetrics {
	return &SecurityMetrics{
		httpRequests: make(map[string]*atomic.Uint64),
		authLogins:   make(map[string]*atomic.Uint64),
		tokenRefresh: make(map[string]*atomic.Uint64),
		adminDenials: make(map[string]*atomic.Uint64),
		auditVerify:  make(map[string]*atomic.Uint64),
	}
}

func (m *SecurityMetrics) inc(bucket map[string]*atomic.Uint64, key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	ctr, ok := bucket[key]
	if !ok {
		ctr = &atomic.Uint64{}
		bucket[key] = ctr
	}
	m.mu.Unlock()
	ctr.Add(1)
}

func (m *SecurityMetrics) RecordHTTPRequest(plane string, statusCode int) {
	class := fmt.Sprintf("%dxx", statusCode/100)
	m.inc(m.httpRequests, plane+"|"+class)
}

func (m *SecurityMetrics) RecordAuthLogin(outcome string) {
	if outcome == "" {
		outcome = "unknown"
	}
	m.inc(m.authLogins, sanitizeLabel(outcome))
}

func (m *SecurityMetrics) RecordTokenRefresh(outcome string) {
	if outcome == "" {
		outcome = "unknown"
	}
	m.inc(m.tokenRefresh, sanitizeLabel(outcome))
}

func (m *SecurityMetrics) RecordAdminAccessDenied(reason string) {
	if reason == "" {
		reason = "denied"
	}
	m.inc(m.adminDenials, sanitizeLabel(reason))
}

func (m *SecurityMetrics) RecordAuditVerify(valid bool) {
	if valid {
		m.inc(m.auditVerify, "valid")
		return
	}
	m.inc(m.auditVerify, "tampered")
}

// RenderPrometheus formats all security counters in Prometheus text exposition format (0.0.4).
func (m *SecurityMetrics) RenderPrometheus() string {
	var b strings.Builder
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	writeCounter := func(name, help string, bucket map[string]*atomic.Uint64, formatLabels func(key string) string) {
		fmt.Fprintf(&b, "# HELP %s %s\n", name, help)
		fmt.Fprintf(&b, "# TYPE %s counter\n", name)
		keys := make([]string, 0, len(bucket))
		for k := range bucket {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "%s{%s} %d\n", name, formatLabels(k), bucket[k].Load())
		}
	}

	writeCounter("iam_http_requests_total", "Total HTTP requests processed by listener plane and status class.", m.httpRequests, func(k string) string {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 {
			return fmt.Sprintf(`plane="%s",status_class="unknown"`, k)
		}
		return fmt.Sprintf(`plane="%s",status_class="%s"`, parts[0], parts[1])
	})
	writeCounter("iam_auth_login_total", "Total authentication login attempts by outcome.", m.authLogins, func(k string) string {
		return fmt.Sprintf(`outcome="%s"`, k)
	})
	writeCounter("iam_token_refresh_total", "Total refresh token exchanges by outcome.", m.tokenRefresh, func(k string) string {
		return fmt.Sprintf(`outcome="%s"`, k)
	})
	writeCounter("iam_admin_access_denied_total", "Total rejected admin API access attempts by reason.", m.adminDenials, func(k string) string {
		return fmt.Sprintf(`reason="%s"`, k)
	})
	writeCounter("iam_audit_verify_total", "Total hash-chain audit verification runs by outcome.", m.auditVerify, func(k string) string {
		return fmt.Sprintf(`outcome="%s"`, k)
	})

	return b.String()
}

func sanitizeLabel(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, `"`, "")
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\\", "")
	return s
}
