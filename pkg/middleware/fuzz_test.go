package middleware

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func FuzzResolveClientIP(f *testing.F) {
	resolver, err := NewTrustedProxyResolver([]string{"10.0.0.0/8", "192.168.0.0/16", "fc00::/7"})
	if err != nil {
		f.Fatalf("NewTrustedProxyResolver: %v", err)
	}

	f.Add("10.1.2.3:443", "203.0.113.9, 10.1.2.4", "")
	f.Add("198.51.100.77:12345", "1.1.1.1, 10.0.0.1", "8.8.8.8")
	f.Add("[fc00::1]:8080", "2001:db8::1, fc00::2", "")
	f.Add("10.0.0.1:80", ",,,", "not-an-ip")
	f.Add("invalid-remote", "1.2.3.4", "")

	f.Fuzz(func(t *testing.T, remoteAddr, xff1, xff2 string) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = remoteAddr
		if xff1 != "" {
			req.Header.Add("X-Forwarded-For", xff1)
		}
		if xff2 != "" {
			req.Header.Add("X-Forwarded-For", xff2)
		}

		ip, err := resolver.ResolveClientIP(req)
		peer, peerErr := parsePeerAddr(remoteAddr)
		if peerErr != nil {
			if err == nil {
				t.Fatalf("expected error for invalid remoteAddr %q, got ip=%q", remoteAddr, ip)
			}
			return
		}
		if err != nil {
			return
		}
		if _, parseErr := netip.ParseAddr(ip); parseErr != nil {
			t.Fatalf("ResolveClientIP returned unparseable IP %q: %v", ip, parseErr)
		}
		// Untrusted immediate peers must never have their IP overridden by X-Forwarded-For.
		if !resolver.IsTrusted(peer) && ip != peer.String() {
			t.Fatalf("untrusted peer %s spoofed via XFF to %s", peer.String(), ip)
		}
	})
}
