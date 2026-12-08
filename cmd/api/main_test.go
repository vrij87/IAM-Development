package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/org/identity-service/internal/config"
)

func TestBuildTLSConfig_TLS13AndMTLS(t *testing.T) {
	cfg, err := buildTLSConfig(config.TLSConfig{Enabled: false})
	if err != nil {
		t.Fatalf("disabled TLS returned err: %v", err)
	}
	if cfg != nil {
		t.Fatalf("expected nil tls.Config when disabled, got %+v", cfg)
	}

	tlsOnly, err := buildTLSConfig(config.TLSConfig{Enabled: true, CertFile: "srv.crt", KeyFile: "srv.key"})
	if err != nil {
		t.Fatalf("enabled TLS without CA returned err: %v", err)
	}
	if tlsOnly == nil || tlsOnly.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected MinVersion TLS 1.3 even without mTLS CA, got %+v", tlsOnly)
	}
	if tlsOnly.ClientAuth != tls.NoClientCert {
		t.Fatalf("expected NoClientCert when ClientCAFile is empty, got %v", tlsOnly.ClientAuth)
	}

	// Generate temporary self-signed CA cert to test mTLS ClientCAFile loading
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-admin-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write temp CA: %v", err)
	}

	mtlsCfg, err := buildTLSConfig(config.TLSConfig{Enabled: true, ClientCAFile: caPath})
	if err != nil {
		t.Fatalf("mTLS buildTLSConfig failed: %v", err)
	}
	if mtlsCfg.MinVersion != tls.VersionTLS13 || mtlsCfg.ClientAuth != tls.RequireAndVerifyClientCert || mtlsCfg.ClientCAs == nil {
		t.Fatalf("unexpected mTLS config: %+v", mtlsCfg)
	}
}
