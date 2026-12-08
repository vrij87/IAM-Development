package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/org/identity-service/internal/iamctl"
)

func TestCLI_ValidateInitAndVersion(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"version"}, &out, &errBuf, strings.NewReader("")); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out.String(), "iamctl ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	tmpDir := t.TempDir()
	manifestPath := filepath.Join(tmpDir, "app.yaml")

	out.Reset()
	if err := run([]string{"init", "-out", manifestPath}, &out, &errBuf, strings.NewReader("")); err != nil {
		t.Fatalf("init -out failed: %v", err)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("expected starter manifest file at %s: %v", manifestPath, err)
	}

	out.Reset()
	if err := run([]string{"validate", "-f", manifestPath}, &out, &errBuf, strings.NewReader("")); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if !strings.Contains(out.String(), "valid AppManifest") {
		t.Fatalf("unexpected validate output: %q", out.String())
	}

	// apply without admin credentials must fail cleanly
	err := run([]string{"apply", "-f", manifestPath}, &out, &errBuf, strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "admin authentication required") {
		t.Fatalf("expected missing admin auth error, got: %v", err)
	}

	// Ensure FormatEnvSnippet + json encoding sanity
	snippet := iamctl.FormatEnvSnippet(iamctl.EnvSnippet{
		Issuer:             "http://localhost:8080",
		ClientID:           "spa",
		ClientSecretStatus: "public",
		JWKSURL:            "http://localhost:8080/.well-known/jwks.json",
	}, "")
	if !strings.Contains(snippet, "IAM_CLIENT_ID=spa") || !strings.Contains(snippet, "IAM_JWKS_URL=http://localhost:8080/.well-known/jwks.json") {
		t.Fatalf("unexpected public snippet:\n%s", snippet)
	}
	var raw map[string]any
	b, _ := json.Marshal(iamctl.EnvSnippet{Issuer: "x"})
	_ = json.Unmarshal(b, &raw)
	if raw["IAM_ISSUER"] != "x" {
		t.Fatalf("unexpected json tag encoding: %v", raw)
	}
}
