package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/org/identity-service/internal/iamctl"
)

const version = "1.0.0"

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin); err != nil {
		fmt.Fprintf(os.Stderr, "iamctl: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer, stdin io.Reader) error {
	if len(args) == 0 {
		printUsage(stderr)
		return fmt.Errorf("subcommand is required")
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	switch sub {
	case "apply":
		return runApply(args[1:], stdout, stderr, stdin)
	case "validate":
		return runValidate(args[1:], stdout, stdin)
	case "init":
		return runInit(args[1:], stdout)
	case "version", "-v", "--version":
		_, err := fmt.Fprintf(stdout, "iamctl %s\n", version)
		return err
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		printUsage(stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `iamctl - Declarative App Onboarding & Bootstrap CLI for identity-service

Usage:
  iamctl apply -f <app.yaml> [flags]   Idempotently provision tenant, OAuth client, permissions, roles & users
  iamctl validate -f <app.yaml>        Validate an AppManifest YAML file offline
  iamctl init [-out app.yaml]          Print or write a starter AppManifest template
  iamctl version                       Print CLI version

Environment variables:
  IAM_ADMIN_URL      Admin API base URL (default: http://127.0.0.1:8081)
  IAM_PUBLIC_URL     Public API / OIDC discovery URL (optional; overrides manifest issuer probe)
  IAM_ADMIN_SECRET   Bootstrap X-Admin-Secret header value
  IAM_ADMIN_TOKEN    Bearer JWT with org:admin / iam:* permissions`)
}

func readManifestFile(path string, stdin io.Reader) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("-f / --file manifest path is required")
	}
	if path == "-" {
		return io.ReadAll(io.LimitReader(stdin, 4<<20))
	}
	return os.ReadFile(path)
}

func runValidate(args []string, stdout io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var filePath string
	fs.StringVar(&filePath, "f", "", "path to manifest YAML ('-' for stdin)")
	fs.StringVar(&filePath, "file", "", "path to manifest YAML ('-' for stdin)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := readManifestFile(filePath, stdin)
	if err != nil {
		return err
	}
	m, err := iamctl.ParseManifest(raw)
	if err != nil {
		return err
	}
	clientID := "(none)"
	if m.Client != nil {
		clientID = m.Client.ClientID
	}
	tenantSlug := "default"
	if m.Tenant != nil {
		tenantSlug = m.Tenant.Slug
	}
	_, err = fmt.Fprintf(stdout, "valid AppManifest (tenant=%s, client=%s, permissions=%d, roles=%d)\n",
		tenantSlug, clientID, len(m.Permissions), len(m.Roles))
	return err
}

func runInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outPath string
	var force bool
	fs.StringVar(&outPath, "out", "", "optional file path to write starter app.yaml")
	fs.BoolVar(&force, "force", false, "overwrite existing file if -out is specified")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tmpl := iamctl.StarterManifestYAML()
	if strings.TrimSpace(outPath) == "" {
		_, err := fmt.Fprint(stdout, tmpl)
		return err
	}
	if !force {
		if _, err := os.Stat(outPath); err == nil {
			return fmt.Errorf("file %q already exists (pass -force to overwrite)", outPath)
		}
	}
	if err := os.WriteFile(outPath, []byte(tmpl), 0o600); err != nil {
		return err
	}
	_, err := fmt.Fprintf(stdout, "wrote starter manifest to %s\n", outPath)
	return err
}

func runApply(args []string, stdout, stderr io.Writer, stdin io.Reader) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		filePath     string
		adminURL     string
		publicURL    string
		adminSecret  string
		adminToken   string
		format       string
		envOut       string
		dryRun       bool
		rotateSecret bool
		timeout      time.Duration
		tlsCA        string
		tlsCert      string
		tlsKey       string
		insecureTLS  bool
	)

	fs.StringVar(&filePath, "f", "", "path to manifest YAML ('-' for stdin)")
	fs.StringVar(&filePath, "file", "", "path to manifest YAML ('-' for stdin)")
	fs.StringVar(&adminURL, "admin-url", envOr("IAM_ADMIN_URL", "http://127.0.0.1:8081"), "identity-service admin base URL")
	fs.StringVar(&publicURL, "public-url", os.Getenv("IAM_PUBLIC_URL"), "identity-service public base URL for OIDC discovery")
	fs.StringVar(&adminSecret, "admin-secret", os.Getenv("IAM_ADMIN_SECRET"), "bootstrap X-Admin-Secret value")
	fs.StringVar(&adminToken, "admin-token", os.Getenv("IAM_ADMIN_TOKEN"), "admin Bearer JWT token")
	fs.StringVar(&format, "format", "text", "output format: text | env | json")
	fs.StringVar(&envOut, "env-out", "", "optional path to write ready-to-paste .env snippet")
	fs.BoolVar(&dryRun, "dry-run", false, "preview changes without mutating server state")
	fs.BoolVar(&rotateSecret, "rotate-secret", false, "rotate confidential client secret if client already exists")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "request timeout")
	fs.StringVar(&tlsCA, "tls-ca", os.Getenv("IAM_TLS_CA"), "CA certificate PEM file for admin HTTPS")
	fs.StringVar(&tlsCert, "tls-cert", os.Getenv("IAM_TLS_CERT"), "client mTLS certificate PEM file")
	fs.StringVar(&tlsKey, "tls-key", os.Getenv("IAM_TLS_KEY"), "client mTLS private key PEM file")
	fs.BoolVar(&insecureTLS, "insecure-skip-verify", false, "skip TLS certificate verification (dev only)")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(adminSecret) == "" && strings.TrimSpace(adminToken) == "" {
		return fmt.Errorf("admin authentication required: pass --admin-secret / IAM_ADMIN_SECRET or --admin-token / IAM_ADMIN_TOKEN")
	}

	raw, err := readManifestFile(filePath, stdin)
	if err != nil {
		return err
	}
	manifest, err := iamctl.ParseManifest(raw)
	if err != nil {
		return err
	}

	api, err := iamctl.NewHTTPAdminClient(iamctl.ClientConfig{
		AdminURL:           adminURL,
		PublicURL:          publicURL,
		AdminSecret:        adminSecret,
		AdminToken:         adminToken,
		TLSCACertFile:      tlsCA,
		TLSCertFile:        tlsCert,
		TLSKeyFile:         tlsKey,
		InsecureSkipVerify: insecureTLS,
	})
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	res, err := iamctl.Apply(ctx, api, manifest, iamctl.ApplyOptions{
		PublicURL:    publicURL,
		DryRun:       dryRun,
		RotateSecret: rotateSecret,
	})
	if err != nil {
		return err
	}

	if strings.TrimSpace(envOut) != "" && !dryRun {
		if err := iamctl.WriteEnvFile(envOut, res.Env); err != nil {
			return fmt.Errorf("write env file %q: %w", envOut, err)
		}
		fmt.Fprintf(stderr, "wrote .env snippet to %s\n", envOut)
	}

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		_, err = fmt.Fprint(stdout, iamctl.FormatSummary(res))
		return err
	case "env":
		for _, w := range res.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
		for _, gp := range res.GeneratedPasswords {
			fmt.Fprintf(stderr, "generated bootstrap password for %s: %s\n", gp.Email, gp.Password)
		}
		_, err = fmt.Fprint(stdout, iamctl.FormatEnvSnippet(res.Env, ""))
		return err
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	default:
		return fmt.Errorf("invalid --format %q (expected text, env, or json)", format)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}
