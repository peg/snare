package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/peg/snare/internal/serve"
	"github.com/peg/snare/internal/state"
)

// cmdServe starts the self-hosted snare HTTP server.
func cmdServe(args []string) {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(`snare serve — run a self-hosted callback server

Usage:
  snare serve [--port <port>] [--db <path>] [--enrollment-token <token>] [--webhook-url <url>] [--tls-domain <domain>] [--trusted-proxy <cidr,...>]

Required:
  --enrollment-token <token>  token authorizing new device enrollment
                              also accepted via SNARE_ENROLLMENT_TOKEN

Flags:
  --port <port>               listen port (default: 8080)
  --db <path>                 SQLite database path (default: serve/snare.db in the state folder)
  --webhook-url <url>         global fallback webhook destination
  --tls-domain <domain>       enable Let's Encrypt TLS for this domain
  --trusted-proxy <cidr,...>  trusted reverse proxy CIDRs allowed to set client IP headers
  --help                      show this help

Examples:
  SNARE_ENROLLMENT_TOKEN="$(openssl rand -hex 32)" snare serve
`)
		return
	}

	// Warn rather than fail, so a service unit that still passes it keeps receiving callbacks.
	if hasFlag(args, "--dashboard-token") || flagValue(args, "--dashboard-token") != "" {
		fmt.Fprintln(os.Stderr, "warning: --dashboard-token is ignored; the dashboard was removed")
	}
	portStr := flagValue(args, "--port")
	dbPath := flagValue(args, "--db")
	tlsDomain := flagValue(args, "--tls-domain")
	webhookURL := flagValue(args, "--webhook-url")
	enrollmentToken := flagValue(args, "--enrollment-token")
	trustedProxy := flagValue(args, "--trusted-proxy")

	// Also accept token from env var
	if enrollmentToken == "" {
		enrollmentToken = os.Getenv("SNARE_ENROLLMENT_TOKEN")
	}

	if enrollmentToken == "" {
		fmt.Fprintln(os.Stderr, "error: --enrollment-token is required for snare serve")
		fmt.Fprintln(os.Stderr, "  This token authorizes creation of new devices.")
		fmt.Fprintln(os.Stderr, "  Set it with --enrollment-token <token> or SNARE_ENROLLMENT_TOKEN.")
		fmt.Fprintln(os.Stderr, "  Generate one with: openssl rand -hex 32")
		os.Exit(1)
	}
	if len(enrollmentToken) < 32 {
		fmt.Fprintln(os.Stderr, "error: --enrollment-token must be at least 32 characters")
		os.Exit(1)
	}

	cfg := serve.DefaultConfig()
	cfg.EnrollmentToken = enrollmentToken

	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			fmt.Fprintf(os.Stderr, "error: invalid --port %q\n", portStr)
			os.Exit(1)
		}
		cfg.Port = p
	}
	if dbPath == "" {
		dir, err := state.Ensure()
		if err != nil {
			fatal(err)
		}
		dbPath = filepath.Join(dir, "serve", "snare.db")
	}
	cfg.DBPath = dbPath
	if tlsDomain != "" {
		cfg.TLSDomain = tlsDomain
	}
	if webhookURL != "" {
		cfg.WebhookURL = webhookURL
	}
	if trustedProxy != "" {
		cfg.TrustedProxyCIDRs = strings.Split(trustedProxy, ",")
	}

	srv, err := serve.New(cfg)
	if err != nil {
		fatal(fmt.Errorf("starting server: %w", err))
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if err := srv.Serve(ctx); err != nil {
		fatal(err)
	}
}
