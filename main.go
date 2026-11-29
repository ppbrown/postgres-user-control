// Command postgres-user-control is a web app for managing human user roles
// across PostgreSQL servers, behind Microsoft Entra or Google Workspace sign-in.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"bolthole.com/postgres-user-control/internal/audit"
	"bolthole.com/postgres-user-control/internal/config"
	"bolthole.com/postgres-user-control/internal/web"
)

func main() {
	configPath := flag.String("config", config.DefaultPath, "path to the JSON configuration file")
	flag.Parse()
	slog.SetDefault(newLogger(nil))

	cfg, err := config.Load(*configPath)
	if err != nil {
		fatal("load configuration", err)
	}
	if cfg.Entra != nil && cfg.Entra.AuditBlobContainer != "" {
		blob, err := audit.NewAzureBlobHandler(*cfg.Entra)
		if err != nil {
			fatal("start audit log", err)
		}
		slog.SetDefault(newLogger(blob))
		slog.Info("audit log enabled", "container", cfg.Entra.AuditBlobContainer)
	}
	authService, err := config.NewAuth(cfg)
	if err != nil {
		fatal("authentication configuration", err)
	}
	slog.Info("sign-in provider", "provider", authService.ProviderName())
	if cfg.ProxyIP != "" {
		slog.Info("accepting requests only from proxy_ip", "proxy_ip", cfg.ProxyIP, "proxy_mode", cfg.ProxyMode())
	}

	handler, err := web.New(context.Background(), web.Options{Auth: authService, Config: cfg, ConfigPath: *configPath})
	if err != nil {
		fatal("start web server", err)
	}
	defer handler.Close()

	server := &http.Server{
		Addr:              ":8000",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		fatal("listen", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	var cert tls.Certificate
	var hostname string
	switch {
	case cfg.LetsEncryptHost != "":
		if err := writableDir(letsEncryptCacheDir); err != nil {
			fatal("Let's Encrypt cache", err)
		}
		manager := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.LetsEncryptHost),
			Cache:      autocert.DirCache(letsEncryptCacheDir),
		}
		// Includes acme-tls/1, so TLS-ALPN-01 challenges use this listener.
		server.TLSConfig = manager.TLSConfig()
		server.TLSConfig.MinVersion = tls.VersionTLS12
		slog.Info("using Let's Encrypt", "host", cfg.LetsEncryptHost, "cache", letsEncryptCacheDir)
		slog.Info("listening with HTTPS on all interfaces", "url", "https://"+cfg.LetsEncryptHost+"/")
		fatal("serve", server.ServeTLS(listener, "", ""))
	case cfg.TLSCertFile != "":
		// Expect a single unified PEM file to hold the certificate chain and the private key.
		cert, err = tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSCertFile)
		if err != nil {
			fatal("load tls_cert_file", err)
		}
		hostname = cert.Leaf.Subject.CommonName
		if len(cert.Leaf.DNSNames) > 0 {
			hostname = cert.Leaf.DNSNames[0]
		}
		slog.Info("loaded TLS certificate", "host", hostname, "file", cfg.TLSCertFile, "expires", cert.Leaf.NotAfter.Format(time.DateOnly))
	case cfg.SelfSignedCN != "":
		var fingerprint string
		cert, fingerprint, err = web.SelfSignedCertificate(cfg.SelfSignedCN)
		if err != nil {
			fatal("generate self-signed certificate", err)
		}
		hostname = cfg.SelfSignedCN
		slog.Info("generated self-signed certificate", "host", hostname, "sha256_fingerprint", fingerprint)
	default:
		slog.Info("listening on all interfaces", "url", fmt.Sprintf("http://localhost:%d/", port))
		fatal("serve", server.Serve(listener))
	}

	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	slog.Info("listening with HTTPS on all interfaces", "url", fmt.Sprintf("https://%s:%d/", hostname, port))
	fatal("serve", server.ServeTLS(listener, "", ""))
}

// newLogger is the one place that decides how app log records are written:
// key=value text on standard error, plus audit when it is not nil.
func newLogger(audit slog.Handler) *slog.Logger {
	stderr := slog.NewTextHandler(os.Stderr, nil)
	if audit == nil {
		return slog.New(stderr)
	}
	return slog.New(slog.NewMultiHandler(stderr, audit))
}

// fatal logs err and exits.
func fatal(msg string, err error) {
	slog.Error(msg, "err", err)
	os.Exit(1)
}

// letsEncryptCacheDir holds the Let's Encrypt account key and certificates.
// It must be on persistent storage.
const letsEncryptCacheDir = "/var/lib/postgres-user-control/letsencrypt"

// writableDir creates dir if needed and checks that files can be written
// in it.
func writableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	probe, err := os.CreateTemp(dir, ".write-check-")
	if err != nil {
		return err
	}
	probe.Close()
	return os.Remove(probe.Name())
}
