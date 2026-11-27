// Command postgres-user-control is a web app for managing human user roles
// across PostgreSQL servers, behind Microsoft Entra or Google Workspace sign-in.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"bolthole.com/postgres-user-control/internal/config"
	"bolthole.com/postgres-user-control/internal/web"
)

func main() {
	configPath := flag.String("config", config.DefaultPath, "path to the JSON configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}
	authService, err := config.NewAuth(cfg)
	if err != nil {
		log.Fatalf("authentication configuration: %v", err)
	}
	log.Printf("Sign-in provider: %s", authService.ProviderName())

	handler, err := web.New(context.Background(), web.Options{Auth: authService, Config: cfg, ConfigPath: *configPath})
	if err != nil {
		log.Fatal(err)
	}
	defer handler.Close()

	server := &http.Server{
		Addr:              ":8000",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	var cert tls.Certificate
	var hostname string
	switch {
	case cfg.LetsEncryptHost != "":
		if err := writableDir(letsEncryptCacheDir); err != nil {
			log.Fatalf("Let's Encrypt cache: %v", err)
		}
		manager := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.LetsEncryptHost),
			Cache:      autocert.DirCache(letsEncryptCacheDir),
		}
		// Includes acme-tls/1, so TLS-ALPN-01 challenges use this listener.
		server.TLSConfig = manager.TLSConfig()
		server.TLSConfig.MinVersion = tls.VersionTLS12
		log.Printf("Using Let's Encrypt for %s, cache in %s", cfg.LetsEncryptHost, letsEncryptCacheDir)
		log.Printf("Listening with HTTPS on all interfaces. Check at https://%s/", cfg.LetsEncryptHost)
		log.Fatal(server.ServeTLS(listener, "", ""))
	case cfg.TLSCertFile != "":
		// Expect a single unified PEM file to hold the certificate chain and the private key.
		cert, err = tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSCertFile)
		if err != nil {
			log.Fatalf("tls_cert_file: %v", err)
		}
		hostname = cert.Leaf.Subject.CommonName
		if len(cert.Leaf.DNSNames) > 0 {
			hostname = cert.Leaf.DNSNames[0]
		}
		log.Printf("Loaded TLS certificate for %s from %s, expires %s", hostname, cfg.TLSCertFile, cert.Leaf.NotAfter.Format(time.DateOnly))
	case cfg.SelfSignedCN != "":
		var fingerprint string
		cert, fingerprint, err = web.SelfSignedCertificate(cfg.SelfSignedCN)
		if err != nil {
			log.Fatalf("self-signed certificate: %v", err)
		}
		hostname = cfg.SelfSignedCN
		log.Printf("Generated self-signed certificate for %s, SHA-256 fingerprint %s", hostname, fingerprint)
	default:
		log.Printf("Listening on all interfaces. Check at http://localhost:%d/", port)
		log.Fatal(server.Serve(listener))
	}

	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	log.Printf("Listening with HTTPS on all interfaces. Check at https://%s:%d/", hostname, port)
	log.Fatal(server.ServeTLS(listener, "", ""))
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
