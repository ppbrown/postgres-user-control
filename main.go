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
	"time"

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
	if cfg.SelfSignedCN == "" {
		log.Printf("Listening on all interfaces. Check at http://localhost:%d/", port)
		log.Fatal(server.Serve(listener))
	}

	cert, fingerprint, err := web.SelfSignedCertificate(cfg.SelfSignedCN)
	if err != nil {
		log.Fatalf("self-signed certificate: %v", err)
	}
	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	log.Printf("Generated self-signed certificate for %s, SHA-256 fingerprint %s", cfg.SelfSignedCN, fingerprint)
	log.Printf("Listening with HTTPS on all interfaces. Check at https://%s:%d/", cfg.SelfSignedCN, port)
	log.Fatal(server.ServeTLS(listener, "", ""))
}
