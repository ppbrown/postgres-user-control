// Package audit appends the app's log records to Azure Blob Storage as JSON
// lines, one append blob per UTC month (2026-11.jsonl), for a durable audit
// trail. It authenticates as the Entra app itself (client credentials grant),
// so the app registration needs the Storage Blob Data Contributor role on the
// container.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"bolthole.com/postgres-user-control/internal/auth/entra"
	"bolthole.com/postgres-user-control/internal/auth/oidc"
)

const (
	storageScope   = "https://storage.azure.com/.default"
	storageVersion = "2023-11-03"
)

// NewAzureBlobHandler returns a slog handler that appends each record to the
// container at config.AuditBlobContainer. It first writes an app_start
// record, and returns an error if that write fails.
func NewAzureBlobHandler(config entra.Config) (slog.Handler, error) {
	blob := &appendBlob{
		containerURL: strings.TrimSuffix(config.AuditBlobContainer, "/"),
		tokenURL:     "https://login.microsoftonline.com/" + config.TenantID + "/oauth2/v2.0/token",
		clientID:     config.ClientID,
		clientSecret: config.ClientSecret,
		http:         oidc.NewHTTPClient(),
	}
	handler := slog.NewJSONHandler(blob, &slog.HandlerOptions{ReplaceAttr: utcTimestamp})

	hostname, _ := os.Hostname()
	record := slog.NewRecord(time.Now(), slog.LevelInfo, "app_start", 0)
	record.AddAttrs(slog.String("kind", "app_start"), slog.String("host", hostname))
	if err := handler.Handle(context.Background(), record); err != nil {
		return nil, err
	}
	return handler, nil
}

// utcTimestamp writes the record time as "ts", in UTC with milliseconds.
func utcTimestamp(groups []string, attr slog.Attr) slog.Attr {
	if len(groups) == 0 && attr.Key == slog.TimeKey {
		return slog.String("ts", attr.Value.Time().UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	return attr
}

// appendBlob is the io.Writer behind the JSON handler. The handler makes one
// Write call per record, and serializes them.
type appendBlob struct {
	containerURL string
	tokenURL     string
	clientID     string
	clientSecret string
	http         *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// Write appends one JSON line, with "recordtype":"audit" as its first field.
// slog ignores handler errors, so a failure is also reported on standard
// error.
func (b *appendBlob) Write(p []byte) (int, error) {
	if len(p) == 0 || p[0] != '{' {
		return 0, errors.New("audit: unexpected record format")
	}
	line := append([]byte(`{"recordtype":"audit",`), p[1:]...)
	if err := b.append(line); err != nil {
		fmt.Fprintf(os.Stderr, "audit: append to Azure blob failed: %v\n", err)
		return 0, err
	}
	return len(p), nil
}

// append adds line to this month's blob, creating the blob if needed.
func (b *appendBlob) append(line []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	blobURL := b.containerURL + "/" + time.Now().UTC().Format("2006-01") + ".jsonl"
	status, err := b.put(blobURL+"?comp=appendblock", line, nil)
	if status != http.StatusNotFound {
		return err
	}
	status, err = b.put(blobURL, nil, map[string]string{"x-ms-blob-type": "AppendBlob", "If-None-Match": "*"})
	if err != nil && status != http.StatusConflict { // 409: another writer created it first
		return err
	}
	_, err = b.put(blobURL+"?comp=appendblock", line, nil)
	return err
}

// put sends one Blob Storage PUT and expects 201 Created. On 401 it fetches a
// fresh token and tries once more.
func (b *appendBlob) put(target string, body []byte, headers map[string]string) (int, error) {
	for attempt := 0; ; attempt++ {
		token, err := b.accessToken(attempt > 0)
		if err != nil {
			return 0, err
		}
		request, err := http.NewRequest(http.MethodPut, target, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("x-ms-version", storageVersion)
		request.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		response, err := b.http.Do(request)
		if err != nil {
			return 0, err
		}
		io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		response.Body.Close()
		switch {
		case response.StatusCode == http.StatusCreated:
			return response.StatusCode, nil
		case response.StatusCode == http.StatusUnauthorized && attempt == 0:
			continue
		default:
			return response.StatusCode, fmt.Errorf("PUT %s: %s %s", target, response.Status, response.Header.Get("x-ms-error-code"))
		}
	}
}

// accessToken returns a cached storage token, or fetches a new one when the
// cached one is missing, near expiry, or force is set. The caller holds b.mu.
func (b *appendBlob) accessToken(force bool) (string, error) {
	if !force && b.token != "" && time.Now().Before(b.expires) {
		return b.token, nil
	}
	response, err := b.http.PostForm(b.tokenURL, url.Values{
		"grant_type": {"client_credentials"}, "client_id": {b.clientID},
		"client_secret": {b.clientSecret}, "scope": {storageScope},
	})
	if err != nil {
		return "", fmt.Errorf("get storage token: %w", err)
	}
	defer response.Body.Close()
	var token struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&token)
	if response.StatusCode != http.StatusOK || token.AccessToken == "" {
		return "", fmt.Errorf("get storage token: %s %s", response.Status, token.Error)
	}
	b.token = token.AccessToken
	b.expires = time.Now().Add(time.Duration(token.ExpiresIn)*time.Second - 5*time.Minute)
	return b.token, nil
}
