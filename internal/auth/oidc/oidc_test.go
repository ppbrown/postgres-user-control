package oidc

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func TestEndpointFailureOmitsSensitiveResponseFields(t *testing.T) {
	body := `{"error":"invalid_client","error_codes":[7000215],"trace_id":"test-trace","error_description":"secret details","access_token":"secret token"}`
	reason := EndpointFailure(http.StatusUnauthorized, strings.NewReader(body))
	if !strings.Contains(reason, "HTTP 401") || !strings.Contains(reason, "invalid_client") || !strings.Contains(reason, "7000215") ||
		strings.Contains(reason, "secret details") || strings.Contains(reason, "secret token") {
		t.Errorf("token failure log = %q", reason)
	}
}

func TestTokenStoreActive(t *testing.T) {
	store := NewTokenStore()
	now := time.Now()
	store.Put("live", Tokens{AccessToken: "a", Expires: now.Add(time.Hour), SessionExpires: now.Add(time.Hour)})
	store.Put("refreshable", Tokens{RefreshToken: "r", Expires: now.Add(-time.Hour), SessionExpires: now.Add(time.Hour)})
	store.Put("stale", Tokens{AccessToken: "a", Expires: now.Add(-time.Minute), SessionExpires: now.Add(time.Hour)})
	store.Put("ended", Tokens{AccessToken: "a", RefreshToken: "r", Expires: now.Add(time.Hour), SessionExpires: now.Add(-time.Second)})
	for id, want := range map[string]bool{"live": true, "refreshable": true, "stale": false, "ended": false, "unknown": false} {
		if got := store.Active(id); got != want {
			t.Errorf("Active(%q) = %t, want %t", id, got, want)
		}
	}
	if _, ok := store.Get("stale"); ok {
		t.Error("inactive session was not removed")
	}
}

func TestTokenStoreRefresh(t *testing.T) {
	store := NewTokenStore()
	store.Put("session", Tokens{AccessToken: "old", RefreshToken: "old-refresh", Expires: time.Now().Add(-time.Minute), SessionExpires: time.Now().Add(time.Hour)})
	calls := 0
	refresh := func(_ context.Context, refreshToken string) (*oauth2.Token, error) {
		calls++
		if refreshToken != "old-refresh" {
			t.Errorf("refresh token = %q", refreshToken)
		}
		return &oauth2.Token{AccessToken: "new", Expiry: time.Now().Add(time.Hour)}, nil
	}
	token, err := store.AccessToken(context.Background(), "session", false, refresh)
	if err != nil || token != "new" {
		t.Fatalf("AccessToken = %q, %v", token, err)
	}
	stored, _ := store.Get("session")
	if stored.RefreshToken != "old-refresh" {
		t.Errorf("refresh token was not kept when the response omitted it: %+v", stored)
	}
	if token, err := store.AccessToken(context.Background(), "session", false, refresh); err != nil || token != "new" || calls != 1 {
		t.Errorf("fresh token was refreshed again: %q, %v, calls=%d", token, err, calls)
	}
	failing := func(context.Context, string) (*oauth2.Token, error) { return nil, errors.New("down") }
	if _, err := store.AccessToken(context.Background(), "session", true, failing); err == nil {
		t.Error("forced refresh failure was not reported")
	}
	if _, err := store.AccessToken(context.Background(), "unknown", false, refresh); err == nil {
		t.Error("unknown session returned a token")
	}
}
