// Package oidc holds the OAuth 2.0 / OpenID Connect pieces shared by the
// identity providers: token endpoint calls through golang.org/x/oauth2, ID
// token checks through go-oidc, a per-session store of delegated access and
// refresh tokens, and APIFailure, which summarizes errors from the providers'
// user lookup APIs (Microsoft Graph and the Google Directory API) rather than
// from OAuth itself.
package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

// NewHTTPClient returns the client used for identity provider calls: a short
// timeout, and redirects are never followed.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// OAuthConfig returns the x/oauth2 configuration for a confidential client.
// The client credentials go in the request body, which both providers
// accept, so x/oauth2 never probes for the authentication style.
func OAuthConfig(clientID, clientSecret, authURL, tokenURL, redirectURL string, scopes ...string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURL:  redirectURL,
		Scopes:       scopes,
		Endpoint:     oauth2.Endpoint{AuthURL: authURL, TokenURL: tokenURL, AuthStyle: oauth2.AuthStyleInParams},
	}
}

// Exchange redeems an authorization code, sending the PKCE verifier. The
// token endpoint is called with client.
func Exchange(ctx context.Context, client *http.Client, config *oauth2.Config, code, verifier string) (*oauth2.Token, error) {
	token, err := config.Exchange(withHTTPClient(ctx, client), code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, tokenError(err)
	}
	return token, nil
}

// Refresh redeems a refresh token. The token endpoint is called with client.
func Refresh(ctx context.Context, client *http.Client, config *oauth2.Config, refreshToken string) (*oauth2.Token, error) {
	token, err := config.TokenSource(withHTTPClient(ctx, client), &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, tokenError(err)
	}
	return token, nil
}

// IDToken returns the raw ID token from a token response, or "".
func IDToken(token *oauth2.Token) string {
	idToken, _ := token.Extra("id_token").(string)
	return idToken
}

func withHTTPClient(ctx context.Context, client *http.Client) context.Context {
	return context.WithValue(ctx, oauth2.HTTPClient, client)
}

// tokenError makes an x/oauth2 error safe to log. For an error response from
// the token endpoint it keeps only the error code fields, because x/oauth2's
// own message includes the error description and the raw response body.
func tokenError(err error) error {
	var failure *oauth2.RetrieveError
	if errors.As(err, &failure) && failure.Response != nil {
		return errors.New(EndpointFailure(failure.Response.StatusCode, bytes.NewReader(failure.Body)))
	}
	return fmt.Errorf("token request failed: %w", err)
}

// EndpointFailure summarizes a failed token endpoint response for logging. It
// keeps only the error code fields and never the description or any tokens.
func EndpointFailure(status int, body io.Reader) string {
	var failure struct {
		Error      string `json:"error"`
		ErrorCodes []int  `json:"error_codes"`
		TraceID    string `json:"trace_id"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 4096)).Decode(&failure); err != nil {
		return fmt.Sprintf("token endpoint returned HTTP %d", status)
	}
	return fmt.Sprintf("token endpoint returned HTTP %d: error=%q codes=%v trace_id=%q", status, failure.Error, failure.ErrorCodes, failure.TraceID)
}
