// Package oidc holds the OAuth 2.0 / OpenID Connect pieces shared by the
// identity providers: token endpoint calls, ID token signature checks, a
// per-session store of delegated access and refresh tokens, and APIFailure,
// which summarizes errors from the providers' user lookup APIs (Microsoft
// Graph and the Google Directory API) rather than from OAuth itself.
package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// TokenResponse is the subset of a token endpoint response the providers use.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

// NewHTTPClient returns the client used for identity provider calls: a short
// timeout, and redirects are never followed.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Client calls a provider's token endpoint with confidential-client credentials.
type Client struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	HTTP         *http.Client
}

// Exchange redeems an authorization code, sending the PKCE verifier.
func (c Client) Exchange(ctx context.Context, code, verifier, redirectURL string) (TokenResponse, error) {
	return c.post(ctx, url.Values{
		"client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
		"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {redirectURL}, "code_verifier": {verifier},
	})
}

// Refresh redeems a refresh token. An empty scope is omitted from the request.
func (c Client) Refresh(ctx context.Context, refreshToken, scope string) (TokenResponse, error) {
	form := url.Values{
		"client_id": {c.ClientID}, "client_secret": {c.ClientSecret},
		"grant_type": {"refresh_token"}, "refresh_token": {refreshToken},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	return c.post(ctx, form)
}

func (c Client) post(ctx context.Context, form url.Values) (TokenResponse, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, errors.New("could not create token request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return TokenResponse{}, fmt.Errorf("token request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return TokenResponse{}, errors.New(EndpointFailure(response.StatusCode, response.Body))
	}
	var token TokenResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&token); err != nil {
		return TokenResponse{}, errors.New("could not decode token response")
	}
	return token, nil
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
