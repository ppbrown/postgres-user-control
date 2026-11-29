package entra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/oauth2"

	"bolthole.com/postgres-user-control/internal/auth/oidc"
)

// UserExists looks the user up in Microsoft Graph. A 401 triggers one token
// refresh and retry.
func (p *Provider) UserExists(ctx context.Context, sessionID, email string) (bool, error) {
	accessToken, err := p.tokens.AccessToken(ctx, sessionID, false, p.refresh)
	if err != nil {
		return false, err
	}
	exists, unauthorized, err := p.lookupGraphUser(ctx, accessToken, email)
	if err != nil || !unauthorized {
		return exists, err
	}
	accessToken, err = p.tokens.AccessToken(ctx, sessionID, true, p.refresh)
	if err != nil {
		return false, err
	}
	exists, _, err = p.lookupGraphUser(ctx, accessToken, email)
	return exists, err
}

// refresh sends no scope, so the new tokens carry the scopes consented at
// sign-in; scope is optional on Entra's refresh_token grant.
func (p *Provider) refresh(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	token, err := oidc.Refresh(ctx, p.http, p.oauthConfig(""), refreshToken)
	if err != nil {
		return nil, fmt.Errorf("Microsoft Graph token refresh failed: %w", err)
	}
	return token, nil
}

func (p *Provider) lookupGraphUser(ctx context.Context, accessToken, email string) (exists, unauthorized bool, err error) {
	endpoint := strings.TrimRight(p.graphURL, "/") + "/v1.0/users/" + url.PathEscape(email) + "?$select=id,userPrincipalName"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, false, errors.New("could not create Microsoft Graph user lookup")
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := p.http.Do(request)
	if err != nil {
		return false, false, fmt.Errorf("Microsoft Graph user lookup failed: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return false, true, nil
	case http.StatusNotFound:
		return false, false, nil
	default:
		return false, false, errors.New(oidc.APIFailure("Microsoft Graph user lookup", response.StatusCode, response.Body))
	}
	var result struct {
		ID                string `json:"id"`
		UserPrincipalName string `json:"userPrincipalName"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return false, false, errors.New("invalid Microsoft Graph user response")
	}
	return result.ID != "" && strings.EqualFold(result.UserPrincipalName, email), false, nil
}
