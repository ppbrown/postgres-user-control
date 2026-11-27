package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"bolthole.com/postgres-user-control/internal/auth/oidc"
)

// UserExists looks the user up with the Admin SDK Directory API. It uses
// viewType=domain_public, which ordinary (non-admin) users may call when
// Workspace directory contact sharing is enabled. A 401 triggers one token
// refresh and retry. With directory_lookup off, the app has no Directory API
// access, so every address is reported as existing.
func (p *Provider) UserExists(ctx context.Context, sessionID, email string) (bool, error) {
	if !p.config.DirectoryLookup {
		return true, nil
	}
	accessToken, err := p.tokens.AccessToken(ctx, sessionID, false, p.refresh)
	if err != nil {
		return false, err
	}
	exists, unauthorized, err := p.lookupUser(ctx, accessToken, email)
	if err != nil || !unauthorized {
		return exists, err
	}
	accessToken, err = p.tokens.AccessToken(ctx, sessionID, true, p.refresh)
	if err != nil {
		return false, err
	}
	exists, _, err = p.lookupUser(ctx, accessToken, email)
	return exists, err
}

func (p *Provider) refresh(ctx context.Context, refreshToken string) (oidc.TokenResponse, error) {
	token, err := p.tokenClient().Refresh(ctx, refreshToken, "")
	if err != nil {
		return oidc.TokenResponse{}, fmt.Errorf("Google token refresh failed: %w", err)
	}
	return token, nil
}

func (p *Provider) lookupUser(ctx context.Context, accessToken, email string) (exists, unauthorized bool, err error) {
	endpoint := strings.TrimRight(p.directoryURL, "/") + "/admin/directory/v1/users/" + url.PathEscape(email) +
		"?viewType=domain_public&fields=id,primaryEmail"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, false, errors.New("could not create Directory API user lookup")
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := p.http.Do(request)
	if err != nil {
		return false, false, fmt.Errorf("Directory API user lookup failed: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return false, true, nil
	case http.StatusNotFound:
		return false, false, nil
	case http.StatusForbidden:
		return false, false, fmt.Errorf("%s (check that the Admin SDK API is enabled in the Google Cloud project, "+
			"and that directory contact sharing is on in the Workspace admin console)",
			oidc.APIFailure("Directory API user lookup", response.StatusCode, response.Body))
	default:
		return false, false, errors.New(oidc.APIFailure("Directory API user lookup", response.StatusCode, response.Body))
	}
	var result struct {
		ID           string `json:"id"`
		PrimaryEmail string `json:"primaryEmail"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil {
		return false, false, errors.New("invalid Directory API user response")
	}
	return result.ID != "" && strings.EqualFold(result.PrimaryEmail, email), false, nil
}
