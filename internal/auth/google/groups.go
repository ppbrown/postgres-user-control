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

// groupsScope lets InGroup check membership. It is requested only for
// sign-ins that will check a group (auth.AuthRequest.GroupCheck).
const groupsScope = "https://www.googleapis.com/auth/cloud-identity.groups.readonly"

// ValidGroup checks an allowed_group value: Google groups are named by email
// address.
func ValidGroup(group string) error {
	if local, domain, ok := strings.Cut(group, "@"); !ok || local == "" || domain == "" {
		return errors.New("allowed_group must be the group's email address when google is configured")
	}
	return nil
}

// InGroup reports whether email is a direct member of group, using the Cloud
// Identity Groups API with the session's delegated access. Any failure,
// including a group the operator cannot see, counts as not a member.
func (p *Provider) InGroup(ctx context.Context, sessionID, email, group string) (bool, error) {
	accessToken, err := p.tokens.AccessToken(ctx, sessionID, false, p.refresh)
	if err != nil {
		return false, err
	}
	base := strings.TrimRight(p.groupsURL, "/") + "/v1/"
	var found struct {
		Name string `json:"name"`
	}
	ok, err := p.groupsGet(ctx, accessToken, base+"groups:lookup?groupKey.id="+url.QueryEscape(group), &found)
	if err != nil || !ok {
		return false, err
	}
	if !strings.HasPrefix(found.Name, "groups/") {
		return false, errors.New("invalid Cloud Identity group lookup response")
	}
	var membership struct {
		Name string `json:"name"`
	}
	ok, err = p.groupsGet(ctx, accessToken, base+found.Name+"/memberships:lookup?memberKey.id="+url.QueryEscape(email), &membership)
	return ok && membership.Name != "", err
}

// groupsGet fetches endpoint into result. It reports found as false for 404,
// which the API returns for groups and memberships that do not exist.
func (p *Provider) groupsGet(ctx context.Context, accessToken, endpoint string, result any) (found bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, errors.New("could not create Cloud Identity request")
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := p.http.Do(request)
	if err != nil {
		return false, fmt.Errorf("Cloud Identity request failed: %w", err)
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return false, nil
	case http.StatusForbidden:
		return false, fmt.Errorf("%s (check that the Cloud Identity API is enabled in the Google Cloud project, "+
			"and that members can see the group's membership)",
			oidc.APIFailure("Cloud Identity group lookup", response.StatusCode, response.Body))
	default:
		return false, errors.New(oidc.APIFailure("Cloud Identity group lookup", response.StatusCode, response.Body))
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(result); err != nil {
		return false, errors.New("invalid Cloud Identity response")
	}
	return true, nil
}
