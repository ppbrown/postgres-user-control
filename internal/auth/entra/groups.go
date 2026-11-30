package entra

import (
	"context"
	"errors"
	"strings"
)

// ValidGroup checks an allowed_group value: Entra groups are named by object
// ID, a GUID.
func ValidGroup(group string) error {
	if !validTenantID(group) {
		return errors.New("allowed_group must be the group's object ID (a GUID) when entra is configured")
	}
	return nil
}

// InGroup checks the groups claim that the session's ID token carried. The
// claim is there only when the app registration adds it (Token configuration
// > Add groups claim). For an operator in too many groups Entra leaves the
// claim out, so that reads as no claim too.
func (p *Provider) InGroup(_ context.Context, sessionID, _, group string) (bool, error) {
	tokens, ok := p.tokens.Get(sessionID)
	if !ok {
		return false, errors.New("delegated session is unavailable")
	}
	if tokens.Groups == nil {
		return false, errors.New("the ID token has no groups claim: add one under Token configuration in the app registration, " +
			"or the operator is in more than 200 groups")
	}
	for _, member := range tokens.Groups {
		if strings.EqualFold(member, group) {
			return true, nil
		}
	}
	return false, nil
}
