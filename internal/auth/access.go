package auth

import (
	"context"
	"errors"
	"strings"
)

// Access limits which authenticated operators may use the app. The zero value
// allows everyone the identity provider or proxy authenticates. When both
// fields are set, an operator who matches either one is allowed.
type Access struct {
	// Emails are the operator emails allowed, compared without case.
	Emails []string
	// Group, when set, names a group whose members are allowed, in the form
	// the provider uses (an Entra object ID, or a Google group email). The
	// provider checks membership at sign-in, so it needs a provider.
	Group string
}

// SetAccess sets which operators may use the app. Call it before serving.
func (s *Service) SetAccess(access Access) {
	s.access = access
}

// restricted reports whether any access limit is set.
func (s *Service) restricted() bool {
	return len(s.access.Emails) > 0 || s.access.Group != ""
}

// allowed reports whether the operator may use the app. The email list is
// checked first, so the provider is asked about the group only when needed.
// An error explains why a group check could not decide; it means refused.
func (s *Service) allowed(ctx context.Context, sessionID, email string) (bool, error) {
	if !s.restricted() {
		return true, nil
	}
	for _, allowed := range s.access.Emails {
		if strings.EqualFold(allowed, email) {
			return true, nil
		}
	}
	if s.access.Group == "" {
		return false, nil
	}
	if s.provider == nil {
		return false, errors.New("allowed_group needs an identity provider")
	}
	member, err := s.provider.InGroup(ctx, sessionID, email, s.access.Group)
	return member && err == nil, err
}
