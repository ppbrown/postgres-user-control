package auth

import (
	"context"
	"net/http"
	"strings"
)

// NewDeveloperService returns a service for developer mode: every request is
// treated as signed in as email, with no sign-in flow and no directory
// lookup. It is meant only for local work with dummy servers.
func NewDeveloperService(email, sessionSecret string) (*Service, error) {
	key, err := sessionKey(sessionSecret)
	if err != nil {
		return nil, err
	}
	return &Service{developerEmail: email, key: key}, nil
}

func (s *Service) requireDeveloperLogin(next http.Handler) http.Handler {
	session := Session{ID: "developer:" + strings.ToLower(s.developerEmail), Subject: s.developerEmail, Email: s.developerEmail}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
	})
}
