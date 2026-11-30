package auth

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
)

// ProxyEmailHeader carries the operator's email in proxy mode. The reverse
// proxy in front of the app must set it on every request, for example
// oauth2-proxy with --pass-user-headers.
const ProxyEmailHeader = "X-Forwarded-Email"

// NewProxyService returns a service for proxy mode: a trusted reverse proxy
// has already authenticated the operator and sends their email in
// ProxyEmailHeader. There is no sign-in flow, and no directory lookup.
// sessionSecret signs apply plans and notices, as in NewService.
func NewProxyService(sessionSecret string) (*Service, error) {
	key, err := sessionKey(sessionSecret)
	if err != nil {
		return nil, err
	}
	return &Service{proxy: true, key: key}, nil
}

// proxySession builds the request's session from ProxyEmailHeader. The
// session ID is derived from the email, so apply plans and notices stay bound
// to the same operator across requests.
func proxySession(r *http.Request) (Session, bool) {
	values := r.Header.Values(ProxyEmailHeader)
	if len(values) != 1 {
		return Session{}, false
	}
	email := strings.TrimSpace(values[0])
	if email == "" || !strings.Contains(email, "@") {
		return Session{}, false
	}
	return Session{ID: "proxy:" + strings.ToLower(email), Subject: email, Email: email}, true
}

func (s *Service) requireProxyLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := proxySession(r)
		if !ok {
			http.Error(w, "Missing or invalid "+ProxyEmailHeader+" header from the proxy.", http.StatusUnauthorized)
			return
		}
		if allowed, _ := s.allowed(r.Context(), session.ID, session.Email); !allowed {
			slog.Warn("proxy request refused", "reason", "operator "+session.Email+" is not in allowed_emails")
			http.Error(w, "You are not allowed to use this app.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
	})
}
