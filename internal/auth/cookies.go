package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	flowCookie    = "puc_oidc_flow"
	sessionCookie = "puc_session"
)

// flowData is the signed content of the short-lived sign-in flow cookie.
type flowData struct {
	State       string `json:"state"`
	Nonce       string `json:"nonce"`
	Verifier    string `json:"verifier"`
	Next        string `json:"next"`
	RedirectURL string `json:"redirect_url"`
	Expires     int64  `json:"expires"`
}

// Sign serializes data as JSON and appends an HMAC-SHA256 signature.
func (s *Service) Sign(data any) (string, error) {
	payload, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// Verify checks a value produced by Sign and decodes it into data.
func (s *Service) Verify(value string, data any) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || len(value) > 4096 {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	return err == nil && json.Unmarshal(payload, data) == nil
}

// SessionCookie returns a signed session cookie for the session.
func (s *Service) SessionCookie(session Session, secure bool) (*http.Cookie, error) {
	value, err := s.Sign(session)
	if err != nil {
		return nil, err
	}
	return &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: int(time.Until(time.Unix(session.Expires, 0)).Seconds()),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	}, nil
}

// NewSession returns an unsigned session for the identity, bound to the
// current provider and valid for the standard session lifetime.
func (s *Service) NewSession(identity Identity) (Session, error) {
	id, err := randomString()
	if err != nil {
		return Session{}, err
	}
	return Session{
		ID: id, Subject: identity.Subject, Email: identity.Email,
		Binding: s.provider.Binding(), Expires: time.Now().Add(sessionLifetime).Unix(),
	}, nil
}

func clearCookie(name, path string, secure bool) *http.Cookie {
	return &http.Cookie{Name: name, Path: path, MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode}
}

// IsSecure reports whether the request arrived over HTTPS, directly or via a
// reverse proxy that sets X-Forwarded-Proto.
func IsSecure(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

// SafeNext reports whether next is safe to redirect to after sign-in or after
// applying changes. Only the root path "/" is allowed, optionally with a query
// string such as "/?user=...".
func SafeNext(next string) bool {
	parsed, err := url.Parse(next)
	return err == nil && parsed.Scheme == "" && parsed.Host == "" && parsed.Path == "/" &&
		!strings.ContainsAny(next, "\\\r\n") && !strings.HasPrefix(next, "//")
}

// callbackURL builds the redirect URI from the request host and scheme. Plain
// HTTP is allowed only for localhost.
func callbackURL(r *http.Request) (string, error) {
	scheme := "http"
	if IsSecure(r) {
		scheme = "https"
	}
	redirect, err := url.Parse(scheme + "://" + r.Host + "/auth/callback")
	if err != nil || redirect.Host != r.Host || redirect.Hostname() == "" || redirect.User != nil || redirect.Path != "/auth/callback" ||
		(scheme == "http" && !strings.EqualFold(redirect.Hostname(), "localhost")) {
		return "", errors.New("invalid callback host or scheme")
	}
	return redirect.String(), nil
}

func randomString() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}
