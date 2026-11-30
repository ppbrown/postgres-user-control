package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/url"
	"time"
)

// Routes the auth handlers redirect to. The app renders these pages.
const (
	SignInFailedPath = "/auth/sign-in-failed"
	SignedOutPath    = "/auth/signed-out"
)

// Register adds the sign-in, callback, and sign-out routes to mux. Proxy and
// developer modes have none.
func (s *Service) Register(mux *http.ServeMux) {
	if s.provider == nil {
		return
	}
	mux.HandleFunc("GET /auth/login", s.Login)
	mux.HandleFunc("GET /auth/callback", s.Callback)
	mux.HandleFunc("POST /auth/logout", s.Logout)
	mux.HandleFunc("POST /auth/provider-logout", s.ProviderLogout)
}

// RequireLogin passes requests with a valid session to next, with the session
// in the request context. Other GET requests are sent to sign in; other
// methods get 401. In proxy mode the session comes from ProxyEmailHeader, and
// in developer mode it is always the developer email.
func (s *Service) RequireLogin(next http.Handler) http.Handler {
	switch {
	case s.proxy:
		return s.requireProxyLogin(next)
	case s.developerEmail != "":
		return s.requireDeveloperLogin(next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if session, ok := s.currentSession(r); ok {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "Session expired. Sign in and try again.", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
	})
}

func (s *Service) currentSession(r *http.Request) (Session, bool) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return Session{}, false
	}
	var session Session
	ok := s.Verify(cookie.Value, &session) && session.ID != "" && session.Subject != "" && session.Email != "" &&
		session.Binding == s.provider.Binding() && session.Expires > time.Now().Unix() &&
		s.provider.SessionActive(session.ID)
	return session, ok
}

// Login starts the authorization-code flow with PKCE.
func (s *Service) Login(w http.ResponseWriter, r *http.Request) {
	var flow flowData
	var err error
	for _, field := range []*string{&flow.State, &flow.Nonce, &flow.Verifier} {
		if *field, err = randomString(); err != nil {
			http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
			return
		}
	}
	flow.Next = r.URL.Query().Get("next")
	if !SafeNext(flow.Next) {
		flow.Next = "/"
	}
	if flow.RedirectURL, err = callbackURL(r); err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	flow.Expires = time.Now().Add(10 * time.Minute).Unix()
	value, err := s.Sign(flow)
	if err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: value, Path: "/auth/callback", MaxAge: 600, HttpOnly: true, Secure: IsSecure(r), SameSite: http.SameSiteLaxMode})
	challenge := sha256.Sum256([]byte(flow.Verifier))
	http.Redirect(w, r, s.provider.AuthCodeURL(AuthRequest{
		RedirectURL: flow.RedirectURL, State: flow.State, Nonce: flow.Nonce,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challenge[:]),
		GroupCheck:    s.access.Group != "",
	}), http.StatusSeeOther)
}

// Callback completes sign-in and creates the app session.
func (s *Service) Callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(flowCookie)
	http.SetCookie(w, clearCookie(flowCookie, "/auth/callback", IsSecure(r)))
	states, codes := r.URL.Query()["state"], r.URL.Query()["code"]
	var flow flowData
	if err != nil || !s.Verify(cookie.Value, &flow) || flow.Expires <= time.Now().Unix() || !SafeNext(flow.Next) ||
		flow.State == "" || flow.RedirectURL == "" || len(states) != 1 || subtle.ConstantTimeCompare([]byte(flow.State), []byte(states[0])) != 1 {
		signInFailure(w, r, "invalid or expired sign-in flow")
		return
	}
	if r.URL.Query().Get("error") != "" || len(codes) != 1 || codes[0] == "" {
		signInFailure(w, r, "authorization was not completed")
		return
	}
	session, err := s.NewSession(Identity{})
	if err != nil {
		signInFailure(w, r, "could not create app session")
		return
	}
	identity, err := s.provider.Exchange(r.Context(), ExchangeRequest{
		SessionID: session.ID, SessionExpires: time.Unix(session.Expires, 0),
		Code: codes[0], Verifier: flow.Verifier, RedirectURL: flow.RedirectURL, Nonce: flow.Nonce,
	})
	if err != nil {
		signInFailure(w, r, err.Error())
		return
	}
	if identity.Subject == "" || identity.Email == "" {
		s.provider.EndSession(session.ID)
		signInFailure(w, r, "provider did not return a subject and email")
		return
	}
	if allowed, err := s.allowed(r.Context(), session.ID, identity.Email); !allowed {
		s.provider.EndSession(session.ID)
		reason := "operator " + identity.Email + " is not in allowed_emails or allowed_group"
		if err != nil {
			reason += ": " + err.Error()
		}
		signInFailure(w, r, reason)
		return
	}
	session.Subject, session.Email = identity.Subject, identity.Email
	cookie, err = s.SessionCookie(session, IsSecure(r))
	if err != nil {
		s.provider.EndSession(session.ID)
		signInFailure(w, r, "could not sign app session")
		return
	}
	http.SetCookie(w, cookie)
	http.Redirect(w, r, flow.Next, http.StatusSeeOther)
}

func signInFailure(w http.ResponseWriter, r *http.Request, reason string) {
	slog.Warn("sign-in failed", "reason", reason)
	http.Redirect(w, r, SignInFailedPath, http.StatusSeeOther)
}

// Logout ends the app session.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) {
	s.endSession(r)
	http.SetCookie(w, clearCookie(sessionCookie, "/", IsSecure(r)))
	http.Redirect(w, r, SignedOutPath, http.StatusSeeOther)
}

// ProviderLogout ends the app session, clears any sign-in flow, and sends the
// browser to the provider's sign-out page when it has one.
func (s *Service) ProviderLogout(w http.ResponseWriter, r *http.Request) {
	s.endSession(r)
	secure := IsSecure(r)
	http.SetCookie(w, clearCookie(sessionCookie, "/", secure))
	http.SetCookie(w, clearCookie(flowCookie, "/auth/callback", secure))
	target := s.provider.SignOutURL()
	if target == "" {
		target = SignedOutPath
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Service) endSession(r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return
	}
	var session Session
	if s.Verify(cookie.Value, &session) && session.ID != "" {
		s.provider.EndSession(session.ID)
	}
}
