package main

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	flowCookie    = "puc_oidc_flow"
	sessionCookie = "puc_session"
	graphScope    = "https://graph.microsoft.com/User.ReadBasic.All"
)

type authConfig struct {
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	ClientSecret  string `json:"client_secret"`
	SessionSecret string `json:"session_secret"`
}

type authService struct {
	config      authConfig
	key         []byte
	authority   string
	graphURL    string
	client      *http.Client
	graphMu     sync.Mutex
	graphTokens map[string]graphToken
	lookupUser  func(context.Context, string) (bool, error)
}

type graphToken struct {
	AccessToken    string
	RefreshToken   string
	Expires        time.Time
	SessionExpires time.Time
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int64  `json:"expires_in"`
}

type flowData struct {
	State       string `json:"state"`
	Nonce       string `json:"nonce"`
	Verifier    string `json:"verifier"`
	Next        string `json:"next"`
	RedirectURL string `json:"redirect_url"`
	Expires     int64  `json:"expires"`
}

type sessionData struct {
	ID            string `json:"id"`
	Subject       string `json:"subject"`
	OperatorEmail string `json:"operator_email"`
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	Expires       int64  `json:"expires"`
}

type sessionContextKey struct{}

type idClaims struct {
	Issuer            string `json:"iss"`
	Audience          string `json:"aud"`
	TenantID          string `json:"tid"`
	Subject           string `json:"sub"`
	ObjectID          string `json:"oid"`
	Email             string `json:"email"`
	PreferredUsername string `json:"preferred_username"`
	Nonce             string `json:"nonce"`
	Version           string `json:"ver"`
	Expires           int64  `json:"exp"`
	NotBefore         int64  `json:"nbf"`
	IssuedAt          int64  `json:"iat"`
}

func newAuth(config authConfig) (*authService, error) {
	if !validTenantID(config.TenantID) || config.ClientID == "" || config.ClientSecret == "" {
		return nil, errors.New("entra.tenant_id, client_id, and client_secret are required")
	}
	config.TenantID = strings.ToLower(config.TenantID)
	key, err := base64.RawURLEncoding.DecodeString(config.SessionSecret)
	if err != nil || len(key) < 32 {
		return nil, errors.New("entra.session_secret must be at least 32 random bytes encoded as base64url without padding")
	}
	return &authService{
		config: config, key: key,
		authority:   "https://login.microsoftonline.com/" + config.TenantID,
		graphURL:    "https://graph.microsoft.com",
		graphTokens: make(map[string]graphToken),
		client: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		return "https"
	}
	return "http"
}

func callbackURL(r *http.Request) (string, error) {
	scheme := requestScheme(r)
	redirect, err := url.Parse(scheme + "://" + r.Host + "/auth/callback")
	if err != nil || redirect.Host != r.Host || redirect.Hostname() == "" || redirect.User != nil || redirect.Path != "/auth/callback" ||
		(scheme == "http" && !strings.EqualFold(redirect.Hostname(), "localhost")) {
		return "", errors.New("invalid callback host or scheme")
	}
	return redirect.String(), nil
}

func validTenantID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i, c := range id {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (a *authService) requireLogin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookie)
		if err == nil {
			var session sessionData
			if a.verify(cookie.Value, &session) && session.ID != "" && session.Subject != "" && session.OperatorEmail != "" &&
				session.TenantID == a.config.TenantID && session.ClientID == a.config.ClientID &&
				session.Expires > time.Now().Unix() && a.graphSessionAvailable(session.ID) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
				return
			}
		}
		if r.Method != http.MethodGet {
			http.Error(w, "Session expired. Sign in and try again.", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
	})
}

func (a *authService) graphSessionAvailable(sessionID string) bool {
	if a.lookupUser != nil {
		return true
	}
	a.graphMu.Lock()
	defer a.graphMu.Unlock()
	token, ok := a.graphTokens[sessionID]
	if !ok {
		return false
	}
	now := time.Now()
	if (!token.SessionExpires.IsZero() && !now.Before(token.SessionExpires)) ||
		(token.RefreshToken == "" && (token.AccessToken == "" || !now.Before(token.Expires))) {
		delete(a.graphTokens, sessionID)
		return false
	}
	return true
}

func (a *authService) login(w http.ResponseWriter, r *http.Request) {
	state, err := randomString()
	if err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	nonce, err := randomString()
	if err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	verifier, err := randomString()
	if err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	next := r.URL.Query().Get("next")
	if !safeNext(next) {
		next = "/"
	}
	redirectURL, err := callbackURL(r)
	if err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	flow := flowData{State: state, Nonce: nonce, Verifier: verifier, Next: next, RedirectURL: redirectURL, Expires: time.Now().Add(10 * time.Minute).Unix()}
	value, err := a.sign(flow)
	if err != nil {
		http.Error(w, "Unable to start sign-in", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: value, Path: "/auth/callback", MaxAge: 600, HttpOnly: true, Secure: requestScheme(r) == "https", SameSite: http.SameSiteLaxMode})
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"client_id": {a.config.ClientID}, "response_type": {"code"}, "redirect_uri": {flow.RedirectURL},
		"response_mode": {"query"}, "scope": {"openid profile email offline_access " + graphScope}, "state": {state}, "nonce": {nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, a.authority+"/oauth2/v2.0/authorize?"+params.Encode(), http.StatusSeeOther)
}

func (a *authService) callback(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(flowCookie)
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Path: "/auth/callback", MaxAge: -1, HttpOnly: true, Secure: requestScheme(r) == "https", SameSite: http.SameSiteLaxMode})
	states, codes := r.URL.Query()["state"], r.URL.Query()["code"]
	var flow flowData
	if err != nil || !a.verify(cookie.Value, &flow) || flow.Expires <= time.Now().Unix() || !safeNext(flow.Next) ||
		flow.State == "" || flow.RedirectURL == "" || len(states) != 1 || subtle.ConstantTimeCompare([]byte(flow.State), []byte(states[0])) != 1 {
		signInFailure(w, r, "invalid or expired sign-in flow")
		return
	}
	if r.URL.Query().Get("error") != "" || len(codes) != 1 || codes[0] == "" {
		signInFailure(w, r, "authorization was not completed")
		return
	}
	form := url.Values{
		"client_id": {a.config.ClientID}, "client_secret": {a.config.ClientSecret},
		"grant_type": {"authorization_code"}, "code": {codes[0]},
		"redirect_uri": {flow.RedirectURL}, "code_verifier": {flow.Verifier},
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, a.authority+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		signInFailure(w, r, "could not create token request")
		return
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := a.client.Do(request)
	if err != nil {
		signInFailure(w, r, fmt.Sprintf("token request failed: %v", err))
		return
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		signInFailure(w, r, tokenEndpointFailure(response.StatusCode, response.Body))
		return
	}
	var token tokenResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&token); err != nil {
		signInFailure(w, r, "could not decode token response")
		return
	}
	if token.AccessToken == "" || token.ExpiresIn <= 0 {
		signInFailure(w, r, "token response did not include Microsoft Graph access")
		return
	}
	claims, err := a.validateIDToken(r, token.IDToken, flow.Nonce)
	if err != nil {
		signInFailure(w, r, fmt.Sprintf("identity token validation failed: %v", err))
		return
	}
	sessionID, err := randomString()
	if err != nil {
		signInFailure(w, r, "could not create app session")
		return
	}
	sessionExpires := time.Now().Add(8 * time.Hour)
	operatorEmail := claims.Email
	if operatorEmail == "" {
		operatorEmail = claims.PreferredUsername
	}
	value, err := a.sign(sessionData{
		ID: sessionID, Subject: claims.ObjectID, OperatorEmail: operatorEmail,
		TenantID: claims.TenantID, ClientID: a.config.ClientID, Expires: sessionExpires.Unix(),
	})
	if err != nil {
		signInFailure(w, r, "could not sign app session")
		return
	}
	a.graphMu.Lock()
	for id, existing := range a.graphTokens {
		if !existing.SessionExpires.IsZero() && existing.SessionExpires.Before(time.Now()) {
			delete(a.graphTokens, id)
		}
	}
	a.graphTokens[sessionID] = graphToken{
		AccessToken: token.AccessToken, RefreshToken: token.RefreshToken,
		Expires: time.Now().Add(time.Duration(token.ExpiresIn) * time.Second), SessionExpires: sessionExpires,
	}
	a.graphMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: 8 * 60 * 60, HttpOnly: true, Secure: requestScheme(r) == "https", SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, flow.Next, http.StatusSeeOther)
}

func signInFailure(w http.ResponseWriter, r *http.Request, reason string) {
	log.Printf("sign-in callback: %s", reason)
	http.Redirect(w, r, "/auth/sign-in-failed", http.StatusSeeOther)
}

func tokenEndpointFailure(status int, body io.Reader) string {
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

func (a *authService) logout(w http.ResponseWriter, r *http.Request) {
	a.clearGraphToken(r)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: requestScheme(r) == "https", SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/auth/signed-out", http.StatusSeeOther)
}

func (a *authService) entraLogout(w http.ResponseWriter, r *http.Request) {
	a.clearGraphToken(r)
	secure := requestScheme(r) == "https"
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Path: "/auth/callback", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, a.authority+"/oauth2/v2.0/logout", http.StatusSeeOther)
}

func (a *authService) userExists(ctx context.Context, email string) (bool, error) {
	if a.lookupUser != nil {
		return a.lookupUser(ctx, email)
	}
	session, ok := ctx.Value(sessionContextKey{}).(sessionData)
	if !ok || session.ID == "" {
		return false, errors.New("Microsoft Graph session is unavailable")
	}
	accessToken, err := a.graphAccessToken(ctx, session.ID, false)
	if err != nil {
		return false, err
	}
	exists, unauthorized, err := a.lookupGraphUser(ctx, accessToken, email)
	if err != nil || !unauthorized {
		return exists, err
	}
	accessToken, err = a.graphAccessToken(ctx, session.ID, true)
	if err != nil {
		return false, err
	}
	exists, _, err = a.lookupGraphUser(ctx, accessToken, email)
	return exists, err
}

func (a *authService) graphAccessToken(ctx context.Context, sessionID string, forceRefresh bool) (string, error) {
	a.graphMu.Lock()
	token, ok := a.graphTokens[sessionID]
	if ok && !token.SessionExpires.IsZero() && token.SessionExpires.Before(time.Now()) {
		delete(a.graphTokens, sessionID)
		ok = false
	}
	a.graphMu.Unlock()
	if !ok {
		return "", errors.New("Microsoft Graph session has expired; sign in again")
	}
	if !forceRefresh && token.AccessToken != "" && time.Until(token.Expires) > time.Minute {
		return token.AccessToken, nil
	}
	if token.RefreshToken == "" {
		return "", errors.New("Microsoft Graph access has expired; sign in again")
	}
	originalRefreshToken := token.RefreshToken

	form := url.Values{
		"client_id": {a.config.ClientID}, "client_secret": {a.config.ClientSecret},
		"grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken},
		"scope": {graphScope + " offline_access"},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, a.authority+"/oauth2/v2.0/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("could not create Microsoft Graph token refresh")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := a.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("Microsoft Graph token refresh failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New(tokenEndpointFailure(response.StatusCode, response.Body))
	}
	var refreshed tokenResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&refreshed); err != nil || refreshed.AccessToken == "" || refreshed.ExpiresIn <= 0 {
		return "", errors.New("invalid Microsoft Graph token refresh response")
	}
	if refreshed.RefreshToken == "" {
		refreshed.RefreshToken = token.RefreshToken
	}
	token = graphToken{
		AccessToken: refreshed.AccessToken, RefreshToken: refreshed.RefreshToken,
		Expires: time.Now().Add(time.Duration(refreshed.ExpiresIn) * time.Second), SessionExpires: token.SessionExpires,
	}
	a.graphMu.Lock()
	current, stillExists := a.graphTokens[sessionID]
	if !stillExists {
		a.graphMu.Unlock()
		return "", errors.New("Microsoft Graph session has expired; sign in again")
	}
	if current.RefreshToken != originalRefreshToken {
		a.graphMu.Unlock()
		if current.AccessToken != "" && time.Now().Before(current.Expires) {
			return current.AccessToken, nil
		}
		return "", errors.New("Microsoft Graph session changed; try again")
	}
	a.graphTokens[sessionID] = token
	a.graphMu.Unlock()
	return token.AccessToken, nil
}

func (a *authService) lookupGraphUser(ctx context.Context, accessToken, email string) (bool, bool, error) {
	endpoint := strings.TrimRight(a.graphURL, "/") + "/v1.0/users/" + url.PathEscape(email) + "?$select=id,userPrincipalName"
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, false, errors.New("could not create Microsoft Graph user lookup")
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response, err := a.client.Do(request)
	if err != nil {
		return false, false, fmt.Errorf("Microsoft Graph user lookup failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized {
		return false, true, nil
	}
	if response.StatusCode == http.StatusNotFound {
		return false, false, nil
	}
	if response.StatusCode != http.StatusOK {
		return false, false, fmt.Errorf("Microsoft Graph user lookup returned HTTP %d", response.StatusCode)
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

func (a *authService) clearGraphToken(r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return
	}
	var session sessionData
	if !a.verify(cookie.Value, &session) || session.ID == "" {
		return
	}
	a.graphMu.Lock()
	delete(a.graphTokens, session.ID)
	a.graphMu.Unlock()
}

func (a *authService) validateIDToken(r *http.Request, token, nonce string) (idClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 1<<20 {
		return idClaims{}, errors.New("invalid token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return idClaims{}, err
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Algorithm != "RS256" || header.KeyID == "" {
		return idClaims{}, errors.New("unsupported signing key")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return idClaims{}, err
	}
	request, err := http.NewRequestWithContext(r.Context(), http.MethodGet, a.authority+"/discovery/v2.0/keys", nil)
	if err != nil {
		return idClaims{}, err
	}
	response, err := a.client.Do(request)
	if err != nil {
		return idClaims{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return idClaims{}, errors.New("signing keys unavailable")
	}
	var keys struct {
		Keys []struct {
			KeyID string `json:"kid"`
			Type  string `json:"kty"`
			Use   string `json:"use"`
			N     string `json:"n"`
			E     string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&keys); err != nil {
		return idClaims{}, err
	}
	for _, key := range keys.Keys {
		if key.KeyID != header.KeyID || key.Type != "RSA" || key.Use != "sig" {
			continue
		}
		n, nErr := base64.RawURLEncoding.DecodeString(key.N)
		e, eErr := base64.RawURLEncoding.DecodeString(key.E)
		if nErr != nil || eErr != nil || len(e) == 0 || len(e) > 4 {
			return idClaims{}, errors.New("invalid signing key")
		}
		exponent := 0
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		if exponent < 3 || exponent%2 == 0 {
			return idClaims{}, errors.New("invalid signing key")
		}
		publicKey := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
			return idClaims{}, err
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return idClaims{}, err
		}
		var claims idClaims
		if err := json.Unmarshal(payload, &claims); err != nil {
			return idClaims{}, err
		}
		now := time.Now().Unix()
			if claims.Issuer != a.authority+"/v2.0" {
				return idClaims{}, errors.New("issuer mismatch")
			}
			if claims.Audience != a.config.ClientID {
				return idClaims{}, errors.New("audience mismatch")
			}
			if claims.TenantID != a.config.TenantID {
				return idClaims{}, errors.New("tenant mismatch")
			}
			if claims.Version != "2.0" || claims.Subject == "" || claims.ObjectID == "" ||
				(claims.Email == "" && claims.PreferredUsername == "") {
				return idClaims{}, errors.New("required claims missing")
			}
			if claims.Nonce != nonce {
				return idClaims{}, errors.New("nonce mismatch")
			}
			if claims.Expires <= now || claims.IssuedAt <= 0 || claims.NotBefore > now+60 || claims.IssuedAt > now+60 {
				return idClaims{}, errors.New("token lifetime invalid")
			}
		return claims, nil
	}
	return idClaims{}, errors.New("signing key not found")
}

func (a *authService) sign(data any) (string, error) {
	payload, err := json.Marshal(data)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (a *authService) verify(value string, data any) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || len(value) > 4096 {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, a.key)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	return err == nil && json.Unmarshal(payload, data) == nil
}

func randomString() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func safeNext(next string) bool {
	parsed, err := url.Parse(next)
	return err == nil && parsed.Scheme == "" && parsed.Host == "" && parsed.Path == "/" &&
		!strings.ContainsAny(next, "\\\r\n") && !strings.HasPrefix(next, "//")
}
