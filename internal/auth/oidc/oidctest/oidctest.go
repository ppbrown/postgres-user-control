// Package oidctest provides a test signing key for ID tokens and the matching
// JWKS document, for provider tests.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"testing"
)

// KeyID is the "kid" used for every token and key from this package.
const KeyID = "test-key"

// Signer signs ID tokens with a freshly generated RSA key.
type Signer struct {
	key *rsa.PrivateKey
}

// NewSigner generates a 2048-bit RSA signing key.
func NewSigner(t *testing.T) *Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &Signer{key: key}
}

// Sign returns a compact RS256 JWT with the given claims.
func (s *Signer) Sign(t *testing.T, claims any) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": KeyID})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// ServeJWKS writes the public key set for the signer.
func (s *Signer) ServeJWKS(w http.ResponseWriter) {
	e := big.NewInt(int64(s.key.PublicKey.E)).Bytes()
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{
		"kid": KeyID, "kty": "RSA", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(s.key.PublicKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(e),
	}}})
}
