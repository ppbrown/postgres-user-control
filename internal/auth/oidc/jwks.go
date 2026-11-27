package oidc

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// VerifyRS256 checks the signature of a compact RS256 JWT against the key set
// published at jwksURL and returns the token's decoded payload. It does not
// check any claims; callers do that for their provider.
func VerifyRS256(ctx context.Context, client *http.Client, jwksURL, token string) ([]byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(token) > 1<<20 {
		return nil, errors.New("invalid token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Algorithm != "RS256" || header.KeyID == "" {
		return nil, errors.New("unsupported signing key")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("signing keys unavailable")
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
		return nil, err
	}
	for _, key := range keys.Keys {
		if key.KeyID != header.KeyID || key.Type != "RSA" || key.Use != "sig" {
			continue
		}
		n, nErr := base64.RawURLEncoding.DecodeString(key.N)
		e, eErr := base64.RawURLEncoding.DecodeString(key.E)
		if nErr != nil || eErr != nil || len(e) == 0 || len(e) > 4 {
			return nil, errors.New("invalid signing key")
		}
		exponent := 0
		for _, b := range e {
			exponent = exponent<<8 | int(b)
		}
		if exponent < 3 || exponent%2 == 0 {
			return nil, errors.New("invalid signing key")
		}
		publicKey := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
			return nil, err
		}
		return base64.RawURLEncoding.DecodeString(parts[1])
	}
	return nil, errors.New("signing key not found")
}

// CheckLifetime validates the standard exp, iat, and nbf claims, allowing 60
// seconds of clock skew for tokens issued slightly in the future.
func CheckLifetime(expires, issuedAt, notBefore int64) error {
	now := time.Now().Unix()
	if expires <= now || issuedAt <= 0 || notBefore > now+60 || issuedAt > now+60 {
		return errors.New("token lifetime invalid")
	}
	return nil
}
