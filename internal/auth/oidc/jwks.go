package oidc

import (
	"context"
	"net/http"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
)

// NewIDTokenVerifier returns a go-oidc verifier for RS256 ID tokens issued to
// clientID and signed by a key from the set published at jwksURL. It checks
// the signature, audience, expiry, and not-before time. The key set is fetched
// with client, cached, and refetched when a token names an unknown key. The
// issuer is not checked here, because Google uses two issuer spellings;
// callers check it along with the nonce and their provider's own claims.
func NewIDTokenVerifier(client *http.Client, jwksURL, clientID string) *gooidc.IDTokenVerifier {
	keys := gooidc.NewRemoteKeySet(gooidc.ClientContext(context.Background(), client), jwksURL)
	return gooidc.NewVerifier("", keys, &gooidc.Config{
		ClientID:             clientID,
		SupportedSigningAlgs: []string{gooidc.RS256},
		SkipIssuerCheck:      true,
	})
}
