package oidc

import (
	"strings"
	"testing"
)

func TestAPIFailure(t *testing.T) {
	for _, test := range []struct {
		name, body, want string
	}{
		{"google", `{"error":{"code":403,"message":"Admin SDK API has not been used in project 1","status":"PERMISSION_DENIED"}}`,
			"Lookup returned HTTP 403 PERMISSION_DENIED: Admin SDK API has not been used in project 1"},
		{"graph", `{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}`,
			"Lookup returned HTTP 403 Authorization_RequestDenied: Insufficient privileges to complete the operation."},
		{"not json", `<html>oops</html>`, "Lookup returned HTTP 403"},
		{"empty", ``, "Lookup returned HTTP 403"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := APIFailure("Lookup", 403, strings.NewReader(test.body)); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}
