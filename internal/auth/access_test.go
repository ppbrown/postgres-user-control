package auth

import (
	"context"
	"errors"
	"testing"
)

func TestAllowed(t *testing.T) {
	emails := []string{"op@your.org"}
	tests := []struct {
		name      string
		access    Access
		email     string
		inGroup   bool
		groupErr  error
		want      bool
		wantAsked int
	}{
		{"no restriction", Access{}, "anyone@your.org", false, nil, true, 0},
		{"email listed", Access{Emails: emails}, "OP@your.org", false, nil, true, 0},
		{"email not listed", Access{Emails: emails}, "other@your.org", true, nil, false, 0},
		{"group member", Access{Group: "g"}, "other@your.org", true, nil, true, 1},
		{"not group member", Access{Group: "g"}, "other@your.org", false, nil, false, 1},
		{"group check fails", Access{Group: "g"}, "other@your.org", true, errors.New("api down"), false, 1},
		{"either: email skips group", Access{Emails: emails, Group: "g"}, "op@your.org", false, nil, true, 0},
		{"either: group", Access{Emails: emails, Group: "g"}, "other@your.org", true, nil, true, 1},
		{"either: neither", Access{Emails: emails, Group: "g"}, "other@your.org", false, nil, false, 1},
	}
	for _, test := range tests {
		provider := &fakeProvider{inGroup: test.inGroup, groupErr: test.groupErr}
		service := &Service{provider: provider, access: test.access}
		got, err := service.allowed(context.Background(), "session", test.email)
		if got && test.groupErr != nil {
			t.Errorf("%s: allowed despite group error", test.name)
		}
		if err != nil && test.groupErr == nil {
			t.Errorf("%s: unexpected error %v", test.name, err)
		}
		if got != test.want || provider.groupAsked != test.wantAsked {
			t.Errorf("%s: allowed() = %v after %d group checks, want %v after %d",
				test.name, got, provider.groupAsked, test.want, test.wantAsked)
		}
	}
}
