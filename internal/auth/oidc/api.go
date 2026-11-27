package oidc

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// APIFailure describes a failed Google or Microsoft Graph API response for
// display to the operator. Both APIs return {"error": {"code": ..., "message": ...}};
// Google also sets "status". The message explains the failure (for example a
// disabled API or missing permission) and never contains tokens.
func APIFailure(api string, status int, body io.Reader) string {
	var failure struct {
		Error struct {
			Code    json.RawMessage `json:"code"`
			Status  string          `json:"status"`
			Message string          `json:"message"`
		} `json:"error"`
	}
	summary := fmt.Sprintf("%s returned HTTP %d", api, status)
	if err := json.NewDecoder(io.LimitReader(body, 16<<10)).Decode(&failure); err != nil {
		return summary
	}
	code := failure.Error.Status
	if code == "" {
		code = strings.Trim(string(failure.Error.Code), `"`)
	}
	if code != "" && code != fmt.Sprint(status) {
		summary += " " + code
	}
	if message := strings.TrimSpace(failure.Error.Message); message != "" {
		summary += ": " + message
	}
	return summary
}
