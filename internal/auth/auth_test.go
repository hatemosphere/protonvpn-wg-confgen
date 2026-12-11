package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"protonvpn-wg-confgen/internal/api"
	"protonvpn-wg-confgen/internal/config"
)

const usernameField = "Username"

// TestSendAuthRequestHumanVerification checks that -hv-token reaches the /auth
// request as the headers Proton expects, and is absent when unset.
func TestSendAuthRequestHumanVerification(t *testing.T) {
	tests := []struct {
		name      string
		hvToken   string
		wantToken string
		wantType  string
	}{
		{name: "unset"},
		{name: "set", hvToken: "TOKEN-XYZ", wantToken: "TOKEN-XYZ", wantType: "captcha"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotToken, gotType string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotToken = r.Header.Get("x-pm-human-verification-token")
				gotType = r.Header.Get("x-pm-human-verification-token-type")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"Code":1000}`))
			}))
			defer srv.Close()

			c := NewClient(&config.Config{APIURL: srv.URL, HVToken: tt.hvToken})
			if _, err := c.sendAuthRequest(api.Body{{Key: usernameField, Value: "u"}}); err != nil {
				t.Fatalf("sendAuthRequest: %v", err)
			}

			if gotToken != tt.wantToken {
				t.Errorf("token header = %q, want %q", gotToken, tt.wantToken)
			}
			if gotType != tt.wantType {
				t.Errorf("token type header = %q, want %q", gotType, tt.wantType)
			}
		})
	}
}

// TestCaptchaError checks that a 9001 error sends the user to Proton's
// verification page with the challenge, and tells them what to replay.
func TestCaptchaError(t *testing.T) {
	msg := (&CaptchaError{Token: "tok-123", Methods: []string{"captcha", "email"}}).Error()
	for _, want := range []string{
		"https://verify.proton.me/?methods=captcha&token=tok-123",
		"--hv-token tok-123",
		"code 9001",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("captcha error missing %q:\n%s", want, msg)
		}
	}

	// Without a token, or with only methods the page cannot finish here,
	// there is nothing to replay.
	for _, e := range []*CaptchaError{{}, {Token: "tok-123", Methods: []string{"email", "sms"}}} {
		if msg := e.Error(); strings.Contains(msg, "--hv-token") {
			t.Errorf("unsolvable captcha error should not suggest --hv-token:\n%s", msg)
		}
	}
}
