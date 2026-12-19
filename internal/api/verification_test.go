package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"protonvpn-wg-confgen/internal/constants"
)

// TestVerification follows the official client's tests for
// BrowserHumanVerification.from_error: a CAPTCHA wins whenever offered,
// otherwise both recovery methods offered go back, and nothing a browser
// cannot finish is offered at all.
func TestVerification(t *testing.T) {
	page := func(methods string) string { return "https://verify.proton.me/?methods=" + methods + "&token=hv" }
	tests := []struct {
		name     string
		details  ErrorDetails
		wantType string // empty: not completable in a browser
		wantPage string
	}{
		{"captcha alone", ErrorDetails{WebURL: page(constants.HVMethodCaptcha)}, constants.HVMethodCaptcha, page(constants.HVMethodCaptcha)},
		{"captcha first", ErrorDetails{WebURL: page("ownership-email,captcha")}, constants.HVMethodCaptcha, page("ownership-email,captcha")},
		{"recovery email", ErrorDetails{WebURL: page("ownership-email")}, "ownership-email", page("ownership-email")},
		{"both recovery", ErrorDetails{WebURL: page("ownership-sms,ownership-email")}, "ownership-email,ownership-sms", page("ownership-sms,ownership-email")},
		{"escaped comma", ErrorDetails{WebURL: page("ownership-email%2Cownership-sms")}, "ownership-email,ownership-sms", page("ownership-email%2Cownership-sms")},
		{"email code only", ErrorDetails{WebURL: page("email,sms")}, "", ""},
		{"not https", ErrorDetails{WebURL: "http://verify.proton.me/?methods=captcha"}, "", ""},
		{"no page, captcha", ErrorDetails{HumanVerificationMethods: []string{constants.HVMethodCaptcha, "email-code"}}, constants.HVMethodCaptcha, "https://verify.proton.me/?methods=captcha&token=hv"},
		{"no page, email", ErrorDetails{HumanVerificationMethods: []string{"email-code"}}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.details.HumanVerificationToken = "hv"
			v, ok := tt.details.Verification()
			if ok != (tt.wantType != "") || v.Type != tt.wantType || (ok && v.Page != tt.wantPage) {
				t.Errorf("got %+v, %v; want type %q on %q", v, ok, tt.wantType, tt.wantPage)
			}
		})
	}
	if _, ok := (ErrorDetails{WebURL: page(constants.HVMethodCaptcha)}).Verification(); ok {
		t.Error("completable without a token")
	}
}

// TestVerificationErrorMessage checks that the 9001 error says where to go and
// what to run next, the type included when it is not a CAPTCHA.
func TestVerificationErrorMessage(t *testing.T) {
	const tok = "tok-123"
	email := (&VerificationError{Details: ErrorDetails{
		HumanVerificationToken: tok, WebURL: "https://verify.proton.me/?methods=ownership-email&token=tok-123",
	}}).Error()
	for _, want := range []string{"https://verify.proton.me/?methods=ownership-email&token=tok-123",
		"--hv-token tok-123 --hv-type ownership-email", "code 9001"} {
		if !strings.Contains(email, want) {
			t.Errorf("missing %q:\n%s", want, email)
		}
	}
	captcha := (&VerificationError{Details: ErrorDetails{HumanVerificationToken: tok}}).Error()
	if !strings.Contains(captcha, "--hv-token tok-123\n") {
		t.Errorf("a CAPTCHA needs no --hv-type:\n%s", captcha)
	}
	unsolvable := (&VerificationError{Details: ErrorDetails{HumanVerificationToken: tok,
		HumanVerificationMethods: []string{"email", "sms"}}}).Error()
	if strings.Contains(unsolvable, "--hv-token") || !strings.Contains(unsolvable, "email, sms") {
		t.Errorf("an unsolvable challenge should name its methods and offer no rerun:\n%s", unsolvable)
	}
}

// TestDoAppVersionRejected checks that the API refusing the client version
// surfaces as AppVersionError rather than as whatever the caller decodes.
func TestDoAppVersionRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"Code":5003,"Error":"This version of the app is no longer supported"}`))
	}))
	defer srv.Close()

	req, err := NewRequest(http.MethodGet, srv.URL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Code int }
	err = Do(srv.Client(), req, &out)
	var e *AppVersionError
	if !errors.As(err, &e) || e.Code != 5003 || !strings.Contains(err.Error(), "no longer supported") {
		t.Errorf("err = %v, want an AppVersionError for 5003", err)
	}
}
