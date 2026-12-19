package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"protonvpn-wg-confgen/internal/constants"
)

// Codes the API answers with around human verification and app versions.
const (
	CodeHumanVerification = 9001
	// CodeVerificationRejected: the verification sent back was not completed,
	// has expired or was already used.
	CodeVerificationRejected = 12087
	codeAppVersionInvalid    = 5002
	codeAppVersionDropped    = 5003
)

// Verification is a human verification a person can complete in a browser.
type Verification struct {
	Page  string
	Token string
	// Type goes back as x-pm-human-verification-token-type with the token.
	Type string
}

// Verification picks what can be completed in a browser from a code 9001
// challenge, as BrowserHumanVerification.from_error in the official client
// does: a CAPTCHA when the page offers one, otherwise the code sent to the
// recovery email or phone. ok is false when neither is offered.
func (d ErrorDetails) Verification() (v Verification, ok bool) {
	page := d.WebURL
	if page == "" && (len(d.HumanVerificationMethods) == 0 || slices.Contains(d.HumanVerificationMethods, constants.HVMethodCaptcha)) {
		// Older answers carry no page. Opened as an ordinary tab, this one
		// redeems the solved CAPTCHA against the token itself.
		page = constants.VerifyPageURL + "?" + url.Values{
			"methods": {constants.HVMethodCaptcha},
			"token":   {d.HumanVerificationToken},
		}.Encode()
	}
	u, err := url.Parse(page)
	if err != nil || u.Scheme != "https" || d.HumanVerificationToken == "" {
		return Verification{}, false
	}
	methods := strings.Split(strings.Join(u.Query()["methods"], ","), ",")
	v = Verification{Page: page, Token: d.HumanVerificationToken}
	if slices.Contains(methods, constants.HVMethodCaptcha) {
		v.Type = constants.HVMethodCaptcha
		return v, true
	}
	// The page does not say which one the person used, so both go back.
	var recovery []string
	for _, m := range []string{"ownership-email", "ownership-sms"} {
		if slices.Contains(methods, m) {
			recovery = append(recovery, m)
		}
	}
	v.Type = strings.Join(recovery, ",")
	return v, v.Type != ""
}

// VerificationError is the API's code 9001: Proton wants a person to verify
// before it lets this sign-in through.
type VerificationError struct {
	Details ErrorDetails
	// Held is set when the password was accepted and Proton holds the
	// session until the verification is done.
	Held bool
}

func (e *VerificationError) Error() string {
	msg := "human verification required by Proton (code 9001)\n\n"
	if v, ok := e.Details.Verification(); ok {
		again := "--hv-token " + v.Token
		if v.Type != constants.HVMethodCaptcha {
			again += " --hv-type " + v.Type
		}
		msg += "Complete it in a browser, on any device:\n\n" +
			"  " + v.Page + "\n\n" +
			"then run again with " + again + "\n" +
			"(or with " + constants.HVTokenEnv + " set to the token). Verifications expire: if that\n" +
			"reports 9001 or 12087, start over from the new page.\n\n"
	} else if methods := e.Details.HumanVerificationMethods; len(methods) > 0 {
		msg += "Proton offers only " + strings.Join(methods, ", ") + ", which cannot be completed from here.\n\n"
	}
	return msg + "Proton challenges sign-ins that look automated, most often from datacenter\n" +
		"or VPS addresses. Signing in once at https://account.proton.me from the\n" +
		"same network, or retrying from a residential connection, may also clear it."
}

// ErrVerificationRejected is the API's code 12087.
var ErrVerificationRejected = fmt.Errorf("proton did not accept the human verification (code %d): it was not "+
	"completed, has expired or was already used. Run again without --hv-token for a new one", CodeVerificationRejected)

// AppVersionError is the API refusing the client version this tool
// identifies as: invalid (5002) or no longer supported (5003).
type AppVersionError struct {
	Code    int
	Message string
}

func (e *AppVersionError) Error() string {
	return fmt.Sprintf("proton no longer accepts the client version this build identifies as, %s (code %d): %s\n"+
		"Update protonvpn-wg-confgen to a release that follows the current official client",
		"linux-vpn-gui@"+constants.ClientVersion, e.Code, e.Message)
}

// appVersionRejected returns an AppVersionError when body is the API refusing
// the client version, nil otherwise.
func appVersionRejected(body []byte) error {
	var status struct {
		Code  int    `json:"Code"`
		Error string `json:"Error"`
	}
	_ = json.Unmarshal(body, &status) // not JSON: no code to match
	if status.Code == codeAppVersionInvalid || status.Code == codeAppVersionDropped {
		return &AppVersionError{Code: status.Code, Message: status.Error}
	}
	return nil
}
