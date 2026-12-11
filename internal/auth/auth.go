// Package auth handles ProtonVPN authentication using the SRP protocol.
package auth

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"protonvpn-wg-confgen/internal/api"
	"protonvpn-wg-confgen/internal/config"
	"protonvpn-wg-confgen/internal/constants"
	"protonvpn-wg-confgen/internal/fido"
	"protonvpn-wg-confgen/internal/timeutil"
	"protonvpn-wg-confgen/internal/validation"

	"github.com/ProtonMail/go-srp"
	"golang.org/x/term"
)

// Client handles ProtonVPN authentication
type Client struct {
	config       *config.Config
	httpClient   *http.Client
	sessionStore *SessionStore

	// FreshLogin is set when Authenticate signed in with the password rather
	// than reusing a saved session.
	FreshLogin bool

	// MaxTier is the account's server tier as saved with the session, nil
	// when unknown. After a fresh login, SetMaxTier fills it in.
	MaxTier *int
}

// NewClient creates a new authentication client
func NewClient(cfg *config.Config) *Client {
	return &Client{
		config:       cfg,
		sessionStore: NewSessionStore(),
		httpClient:   api.NewHTTPClient(30 * time.Second),
	}
}

// handleSessionRefresh attempts to refresh a session and save it if successful
func (c *Client) handleSessionRefresh(savedSession *api.Session, reason string) (*api.Session, error) {
	fmt.Println(reason)
	refreshedSession, err := RefreshSession(c.httpClient, c.config.APIURL, savedSession)
	if err != nil {
		fmt.Printf("Token refresh failed: %v\n", err)
		fmt.Println("Re-authenticating with password...")
		fmt.Println("(Your trusted device status for MFA will be preserved)")
		_ = c.sessionStore.Delete()
		return nil, err
	}

	fmt.Println("Session refreshed successfully!")
	// Check if refresh token was rotated
	if savedSession.RefreshToken != refreshedSession.RefreshToken {
		fmt.Println("Refresh token was rotated")
	}

	// Save the refreshed session
	if !c.config.NoSession {
		sessionDuration, _ := timeutil.ParseSessionDuration(c.config.SessionDuration)
		if err := c.sessionStore.Save(refreshedSession, c.config.Username, sessionDuration, c.MaxTier); err != nil {
			fmt.Printf("Warning: Failed to save refreshed session: %v\n", err)
		}
	}

	return refreshedSession, nil
}

// tryExistingSession attempts to use an existing saved session
func (c *Client) tryExistingSession() (*api.Session, error) {
	saved, timeUntilExpiry, err := c.sessionStore.Load(c.config.Username)
	if err != nil {
		fmt.Printf("Warning: Failed to load saved session: %v\n", err)
		return nil, err
	}

	if saved == nil {
		return nil, nil
	}
	savedSession := saved.Session
	c.MaxTier = saved.MaxTier

	// Determine what to do with the saved session
	switch {
	case c.config.ForceRefresh:
		reason := fmt.Sprintf("Forcing session refresh (current session expires in %s)", timeutil.HumanizeDuration(timeUntilExpiry))
		return c.handleSessionRefresh(savedSession, reason)

	case timeUntilExpiry < time.Duration(constants.SessionRefreshDays)*24*time.Hour && timeUntilExpiry > 0:
		reason := fmt.Sprintf("Session expires soon (in %s), attempting refresh...", timeutil.HumanizeDuration(timeUntilExpiry))
		return c.handleSessionRefresh(savedSession, reason)

	case VerifySession(c.httpClient, c.config.APIURL, savedSession):
		fmt.Printf("Using saved session (expires in %s)\n", timeutil.HumanizeDuration(timeUntilExpiry))
		return savedSession, nil

	default:
		fmt.Println("Saved session invalid, re-authenticating...")
		_ = c.sessionStore.Delete()
		return nil, nil
	}
}

// Authenticate performs the full authentication flow
func (c *Client) Authenticate() (*api.Session, error) {
	if err := c.ensureUsername(); err != nil {
		return nil, err
	}

	c.ping()

	// Try existing session unless clearing or disabled
	if session := c.handleExistingSession(); session != nil {
		return session, nil
	}

	if err := c.ensurePassword(); err != nil {
		return nil, err
	}

	session, err := c.loginWithVerification()
	if err != nil {
		return nil, err
	}

	// Handle session scope upgrade if needed
	if err := c.upgradeSessionIfNeeded(session); err != nil {
		return nil, err
	}

	c.saveSessionIfEnabled(session)
	c.FreshLogin = true
	return session, nil
}

// ping mirrors the official client, whose AutoTransport probes /tests/ping to
// pick a transport before its first real request. The result is irrelevant
// here; only the request pattern matters.
func (c *Client) ping() {
	req, err := api.NewCoreRequest(http.MethodGet, c.config.APIURL+constants.PingPath, nil, nil)
	if err != nil {
		return
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}

// handleExistingSession handles session clearing or reuse
func (c *Client) handleExistingSession() *api.Session {
	if c.config.ClearSession {
		fmt.Println("Clearing saved session...")
		_ = c.sessionStore.Delete()
		return nil
	}

	if c.config.NoSession {
		return nil
	}

	session, err := c.tryExistingSession()
	if err == nil && session != nil {
		return session
	}
	return nil
}

// performFreshAuth performs SRP authentication and returns a new session
func (c *Client) performFreshAuth() (*api.Session, error) {
	authInfo, err := c.getAuthInfo()
	if err != nil {
		return nil, fmt.Errorf("failed to get auth info: %w", err)
	}

	clientProofs, err := c.generateSRPProofs(authInfo)
	if err != nil {
		return nil, err
	}

	// The second factor is never sent here. Like the official client, 2FA is
	// submitted afterwards through /auth/2fa, see upgradeSessionIfNeeded.
	session, err := c.sendAuthRequest(c.buildAuthRequest(authInfo, clientProofs))
	if err != nil {
		return nil, err
	}

	// Verify server proof
	if session.ServerProof != base64.StdEncoding.EncodeToString(clientProofs.ExpectedServerProof) {
		return nil, fmt.Errorf("server proof verification failed")
	}

	return session, nil
}

// generateSRPProofs generates SRP client proofs for authentication
func (c *Client) generateSRPProofs(authInfo *api.AuthInfoResponse) (*srp.Proofs, error) {
	auth, err := srp.NewAuth(
		authInfo.Version,
		c.config.Username,
		[]byte(c.config.Password),
		authInfo.Salt,
		authInfo.Modulus,
		authInfo.ServerEphemeral,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create SRP auth: %w", err)
	}

	proofs, err := auth.GenerateProofs(2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate SRP proofs: %w", err)
	}
	return proofs, nil
}

// buildAuthRequest builds the authentication request payload
func (c *Client) buildAuthRequest(authInfo *api.AuthInfoResponse, proofs *srp.Proofs) api.Body {
	return api.Body{
		{Key: "Username", Value: c.config.Username},
		{Key: "ClientEphemeral", Value: base64.StdEncoding.EncodeToString(proofs.ClientEphemeral)},
		{Key: "ClientProof", Value: base64.StdEncoding.EncodeToString(proofs.ClientProof)},
		{Key: "SRPSession", Value: authInfo.SRPSession},
	}
}

// upgradeSessionIfNeeded upgrades session with 2FA if VPN scope is missing
func (c *Client) upgradeSessionIfNeeded(session *api.Session) error {
	hasVPNScope, hasTwoFactorScope := c.checkSessionScopes(session)

	if hasVPNScope || !hasTwoFactorScope {
		return nil
	}

	fmt.Println("Session lacks VPN scope - 2FA verification required to upgrade session...")
	answer, err := c.secondFactor(session)
	if err != nil {
		return err
	}

	updatedScopes, err := c.submit2FA(session, answer)
	if err != nil {
		return fmt.Errorf("2FA verification failed: %w", err)
	}
	session.Scopes = updatedScopes
	fmt.Println("2FA verified - session upgraded with VPN scope")
	return nil
}

// checkSessionScopes checks if session has VPN and twofactor scopes
func (c *Client) checkSessionScopes(session *api.Session) (hasVPN, hasTwoFactor bool) {
	for _, scope := range session.Scopes {
		switch scope {
		case "vpn":
			hasVPN = true
		case "twofactor":
			hasTwoFactor = true
		}
	}
	return
}

// saveSessionIfEnabled saves the session if persistence is enabled
func (c *Client) saveSessionIfEnabled(session *api.Session) {
	if c.config.NoSession {
		return
	}

	sessionDuration, err := timeutil.ParseSessionDuration(c.config.SessionDuration)
	if err != nil {
		fmt.Printf("Warning: Invalid session duration, using default: %v\n", err)
		sessionDuration = 0
	}

	if err := c.sessionStore.Save(session, c.config.Username, sessionDuration, c.MaxTier); err != nil {
		fmt.Printf("Warning: Failed to save session: %v\n", err)
	}
}

// SetMaxTier records the account's tier, read after a fresh login, and saves
// it with the session so later runs know it without asking the API.
func (c *Client) SetMaxTier(tier *int, session *api.Session) {
	c.MaxTier = tier
	c.saveSessionIfEnabled(session)
}

func (c *Client) ensureUsername() error {
	if c.config.Username == "" {
		fmt.Print("Username: ")
		reader := bufio.NewReader(os.Stdin)
		username, err := reader.ReadString('\n')
		if err != nil {
			return fmt.Errorf("error reading username: %w", err)
		}
		c.config.Username = validation.CleanUsername(username)
		if c.config.Username == "" {
			return fmt.Errorf("username cannot be empty")
		}
	}
	return nil
}

func (c *Client) ensurePassword() error {
	if c.config.PasswordStdin {
		password, err := readPasswordStdin(os.Stdin)
		if err != nil {
			return err
		}
		c.config.Password = password
		return nil
	}
	if c.config.Password == "" {
		fmt.Print("Password: ")
		// A console handle on Windows, not file descriptor 0.
		passwordBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return fmt.Errorf("error reading password: %w", err)
		}
		c.config.Password = string(passwordBytes)
	}
	return nil
}

// readPasswordStdin accepts one password, optionally followed by LF or CRLF.
// Preserve spaces: trimming them would silently change valid passwords.
func readPasswordStdin(input io.Reader) (string, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return "", fmt.Errorf("error reading password from stdin: %w", err)
	}
	password := string(data)
	if strings.HasSuffix(password, "\n") {
		password = strings.TrimSuffix(strings.TrimSuffix(password, "\n"), "\r")
	}
	if password == "" || strings.ContainsAny(password, "\r\n") {
		return "", fmt.Errorf("stdin must contain one non-empty password, optionally followed by a newline")
	}
	return password, nil
}

// promptInput is where a person answers a prompt: stdin, or the controlling
// terminal when stdin belongs to the --password-stdin producer.
func (c *Client) promptInput() (*os.File, func(), error) {
	if !c.config.PasswordStdin {
		return os.Stdin, func() {}, nil
	}
	terminal := "/dev/tty"
	if runtime.GOOS == "windows" {
		terminal = "CONIN$"
	}
	tty, err := os.Open(terminal)
	if err != nil {
		return nil, nil, err
	}
	return tty, func() { _ = tty.Close() }, nil
}

// Second factors, as the bitfield Proton returns in 2FA.Enabled.
const (
	twoFATOTP  = 1
	twoFAFIDO2 = 2
)

// secondFactor asks for whichever second factor the account has: an
// authenticator app code, a security key, or a choice between them.
func (c *Client) secondFactor(session *api.Session) (api.Body, error) {
	tfa := session.TwoFA
	hasKey := tfa.Enabled&twoFAFIDO2 != 0 && len(tfa.FIDO2.RegisteredKeys) > 0 &&
		len(tfa.FIDO2.AuthenticationOptions) > 0 && string(tfa.FIDO2.AuthenticationOptions) != "null"
	if hasKey && tfa.Enabled&twoFATOTP == 0 {
		return c.securityKey(session)
	}

	prompt := "2FA Code: "
	if hasKey {
		prompt = "2FA code, or Enter to use your security key: "
	}
	code, err := c.get2FACode(prompt, hasKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get 2FA code: %w", err)
	}
	if code == "" {
		return c.securityKey(session)
	}
	return api.Body{{Key: "TwoFactorCode", Value: code}}, nil
}

func (c *Client) get2FACode(prompt string, allowEmpty bool) (string, error) {
	input, closeInput, err := c.promptInput()
	if err != nil {
		return "", fmt.Errorf("2FA requires a controlling terminal with --password-stdin; retry using interactive login: %w", err)
	}
	defer closeInput()
	fmt.Print(prompt)
	reader := bufio.NewReader(input)
	code, err := reader.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("error reading 2FA code: %w", err)
	}
	code = strings.TrimSpace(code)

	if code == "" {
		if allowEmpty {
			return "", nil
		}
		return "", fmt.Errorf("2FA code cannot be empty")
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("2FA code must be the numeric code from your authenticator app")
		}
	}
	return code, nil
}

// securityKey answers the challenge with a USB security key.
func (c *Client) securityKey(session *api.Session) (api.Body, error) {
	apiURL, err := url.Parse(c.config.APIURL)
	if err != nil {
		return nil, err
	}
	options := session.TwoFA.FIDO2.AuthenticationOptions
	assertion, err := fido.Assert(context.Background(), options, apiURL.Hostname(), fido.Prompts{
		Touch: func() { fmt.Println("Touch your security key...") },
		PIN:   c.readKeyPIN,
	})
	if err != nil {
		return nil, fmt.Errorf("security key: %w", err)
	}
	return fido2Answer(options, &assertion)
}

// fido2Answer is the /auth/2fa body for an assertion, shaped as the official
// client's async_validate_2fa_fido2 sends it: the challenge echoed back as
// received, the binary parts in base64 and the credential as a list of bytes.
func fido2Answer(options json.RawMessage, a *fido.Assertion) (api.Body, error) {
	echoed, err := api.OrderedJSON(options)
	if err != nil {
		return nil, fmt.Errorf("unreadable security key challenge: %w", err)
	}
	credential := make([]any, len(a.CredentialID))
	for i, b := range a.CredentialID {
		credential[i] = int(b)
	}
	return api.Body{{Key: "FIDO2", Value: api.Body{
		{Key: "AuthenticationOptions", Value: echoed},
		{Key: "ClientData", Value: base64.StdEncoding.EncodeToString(a.ClientData)},
		{Key: "AuthenticatorData", Value: base64.StdEncoding.EncodeToString(a.AuthenticatorData)},
		{Key: "Signature", Value: base64.StdEncoding.EncodeToString(a.Signature)},
		{Key: "CredentialID", Value: credential},
	}}}, nil
}

func (c *Client) readKeyPIN() (string, error) {
	input, closeInput, err := c.promptInput()
	if err != nil {
		return "", fmt.Errorf("the security key PIN needs a terminal: %w", err)
	}
	defer closeInput()
	fmt.Print("Security key PIN: ")
	pin, err := term.ReadPassword(int(input.Fd()))
	fmt.Println()
	if err != nil {
		return "", fmt.Errorf("error reading the security key PIN: %w", err)
	}
	return string(pin), nil
}

func (c *Client) getAuthInfo() (*api.AuthInfoResponse, error) {
	req, err := api.NewRequest(http.MethodPost, c.config.APIURL+constants.AuthInfoPath,
		api.Body{{Key: "Username", Value: c.config.Username}}, nil)
	if err != nil {
		return nil, err
	}

	var authInfo api.AuthInfoResponse
	if err := api.Do(c.httpClient, req, &authInfo); err != nil {
		return nil, err
	}

	if authInfo.Code != CodeSuccess {
		return nil, fmt.Errorf("failed to get auth info, code: %d", authInfo.Code)
	}

	// Validate required fields
	if authInfo.Modulus == "" {
		return nil, fmt.Errorf("received empty modulus from auth info")
	}
	if authInfo.ServerEphemeral == "" {
		return nil, fmt.Errorf("received empty server ephemeral from auth info")
	}

	return &authInfo, nil
}

func (c *Client) sendAuthRequest(authReq api.Body) (*api.Session, error) {
	req, err := api.NewRequest(http.MethodPost, c.config.APIURL+constants.AuthPath, authReq, nil)
	if err != nil {
		return nil, err
	}
	api.SetHumanVerification(req, c.config.HVToken, constants.HVMethodCaptcha)

	var session api.Session
	if err := api.Do(c.httpClient, req, &session); err != nil {
		return nil, err
	}

	// Handle mailbox password request (2-password mode)
	// Code 10013 means the account uses legacy 2-password mode which requires a separate mailbox password
	// VPN doesn't need mailbox decryption, but the auth flow requires completing it
	if session.Code == CodeMailboxPasswordError {
		return nil, fmt.Errorf("your account uses legacy 2-password mode which is not supported.\n" +
			"Please switch to single-password mode:\n" +
			"  1. Go to account.proton.me\n" +
			"  2. Settings -> All settings -> Account and password -> Passwords\n" +
			"  3. Switch to 'One-password mode'\n" +
			"This is recommended by Proton for most users and is required for this tool")
	}

	if session.Code == CodeCaptchaRequired {
		return nil, &CaptchaError{Token: session.Details.HumanVerificationToken, Methods: session.Details.HumanVerificationMethods}
	}

	if session.Code != CodeSuccess {
		if session.Error != "" {
			return nil, fmt.Errorf("%s (code %d)", session.Error, session.Code)
		}
		return nil, NewError(session.Code)
	}

	return &session, nil
}

// CaptchaError is Proton's code 9001: it wants a person to solve a CAPTCHA
// before it lets this login through.
type CaptchaError struct {
	Token   string
	Methods []string
}

// solvable reports whether the challenge can be solved on Proton's
// verification page. A code sent by email or SMS cannot: it is checked by a
// flow this tool has no part in.
func (e *CaptchaError) solvable() bool {
	return e.Token != "" && (len(e.Methods) == 0 || slices.Contains(e.Methods, constants.HVMethodCaptcha))
}

// verifyPage is Proton's verification page for the challenge. Opened as an
// ordinary tab rather than embedded, it redeems the solved CAPTCHA against
// the challenge token itself (submitExternalCaptcha in WebClients'
// applications/verify), so retrying with the bare challenge token passes.
func verifyPage(token string) string {
	return constants.VerifyPageURL + "?" + url.Values{
		"methods": {constants.HVMethodCaptcha},
		"token":   {token},
	}.Encode()
}

func (e *CaptchaError) Error() string {
	msg := "CAPTCHA verification required by Proton (code 9001)\n\n"
	switch {
	case e.solvable():
		msg += "Solve it in a browser, on any device:\n\n" +
			"  " + verifyPage(e.Token) + "\n\n" +
			"then run again with --hv-token " + e.Token + "\n" +
			"or with " + constants.HVTokenEnv + " set to it. Challenges expire: if that reports\n" +
			"9001 again, start over from the new page.\n\n"
	case e.Token != "":
		msg += "Proton offers only " + strings.Join(e.Methods, ", ") + ", which cannot be completed from here.\n\n"
	}
	return msg + "Proton challenges logins that look automated, most often from datacenter\n" +
		"or VPS addresses. Signing in once at https://account.proton.me from the\n" +
		"same network, or retrying from a residential connection, may also clear it."
}

// loginWithVerification signs in, and when Proton answers with a CAPTCHA and a
// person is at the terminal, sends them to the verification page and signs in
// again with the challenge once they have solved it. Anywhere else the
// CaptchaError tells them how to do the same across two runs.
func (c *Client) loginWithVerification() (*api.Session, error) {
	session, err := c.performFreshAuth()
	var hv *CaptchaError
	if !errors.As(err, &hv) || c.config.HVToken != "" || !hv.solvable() {
		return session, err
	}
	input, closeInput, inputErr := c.promptInput()
	if inputErr != nil {
		return nil, err
	}
	defer closeInput()
	if !term.IsTerminal(int(input.Fd())) {
		return nil, err
	}

	fmt.Printf("Proton wants to confirm you are human (code 9001). Solve the CAPTCHA\n"+
		"on this page, on any device:\n\n  %s\n\nPress Enter once it says you are verified: ", verifyPage(hv.Token))
	if _, readErr := bufio.NewReader(input).ReadString('\n'); readErr != nil {
		return nil, err
	}
	c.config.HVToken = hv.Token
	session, err = c.performFreshAuth()
	if errors.As(err, &hv) {
		return nil, fmt.Errorf("CAPTCHA not accepted by Proton (code 9001): solve it fully on the page, then run again")
	}
	return session, err
}

// submit2FA submits a 2FA code to upgrade the session with additional scopes (like VPN)
func (c *Client) submit2FA(session *api.Session, answer api.Body) ([]string, error) {
	req, err := api.NewRequest(http.MethodPost, c.config.APIURL+constants.TwoFAPath, answer, session)
	if err != nil {
		return nil, err
	}

	var twoFAResp struct {
		Code   int      `json:"Code"`
		Scopes []string `json:"Scopes"`
		Error  string   `json:"Error,omitempty"`
	}
	if err := api.Do(c.httpClient, req, &twoFAResp); err != nil {
		return nil, err
	}

	if twoFAResp.Code != CodeSuccess {
		if twoFAResp.Error != "" {
			return nil, fmt.Errorf("2FA failed (code %d): %s", twoFAResp.Code, twoFAResp.Error)
		}
		return nil, NewError(twoFAResp.Code)
	}

	return twoFAResp.Scopes, nil
}
