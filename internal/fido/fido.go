// Package fido answers Proton's second-factor challenge with a USB security
// key, as the official Linux client does with python-fido2
// (proton/vpn/session/u2f.py). The key signs its authenticator data and the
// hash of a client data JSON written here, so no browser is involved.
package fido

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"strings"
	"time"

	"github.com/telesma-app/ctap/authenticator"
	hidkeys "github.com/telesma-app/ctap/backend/hid"
	"github.com/telesma-app/ctap/credential"
	"github.com/telesma-app/ctap/protocol"
	"github.com/telesma-app/ctap/transport"
)

// Assertion is what the key signed, in the parts Proton asks for back.
type Assertion struct {
	ClientData        []byte
	AuthenticatorData []byte
	Signature         []byte
	CredentialID      []byte
}

// Prompts reach the person holding the key. PIN is only asked when the key
// insists on one.
type Prompts struct {
	Touch func()
	PIN   func() (string, error)
}

// challenge is the part of Proton's AuthenticationOptions a sign-in uses.
type challenge struct {
	rpID             string
	challenge        []byte
	allow            [][]byte
	userVerification string
	timeout          time.Duration
}

// octets is a byte string written as an array of numbers, which is how Proton
// serialises the binary parts of a WebAuthn challenge.
type octets []byte

func (o *octets) UnmarshalJSON(b []byte) error {
	var numbers []uint8
	if err := json.Unmarshal(b, &numbers); err != nil {
		return err
	}
	*o = numbers
	return nil
}

func parse(options json.RawMessage) (challenge, error) {
	var doc struct {
		PublicKey struct {
			RPID             string `json:"rpId"`
			Challenge        octets `json:"challenge"`
			AllowCredentials []struct {
				ID octets `json:"id"`
			} `json:"allowCredentials"`
			UserVerification string `json:"userVerification"`
			Timeout          int    `json:"timeout"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(options, &doc); err != nil {
		return challenge{}, fmt.Errorf("unreadable security key challenge: %w", err)
	}
	key := doc.PublicKey
	c := challenge{
		rpID:             key.RPID,
		challenge:        key.Challenge,
		userVerification: key.UserVerification,
		timeout:          2 * time.Minute,
	}
	if key.Timeout > 0 {
		c.timeout = time.Duration(key.Timeout) * time.Millisecond
	}
	for _, cred := range key.AllowCredentials {
		if len(cred.ID) > 0 {
			c.allow = append(c.allow, cred.ID)
		}
	}
	if c.rpID == "" || len(c.challenge) == 0 || len(c.allow) == 0 {
		return challenge{}, errors.New("incomplete security key challenge from Proton")
	}
	return c, nil
}

// belongsTo is the check a browser makes before it lets a page use a key: the
// relying party must be the API host or a domain it sits under. Without it, a
// forged answer could have the key sign for any site it holds a credential for.
func (c *challenge) belongsTo(host string) error {
	rp := strings.ToLower(strings.TrimSuffix(c.rpID, "."))
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if strings.Contains(rp, ".") && (h == rp || strings.HasSuffix(h, "."+rp)) {
		return nil
	}
	return fmt.Errorf("refusing to use the security key for %q, which %q has no claim to", c.rpID, host)
}

// clientData is the JSON the key signs the hash of, written exactly as
// python-fido2 2.x writes it for the official client: compact, in this key
// order, with the origin it derives from the relying party.
func (c *challenge) clientData() []byte {
	return fmt.Appendf(nil, `{"type":"webauthn.get","challenge":%q,"origin":%q,"crossOrigin":false}`,
		base64.RawURLEncoding.EncodeToString(c.challenge), "https://"+c.rpID)
}

// Assert asks a security key to answer Proton's AuthenticationOptions.
// apiHost is the host the challenge came from.
func Assert(ctx context.Context, options json.RawMessage, apiHost string, p Prompts) (Assertion, error) {
	c, err := parse(options)
	if err != nil {
		return Assertion{}, err
	}
	if err := c.belongsTo(apiHost); err != nil {
		return Assertion{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	// Announced before the search: with several keys plugged in, picking one is
	// itself a touch.
	p.Touch()
	device, err := authenticator.Select(ctx, hidkeys.Enumerate)
	if err != nil {
		return Assertion{}, notFound(err)
	}
	defer func() { _ = device.Close() }()

	clientData := c.clientData()
	token, err := c.pinToken(ctx, device, p, false)
	if err != nil {
		return Assertion{}, err
	}
	a, err := c.assert(ctx, device, token, clientData)
	if errors.Is(err, errNeedsPIN) && token == nil {
		if token, err = c.pinToken(ctx, device, p, true); err != nil {
			return Assertion{}, err
		}
		a, err = c.assert(ctx, device, token, clientData)
	}
	return a, err
}

// pinToken gets a PIN token when Proton requires the person to be verified,
// the key is set to always verify, or it already refused without one. A key
// with no PIN set has nothing to ask for.
func (c *challenge) pinToken(ctx context.Context, device *authenticator.Device, p Prompts, refused bool) ([]byte, error) {
	info, err := device.GetInfo(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the security key: %w", err)
	}
	if !refused && c.userVerification != "required" && !info.Options[protocol.OptionAlwaysUv] {
		return nil, nil
	}
	if set, ok := info.Options[protocol.OptionClientPIN]; !ok || !set {
		if refused {
			return nil, errors.New("the security key requires verification but has no PIN set")
		}
		return nil, nil
	}
	pin, err := p.PIN()
	if err != nil {
		return nil, err
	}
	token, err := device.GetPinUvAuthTokenUsingPIN(ctx, pin, protocol.PermissionGetAssertion, c.rpID)
	if err != nil {
		return nil, answered(err)
	}
	return token, nil
}

func (c *challenge) assert(ctx context.Context, device *authenticator.Device, token, clientData []byte) (Assertion, error) {
	allow := make([]credential.PublicKeyCredentialDescriptor, 0, len(c.allow))
	for _, id := range c.allow {
		allow = append(allow, credential.PublicKeyCredentialDescriptor{Type: credential.PublicKeyCredentialTypePublicKey, ID: id})
	}
	for resp, err := range device.GetAssertion(ctx, token, c.rpID, clientData, allow, nil,
		map[protocol.Option]bool{protocol.OptionUserPresence: true}) {
		if err != nil {
			return Assertion{}, answered(err)
		}
		id := resp.Credential.ID
		// A key offered a single credential may answer without naming it.
		if len(id) == 0 && len(c.allow) == 1 {
			id = c.allow[0]
		}
		return Assertion{ClientData: clientData, AuthenticatorData: resp.AuthDataRaw, Signature: resp.Signature, CredentialID: id}, nil
	}
	return Assertion{}, errNoCredential
}

var (
	errNeedsPIN     = errors.New("the security key requires its PIN")
	errNoCredential = errors.New("this security key is not registered with the Proton account")
)

func notFound(err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errors.New("no security key was touched in time")
	}
	if errors.Is(err, fs.ErrPermission) || runtime.GOOS == "windows" {
		return fmt.Errorf("no security key could be opened: %w%s", err, permissionHint())
	}
	return errors.New("no security key found: plug in the key registered with your Proton account")
}

func permissionHint() string {
	if runtime.GOOS == "windows" {
		return "\nWindows lets only administrators reach a security key directly: run from an elevated terminal, or use an authenticator app code"
	}
	return "\nOn Linux, install your distribution's udev rules for FIDO keys (the libfido2 or u2f-udev package)"
}

// answered turns what the key said into a sentence for the person.
func answered(err error) error {
	if errors.Is(err, authenticator.ErrPinUvAuthTokenRequired) {
		return errNeedsPIN
	}
	var status *transport.CTAPError
	if !errors.As(err, &status) {
		return err
	}
	// Only the statuses a person can act on get a sentence.
	//exhaustive:ignore
	switch status.StatusCode {
	case transport.CTAP2_ERR_NO_CREDENTIALS:
		return errNoCredential
	case transport.CTAP2_ERR_OPERATION_DENIED, transport.CTAP2_ERR_ACTION_TIMEOUT, transport.CTAP1_ERR_TIMEOUT:
		return errors.New("the security key was not touched")
	case transport.CTAP2_ERR_PUAT_REQUIRED:
		return errNeedsPIN
	case transport.CTAP2_ERR_PIN_INVALID:
		return errors.New("wrong security key PIN")
	case transport.CTAP2_ERR_PIN_BLOCKED, transport.CTAP2_ERR_PIN_AUTH_BLOCKED, transport.CTAP2_ERR_UV_BLOCKED:
		return errors.New("the security key is locked after too many wrong PINs")
	default:
		return err
	}
}
