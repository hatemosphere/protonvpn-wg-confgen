package auth

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"protonvpn-wg-confgen/internal/api"
	"protonvpn-wg-confgen/internal/config"
	"protonvpn-wg-confgen/internal/fido"
	"protonvpn-wg-confgen/internal/vpn"
)

// The goldens are raw requests recorded from Proton's own packages, see
// test/parity/official.py. These tests run the same calls through this client
// against a raw socket and require the bytes to match.
const (
	goldenDir  = "../../test/parity/testdata"
	parityUser = "parityuser"
	// The StatusID test/parity/official.py puts in place of the live one.
	statusID = "00000000-0000-0000-0000-000000000000"
	// The refresh token test/parity/official.py gives its sessions.
	refreshValue = "REFRESHVALUE"
)

// recorder is a raw TCP server: it keeps every request exactly as received and
// answers like the mock the goldens were recorded against.
type recorder struct {
	listener net.Listener
	mu       sync.Mutex
	requests [][]byte

	// binaryStatus turns on the feature flag that selects the v2 server list.
	binaryStatus bool
}

func newRecorder(t *testing.T, binaryStatus bool) *recorder {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{listener: listener, binaryStatus: binaryStatus}
	t.Cleanup(func() { _ = listener.Close() })

	authInfo, err := os.ReadFile(filepath.Join(goldenDir, "auth_info_response.json"))
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			r.serve(conn, authInfo)
		}
	}()
	return r
}

func (r *recorder) serve(conn net.Conn, authInfo []byte) {
	defer func() { _ = conn.Close() }()

	// Tee what the HTTP parser consumes, so the raw bytes survive parsing.
	var raw bytes.Buffer
	req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(conn, &raw)))
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, req.Body)

	r.mu.Lock()
	r.requests = append(r.requests, bytes.Clone(raw.Bytes()))
	r.mu.Unlock()

	status, payload := "200 OK", []byte(`{"Code": 1000}`)
	switch req.URL.Path {
	case "/feature/v2/frontend":
		payload = fmt.Appendf(nil, `{"Code": 1000, "toggles": [{"name": "BinaryServerStatus", "enabled": %t}]}`, r.binaryStatus)
	case "/vpn/v2/logicals":
		payload = []byte(`{"Code": 1000, "StatusID": "` + statusID + `", "LogicalServers": []}`)
	case "/vpn/v2/status/" + statusID + "/binary":
		payload = []byte{1, 0, 0, 0}
	case "/auth/info":
		payload = authInfo
	case "/auth":
		status, payload = "422 Unprocessable Entity", []byte(`{"Code": 8002, "Error": "Incorrect login credentials. Please try again"}`)
	case "/auth/2fa":
		payload = []byte(`{"Code": 1000, "Scopes": ["vpn"]}`)
	case "/vpn/v1/location":
		// A documentation address: the netzone header derived from it then
		// matches the scrubbed value in the goldens.
		payload = []byte(`{"Code": 1000, "IP": "192.0.2.77", "Lat": 47.37, "Long": 8.54, "Country": "CH"}`)
	case "/auth/refresh":
		payload = []byte(`{"Code": 1000, "AccessToken": "TOKEN2", "RefreshToken": "REFRESH2", "Scopes": ["vpn"]}`)
	}
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", status, len(payload), payload)
}

func (r *recorder) url() string { return "http://" + r.listener.Addr().String() }

func (r *recorder) take(t *testing.T, n int) [][]byte {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.requests) != n {
		t.Fatalf("recorded %d requests, want %d", len(r.requests), n)
	}
	out := r.requests
	r.requests = nil
	return out
}

var (
	hostLine     = regexp.MustCompile(`(?m)^Host: 127\.0\.0\.1:\d+\r$`)
	timezoneLine = regexp.MustCompile(`(?m)^x-pm-timezone: [^\r]*\r\n`)
	archSuffix   = regexp.MustCompile(`(?m)^(x-pm-appversion: [^+\r]+\+)[^\r]+\r$`)
	srpValue     = regexp.MustCompile(`"(ClientEphemeral|ClientProof|ClientPublicKey)": "([^"]*)"`)
)

// normalize removes what legitimately differs between two runs: the port, the
// machine's timezone and CPU, and freshly generated SRP values and keys. Those
// keep their length, so Content-Length is still compared.
func normalize(raw []byte, hasTimezone bool) string {
	s := hostLine.ReplaceAllString(string(raw), "Host: 127.0.0.1:PORT\r")
	s = archSuffix.ReplaceAllString(s, "${1}ARCH\r")
	if hasTimezone {
		s = timezoneLine.ReplaceAllString(s, "x-pm-timezone: ZONE\r\n")
	} else {
		s = timezoneLine.ReplaceAllString(s, "")
	}
	return srpValue.ReplaceAllStringFunc(s, func(m string) string {
		parts := srpValue.FindStringSubmatch(m)
		return `"` + parts[1] + `": "<` + strconv.Itoa(len(parts[2])) + ` chars>"`
	})
}

// systemHasTimezone reports whether this machine can resolve a timezone name.
// The official client omits the header when it cannot, and so does this one.
func systemHasTimezone() bool {
	path, err := filepath.EvalSymlinks("/etc/localtime")
	return err == nil && strings.Contains(filepath.ToSlash(path), "zoneinfo/")
}

// establishedSession is a logged-in session with the tokens
// test/parity/official.py gives its sessions.
func establishedSession() *api.Session {
	return &api.Session{UID: "UIDVALUE", AccessToken: "TOKENVALUE", RefreshToken: refreshValue}
}

func assertGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join(goldenDir, name+".http")) //nolint:gosec // G304: fixed testdata path
	if err != nil {
		t.Fatal(err)
	}
	hasTimezone := systemHasTimezone()
	if g, w := normalize(got, hasTimezone), normalize(want, hasTimezone); g != w {
		t.Errorf("%s differs from the official client\n got: %q\nwant: %q", name, g, w)
	}
}

// TestLoginMatchesOfficialClient covers a fresh password login: the transport
// probe, the SRP parameters request and the SRP proof.
func TestLoginMatchesOfficialClient(t *testing.T) {
	rec := newRecorder(t, false)
	cfg := &config.Config{APIURL: rec.url(), Username: parityUser, Password: "parity-password", NoSession: true}

	if _, err := NewClient(cfg).Authenticate(); err == nil {
		t.Fatal("the mock rejects the password, login should fail")
	}

	requests := rec.take(t, 3)
	for i, name := range []string{"ping", "auth_info", "auth"} {
		assertGolden(t, name, requests[i])
	}
}

// TestVerificationMatchesOfficialClient covers a sign-in carrying a human
// verification completed in a browser, and the release of a session Proton
// held for one.
func TestVerificationMatchesOfficialClient(t *testing.T) {
	rec := newRecorder(t, false)
	cfg := &config.Config{APIURL: rec.url(), Username: parityUser, Password: "parity-password", NoSession: true,
		HVToken: "hv-token", HVType: "ownership-email,ownership-sms"}
	if _, err := NewClient(cfg).Authenticate(); err == nil {
		t.Fatal("the mock rejects the password, login should fail")
	}
	assertGolden(t, "auth_hv", rec.take(t, 3)[2])

	if err := NewClient(cfg).release(establishedSession(), "hv-token", "captcha"); err != nil {
		t.Fatal(err)
	}
	assertGolden(t, "hv_release", rec.take(t, 1)[0])
}

// TestAuthenticatedRequestsMatchOfficialClient covers an established session:
// the server listing with its location and feature flag lookups, the 2FA
// submission and the token refresh.
func TestAuthenticatedRequestsMatchOfficialClient(t *testing.T) {
	rec := newRecorder(t, false)
	cfg := &config.Config{APIURL: rec.url(), Username: parityUser, NoSession: true}
	session := establishedSession()
	client := NewClient(cfg)

	if _, err := vpn.NewClient(cfg, session).GetServers(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.submit2FA(session, api.Body{{Key: "TwoFactorCode", Value: "123456"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := RefreshSession(client.httpClient, cfg.APIURL, session); err != nil {
		t.Fatal(err)
	}

	requests := rec.take(t, 5)
	for i, name := range []string{"sync_location", "sync_features", "sync_logicals", "auth_2fa", "auth_refresh"} {
		assertGolden(t, name, requests[i])
	}
}

// TestSecurityKeyAnswerMatchesOfficialClient covers the /auth/2fa answer to a
// security key challenge, with the fixed assertion test/parity/official.py
// hands the official client.
func TestSecurityKeyAnswerMatchesOfficialClient(t *testing.T) {
	var challenge struct{ AuthenticationOptions json.RawMessage }
	raw, err := os.ReadFile(filepath.Join(goldenDir, "fido2_challenge.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &challenge); err != nil {
		t.Fatal(err)
	}
	clientData, err := os.ReadFile(filepath.Join(goldenDir, "fido2_client_data.json"))
	if err != nil {
		t.Fatal(err)
	}
	seq := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(i)
		}
		return b
	}
	answer, err := fido2Answer(challenge.AuthenticationOptions, &fido.Assertion{
		ClientData:        clientData,
		AuthenticatorData: seq(37),
		Signature:         seq(70),
		CredentialID:      []byte{7, 60, 113, 166, 219, 16, 69, 122, 175, 228, 25, 78, 131, 184, 237, 34},
	})
	if err != nil {
		t.Fatal(err)
	}

	rec := newRecorder(t, false)
	cfg := &config.Config{APIURL: rec.url(), Username: parityUser, NoSession: true}
	session := establishedSession()
	if _, err := NewClient(cfg).submit2FA(session, answer); err != nil {
		t.Fatal(err)
	}
	assertGolden(t, "auth_2fa_fido2", rec.take(t, 1)[0])
}

// TestPostLoginSyncMatchesOfficialClient covers what follows a successful
// login, with each server list. The official client issues four requests
// concurrently and then the rest in a fixed order, which the order files record.
func TestPostLoginSyncMatchesOfficialClient(t *testing.T) {
	for _, tc := range []struct {
		order        string
		binaryStatus bool
	}{
		{"sync_order.txt", false},
		{"sync_order_v2.txt", true},
	} {
		t.Run(tc.order, func(t *testing.T) {
			rec := newRecorder(t, tc.binaryStatus)
			cfg := &config.Config{APIURL: rec.url(), Username: parityUser, NoSession: true}
			session := establishedSession()

			if _, err := vpn.NewClient(cfg, session).SyncSession(); err != nil {
				t.Fatal(err)
			}

			order, err := os.ReadFile(filepath.Join(goldenDir, tc.order))
			if err != nil {
				t.Fatal(err)
			}
			names := strings.Fields(string(order))
			requests := rec.take(t, len(names))

			byPath := map[string]string{
				"/vpn/v2":                                "sync_vpn_info",
				"/vpn/v1/certificate":                    "sync_certificate",
				"/vpn/v1/location":                       "sync_location",
				"/vpn/v2/clientconfig":                   "sync_clientconfig",
				"/feature/v2/frontend":                   "sync_features",
				"/vpn/v1/logicals":                       "sync_logicals",
				"/vpn/v2/logicals":                       "sync_logicals_v2",
				"/vpn/v2/status/" + statusID + "/binary": "sync_status_v2",
				"/core/v4/notifications":                 "sync_notifications",
			}
			const concurrent = 4
			got := make([]string, 0, len(requests))
			for _, raw := range requests {
				target := strings.Fields(string(raw))[1]
				path, _, _ := strings.Cut(target, "?")
				name, ok := byPath[path]
				if !ok {
					t.Fatalf("unexpected request to %s", target)
				}
				assertGolden(t, name, raw)
				got = append(got, name)
			}

			// The concurrent batch may arrive in any order; what follows may not.
			slices.Sort(got[:concurrent])
			if !slices.Equal(got, names) {
				t.Errorf("request order\n got: %v\nwant: %v", got, names)
			}
		})
	}
}
