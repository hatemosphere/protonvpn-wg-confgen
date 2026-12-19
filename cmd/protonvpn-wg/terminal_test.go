package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	pwgapi "protonvpn-wg-confgen/internal/api"
	"protonvpn-wg-confgen/internal/auth"
	"protonvpn-wg-confgen/internal/constants"

	"github.com/ProtonMail/go-srp"
)

// TestInteractivePrompts runs the binary in a real terminal, a pty or a
// Windows pseudo console: terminal input is what differs most between
// platforms. The username and password must be read from it, the password
// without echo, and a full address typed at the prompt must be shortened like
// --username is.
func TestInteractivePrompts(t *testing.T) {
	usernames := make(chan string, 1)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == constants.AuthInfoPath {
			var body struct{ Username string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			usernames <- body.Username
		}
		_, _ = w.Write([]byte(`{"Code":2001}`))
	}))
	defer api.Close()

	term := startInTerminal(t, buildBinary(t), "--api-url", api.URL, "--no-session", "--list-configs")
	term.expect(t, "Username:")
	term.send(t, "alice@proton.me\r")
	term.expect(t, "Password:")
	time.Sleep(500 * time.Millisecond) // the prompt prints before echo is turned off
	term.send(t, "s3cret-pw\r")
	term.expect(t, "failed to get auth info")

	if strings.Contains(term.screen(), "s3cret-pw") {
		t.Error("the password was echoed")
	}
	select {
	case got := <-usernames:
		if got != "alice" {
			t.Errorf("username sent as %q, want alice", got)
		}
	default:
		t.Error("no auth info request")
	}
}

// TestCaptchaPrompt checks that a CAPTCHA at login sends the person to
// Proton's verification page, waits for them in the terminal and signs in
// again with the challenge.
func TestCaptchaPrompt(t *testing.T) {
	authInfo, err := os.ReadFile("../../test/parity/testdata/auth_info_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var replayed []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case constants.AuthInfoPath:
			_, _ = w.Write(authInfo)
		case constants.AuthPath:
			mu.Lock()
			replayed = append(replayed, r.Header.Get("x-pm-human-verification-token"))
			mu.Unlock()
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"Code":9001,"Details":{"HumanVerificationToken":"tok-123","HumanVerificationMethods":["captcha","email"]}}`))
		default:
			_, _ = w.Write([]byte(`{"Code":1000}`))
		}
	}))
	defer api.Close()

	term := startInTerminal(t, buildBinary(t), "--api-url", api.URL, "--username", "alice", "--password", "pw",
		"--no-session", "--list-configs")
	term.expect(t, "https://verify.proton.me/?methods=captcha&token=tok-123")
	term.expect(t, "Press Enter")
	term.send(t, "\r")
	term.expect(t, "still asks for a human verification")

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(replayed, []string{"", "tok-123"}) {
		t.Errorf("verification tokens sent = %q, want none then the challenge", replayed)
	}
}

// TestHeldSignInPrompt covers a sign-in Proton accepts but holds until a
// person verifies: the person is sent to the page the API names, and the
// session is released with the token and the recovery method it offered.
func TestHeldSignInPrompt(t *testing.T) {
	fake := newFakeSRP(t, "pw")
	var mu sync.Mutex
	var released []string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case constants.AuthInfoPath:
			_, _ = w.Write(fake.info)
		case constants.AuthPath:
			_, _ = w.Write(fake.answer(t, r))
		case constants.VPNInfoPath:
			if token := r.Header.Get("x-pm-human-verification-token"); token != "" {
				released = append(released, token, r.Header.Get("x-pm-human-verification-token-type"))
			}
			if len(released) == 0 {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"Code":9001,"Details":{"HumanVerificationToken":"tok-9",` +
					`"WebUrl":"https://verify.proton.me/?methods=ownership-email&token=tok-9"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"Code":1000,"VPN":{"MaxTier":2}}`))
		default:
			_, _ = w.Write([]byte(`{"Code":1000}`))
		}
	}))
	defer api.Close()

	term := startInTerminal(t, buildBinary(t), "--api-url", api.URL, "--username", "alice", "--password", "pw",
		"--no-session", "--list-configs")
	term.expect(t, "https://verify.proton.me/?methods=ownership-email&token=tok-9")
	term.expect(t, "Press Enter")
	term.send(t, "\r")
	term.expect(t, "No configurations found.")

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(released, []string{"tok-9", "ownership-email"}) {
		t.Errorf("released with %q, want the token and ownership-email", released)
	}
}

// TestHeldSignInRerun covers the run after a held sign-in that had no
// terminal to wait in: the session that run saved is released with
// --hv-token and --hv-type, without signing in again.
func TestHeldSignInRerun(t *testing.T) {
	bin := buildBinary(t) // before HOME moves, which go build uses too
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	held := &pwgapi.Session{UID: "uid", AccessToken: "token", RefreshToken: "refresh", ExpiresIn: 3600}
	if err := auth.NewSessionStore().Save(held, "alice", 0, nil); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var released []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == constants.AuthPath || r.URL.Path == constants.AuthInfoPath {
			t.Errorf("signed in again: %s", r.URL.Path)
		}
		if token := r.Header.Get("x-pm-human-verification-token"); token != "" {
			released = append(released, r.URL.Path, token, r.Header.Get("x-pm-human-verification-token-type"))
		}
		_, _ = w.Write([]byte(`{"Code":1000}`))
	}))
	defer srv.Close()

	out, err := exec.Command(bin, "--api-url", srv.URL, "--username", "alice", //nolint:gosec // test binary
		"--hv-token", "tok-9", "--hv-type", "ownership-email", "--list-configs").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "No configurations found.") {
		t.Fatalf("%v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(released, []string{constants.VPNInfoPath, "tok-9", "ownership-email"}) {
		t.Errorf("verification sent as %q, want once on %s", released, constants.VPNInfoPath)
	}
}

// fakeSRP answers /auth/info and /auth like Proton does for a password, so
// that a sign-in through the real SRP exchange succeeds.
type fakeSRP struct {
	info   []byte
	server *srp.Server
}

func newFakeSRP(t *testing.T, password string) *fakeSRP {
	t.Helper()
	raw, err := os.ReadFile("../../test/parity/testdata/auth_info_response.json")
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	modulus, _ := info["Modulus"].(string)
	saltB64, _ := info["Salt"].(string)
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		t.Fatal(err)
	}
	client, err := srp.NewAuthForVerifier([]byte(password), modulus, salt)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := client.GenerateVerifier(2048)
	if err != nil {
		t.Fatal(err)
	}
	server, err := srp.NewServerFromSigned(modulus, verifier, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ephemeral, err := server.GenerateChallenge()
	if err != nil {
		t.Fatal(err)
	}
	info["ServerEphemeral"] = base64.StdEncoding.EncodeToString(ephemeral)
	out, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeSRP{info: out, server: server}
}

func (f *fakeSRP) answer(t *testing.T, r *http.Request) []byte {
	var proof struct{ ClientEphemeral, ClientProof string }
	if err := json.NewDecoder(r.Body).Decode(&proof); err != nil {
		t.Error(err)
	}
	ephemeral, _ := base64.StdEncoding.DecodeString(proof.ClientEphemeral)
	clientProof, _ := base64.StdEncoding.DecodeString(proof.ClientProof)
	serverProof, err := f.server.VerifyProofs(ephemeral, clientProof)
	if err != nil {
		t.Error(err)
		return []byte(`{"Code":8002}`)
	}
	return []byte(`{"Code":1000,"UID":"uid","AccessToken":"token","RefreshToken":"refresh","Scopes":["vpn"],"ServerProof":"` +
		base64.StdEncoding.EncodeToString(serverProof) + `"}`)
}

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "pwg")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil { //nolint:gosec // test build into a temp dir
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

// terminal collects what the program prints to its terminal.
type terminal struct {
	mu    sync.Mutex
	out   bytes.Buffer
	input func(string) error
}

func (tm *terminal) Write(p []byte) (int, error) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return tm.out.Write(p)
}

func (tm *terminal) send(t *testing.T, s string) {
	t.Helper()
	if err := tm.input(s); err != nil {
		t.Fatal(err)
	}
}

// Escape sequences and whitespace go: a Windows pseudo console redraws text
// with cursor movements and may turn spaces into them.
var terminalNoise = regexp.MustCompile(`\x1b\[[0-9;?]*[\x20-\x2f]*[\x40-\x7e]|\x1b\][^\x07]*\x07|\s+`)

func (tm *terminal) screen() string {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	return terminalNoise.ReplaceAllString(tm.out.String(), "")
}

func (tm *terminal) expect(t *testing.T, s string) {
	t.Helper()
	want := terminalNoise.ReplaceAllString(s, "")
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if strings.Contains(tm.screen(), want) {
			return
		}
	}
	t.Fatalf("no %q on the terminal, got:\n%s", s, tm.out.String())
}
