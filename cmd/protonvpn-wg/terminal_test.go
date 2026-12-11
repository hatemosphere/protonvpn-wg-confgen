package main

import (
	"bytes"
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

	"protonvpn-wg-confgen/internal/constants"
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
	term.expect(t, "CAPTCHA not accepted")

	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(replayed, []string{"", "tok-123"}) {
		t.Errorf("verification tokens sent = %q, want none then the challenge", replayed)
	}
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
