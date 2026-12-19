package vpn

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ProtonVPN/go-vpn-lib/ed25519"

	"protonvpn-wg-confgen/internal/api"
	"protonvpn-wg-confgen/internal/config"
	"protonvpn-wg-confgen/internal/constants"
)

func TestCertificateNetShield(t *testing.T) {
	for level := range 3 {
		for _, renew := range []bool{false, true} {
			t.Run(fmt.Sprintf("level=%d/renew=%t", level, renew), func(t *testing.T) {
				var got struct {
					Features map[string]any
					Renew    bool
				}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
					}
					_, _ = w.Write([]byte(`{"Code":1000}`))
				}))
				defer srv.Close()
				client := NewClient(&config.Config{APIURL: srv.URL, Duration: "365d", NetShield: level, PortForwarding: true}, nil)
				key, err := ed25519.NewKeyPair()
				if err != nil {
					t.Fatal(err)
				}
				if renew {
					_, err = client.RenewCertificate("test-public-key", "test-device", nil)
				} else {
					_, err = client.GetCertificate(key)
				}
				if err != nil {
					t.Fatal(err)
				}
				if got.Features["NetShieldLevel"] != float64(level) || got.Features["PortForwarding"] != true || got.Renew != renew {
					t.Fatalf("unexpected certificate features: %+v", got)
				}
			})
		}
	}
}

func TestCertificateFeatures(t *testing.T) {
	tests := []struct {
		name               string
		cfg                config.Config
		wantRandomNAT      bool
		wantPortForwarding bool
	}{
		{
			name:          "strict NAT by default",
			wantRandomNAT: true,
		},
		{
			name:          "moderate NAT disables random NAT",
			cfg:           config.Config{ModerateNAT: true},
			wantRandomNAT: false,
		},
		{
			name:               "port forwarding",
			cfg:                config.Config{PortForwarding: true},
			wantRandomNAT:      true,
			wantPortForwarding: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := NewClient(&tt.cfg, nil)
			features := client.certificateFeatures()

			if got := features["RandomNAT"]; got != tt.wantRandomNAT {
				t.Errorf("RandomNAT = %v, want %v", got, tt.wantRandomNAT)
			}
			if got := features["PortForwarding"]; got != tt.wantPortForwarding {
				t.Errorf("PortForwarding = %v, want %v", got, tt.wantPortForwarding)
			}
		})
	}
}

// TestRenewalPreservesFeatures pins the renew contract: the certificate's
// reported features are kept and translated back into request form, and only
// flags given explicitly on the command line override them.
func TestRenewalPreservesFeatures(t *testing.T) {
	// A cert created with NetShield 2, Moderate NAT on (RandomNAT false), port
	// forwarding on, accelerator off - every value differs from the flag default.
	current := api.CertFeaturesSent{featNetShield: float64(2), featRandomNAT: false, featPortForwarding: true, featSplitTCP: false}

	tests := []struct {
		name    string
		cfg     config.Config
		current api.CertFeaturesSent
		want    map[string]any
	}{
		{
			// Flag defaults would say NetShield 0 / RandomNAT true / PF off /
			// SplitTCP on; none may leak through when nothing was passed.
			name:    "nothing explicit keeps the certificate as is",
			cfg:     config.Config{EnableAccelerator: true},
			current: current,
			want:    map[string]any{featNetShield: float64(2), featRandomNAT: false, featPortForwarding: true, featSplitTCP: false},
		},
		{
			name:    "explicit flag overrides only that feature",
			cfg:     config.Config{EnableAccelerator: true, NetShield: 0, Explicit: map[string]bool{"netshield": true}},
			current: current,
			want:    map[string]any{featNetShield: 0, featRandomNAT: false, featPortForwarding: true, featSplitTCP: false},
		},
		{
			name:    "explicit moderate-nat off flips RandomNAT back on",
			cfg:     config.Config{EnableAccelerator: true, ModerateNAT: false, Explicit: map[string]bool{"moderate-nat": true}},
			current: current,
			want:    map[string]any{featNetShield: float64(2), featRandomNAT: true, featPortForwarding: true, featSplitTCP: false},
		},
		{
			name:    "no reported features falls back to flags",
			cfg:     config.Config{EnableAccelerator: true, NetShield: 1, PortForwarding: true},
			current: nil,
			want:    map[string]any{featNetShield: 1, featRandomNAT: true, featPortForwarding: true, featSplitTCP: true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewClient(&tt.cfg, nil).renewalFeatures(tt.current)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("%s = %v, want %v", k, got[k], v)
				}
			}
		})
	}
}

// TestRevokeCertificate pins the request and the one trap in the response: the
// API reports success with a zero count when no certificate matched.
func TestRevokeCertificate(t *testing.T) {
	for _, tt := range []struct {
		name    string
		reply   string
		wantErr bool
	}{
		{"revoked", `{"Code":1000,"Count":1}`, false},
		{"nothing matched", `{"Code":1000,"Count":0}`, true},
		{"api error", `{"Code":2000,"Error":"nope"}`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var method, path, body string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				method, path, body = r.Method, r.URL.Path, string(raw)
				_, _ = w.Write([]byte(tt.reply))
			}))
			defer srv.Close()

			err := NewClient(&config.Config{APIURL: srv.URL}, &api.Session{}).RevokeCertificate("12345")
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr %v", err, tt.wantErr)
			}
			if method != http.MethodDelete || path != "/vpn/v1/certificate" || body != `{"SerialNumber": "12345"}` {
				t.Errorf("request = %s %s %s", method, path, body)
			}
		})
	}
}

// TestListCertificatesFilter checks which certificates each listing asks for.
func TestListCertificatesFilter(t *testing.T) {
	for withSessions, want := range map[bool]string{false: "Mode=persistent&Limit=50", true: "WithSessions=1&Limit=50"} {
		var query string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			query = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"Code":1000,"Certificates":[]}`))
		}))
		if _, err := NewClient(&config.Config{APIURL: srv.URL}, &api.Session{}).ListCertificates(withSessions); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if query != want {
			t.Errorf("withSessions=%v: query = %q, want %q", withSessions, query, want)
		}
	}
}

// TestApplyLoads checks the mapping _convert_load does in the official client:
// only enabled and visible servers are online, and servers that are not
// autoconnectable rank behind every one that is.
func TestApplyLoads(t *testing.T) {
	servers := make([]api.LogicalServer, 3)
	for i := range servers {
		servers[i].StatusReference.Index = uint32(i)
		servers[i].ExitCountry = "CH"
	}
	status := []byte{
		1, 0, 0, 0,
		7, 30, 0, 0, 0, 0, // enabled, visible, autoconnectable
		3, 40, 0, 0, 0, 0, // enabled, visible
		5, 50, 0, 0, 0, 0, // enabled, autoconnectable, hidden
	}
	lat, long := float32(47.37), float32(8.54)
	if err := applyLoads(servers, status, &location{Lat: &lat, Long: &long, Country: "CH"}); err != nil {
		t.Fatal(err)
	}

	for i, want := range []struct {
		status, load int
		penalized    bool
	}{
		{1, 30, false},
		{1, 40, true},
		{0, 50, true}, // the scoring library already sinks hidden servers
	} {
		s := servers[i]
		if s.Status != want.status || s.Load != want.load || (s.Score >= 1000) != want.penalized {
			t.Errorf("server %d: status %d, load %d, score %v; want status %d, load %d, penalized %t",
				i, s.Status, s.Load, s.Score, want.status, want.load, want.penalized)
		}
	}
}

// The login certificate the official client requests is never used here, so
// it must not stay on the account; the account's tier comes along.
func TestSyncSession(t *testing.T) {
	var revoked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/vpn/v2":
			_, _ = w.Write([]byte(`{"Code":1000,"VPN":{"MaxTier":0}}`))
		case r.URL.Path == constants.CertificatePath && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"Code":1000,"SerialNumber":"42"}`))
		case r.URL.Path == constants.CertificatePath && r.Method == http.MethodDelete:
			var body struct{ SerialNumber string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			revoked = body.SerialNumber
			_, _ = w.Write([]byte(`{"Code":1000,"Count":1}`))
		default:
			_, _ = w.Write([]byte(`{"Code":1000}`))
		}
	}))
	defer srv.Close()

	tier, err := NewClient(&config.Config{APIURL: srv.URL}, &api.Session{UID: "uid", AccessToken: "token"}).SyncSession()
	if err != nil {
		t.Fatal(err)
	}
	if tier == nil || *tier != 0 {
		t.Errorf("tier = %v, want 0", tier)
	}
	if revoked != "42" {
		t.Errorf("revoked %q, want the login certificate 42", revoked)
	}
}
