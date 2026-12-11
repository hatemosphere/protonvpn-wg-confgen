package fido

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
)

func fixture(t *testing.T) challenge {
	t.Helper()
	raw, err := os.ReadFile("../../test/parity/testdata/fido2_challenge.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ AuthenticationOptions json.RawMessage }
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	c, err := parse(doc.AuthenticationOptions)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestClientDataMatchesOfficialClient checks the signed client data is byte
// for byte what python-fido2 writes for the official client: Proton verifies
// the signature over its hash.
func TestClientDataMatchesOfficialClient(t *testing.T) {
	want, err := os.ReadFile("../../test/parity/testdata/fido2_client_data.json")
	if err != nil {
		t.Fatal(err)
	}
	c := fixture(t)
	if got := c.clientData(); !bytes.Equal(got, want) {
		t.Errorf("client data\n got: %s\nwant: %s", got, want)
	}
}

// TestBelongsTo checks the key is only used for a relying party the API host
// sits under, the check a browser would make.
func TestBelongsTo(t *testing.T) {
	c := fixture(t) // rpId proton.me
	for host, ok := range map[string]bool{
		"vpn-api.proton.me": true,
		"proton.me":         true,
		"PROTON.ME.":        true,
		"notproton.me":      false,
		"proton.me.evil.io": false,
		"127.0.0.1":         false,
	} {
		if err := c.belongsTo(host); (err == nil) != ok {
			t.Errorf("belongsTo(%q) = %v, want ok=%v", host, err, ok)
		}
	}
	if err := (&challenge{rpID: "me"}).belongsTo("proton.me"); err == nil {
		t.Error("a bare top-level domain must not be accepted as the relying party")
	}
}
