package wireguard

import (
	"strings"
	"testing"
)

func TestGenerateProfileAWG(t *testing.T) {
	result, err := generateProfile(&ProfileData{
		PrivateKey: "1",
		Address1:   "2",
		Address2:   "3",
		PublicKey:  "4",
		Endpoint:   "example.org:443",
		Amnezia: &AmneziaConfig{
			Version: AWG2,
			Jc:      4, Jmin: 40, Jmax: 70,
			S1: 0, S2: 0, S3: 0, S4: 0,
			H1: "1", H2: "2", H3: "3", H4: "4",
			I1: "<r 32>",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"Jc = 4",
		"Jmin = 40",
		"Jmax = 70",
		"S1 = 0",
		"H1 = 1",
		"I1 = <r 32>",
		"Endpoint = example.org:443",
	} {
		if !strings.Contains(result, want) {
			t.Fatalf("generated profile does not contain %q:\n%s", want, result)
		}
	}
}

func TestGenerateProfileWithoutAWG(t *testing.T) {
	result, err := generateProfile(&ProfileData{
		PrivateKey: "1", Address1: "2", Address2: "3",
		PublicKey: "4", Endpoint: "example.org:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result, "Jc =") {
		t.Fatal("plain profile unexpectedly contains AWG settings")
	}
}

func TestProfileOptions(t *testing.T) {
	for _, endpoint := range []string{"invalid", ":1", "host:0", "host:65536", "host:abc", "bad host:80"} {
		if ValidateEndpoint(endpoint) == nil {
			t.Errorf("accepted %q", endpoint)
		}
	}
	for _, endpoint := range []string{"[::1]:1", "example.org:443", "127.0.0.1:65535"} {
		result, err := generateProfile(&ProfileData{Endpoint: endpoint})
		if err != nil || !strings.Contains(result, "MTU = 1420") {
			t.Errorf("default MTU for %q: %v", endpoint, err)
		}
	}
	for _, mtu := range []int{-1, 1279, 65536} {
		if _, err := generateProfile(&ProfileData{Endpoint: "example.org:443", MTU: mtu}); err == nil {
			t.Errorf("accepted MTU %d", mtu)
		}
	}
}
