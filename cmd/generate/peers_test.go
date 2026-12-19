package generate

import (
	"testing"

	"github.com/ViRb3/wgcf/v2/cloudflare"
	"github.com/ViRb3/wgcf/v2/openapi"
)

func TestValidatePeers(t *testing.T) {
	device := &cloudflare.SourceDevice{}
	if validatePeers(nil) == nil || validatePeers(device) == nil {
		t.Fatal("accepted missing peer")
	}
	device.Config.Peers = []openapi.Peer{{}}
	if err := validatePeers(device); err != nil {
		t.Fatal(err)
	}
}
