package update

import (
	"slices"
	"testing"

	"github.com/ViRb3/wgcf/v2/cloudflare"
)

func TestPlanActions(t *testing.T) {
	got, err := planActions([]string{"a", "a"}, []string{"b"}, []string{"c"})
	want := []deviceAction{{"remove", "a"}, {"deactivate", "b"}, {"activate", "c"}}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("actions = %v, error = %v", got, err)
	}
	if validateDevices(got, []cloudflare.BoundDevice{{Id: "a"}, {Id: "b"}}) == nil {
		t.Fatal("accepted missing device")
	}
	if _, err := planActions(nil, []string{"a"}, []string{"a"}); err == nil {
		t.Fatal("accepted conflicting actions")
	}
}
