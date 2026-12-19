package cloudflare

import "testing"

func TestClientIsolation(t *testing.T) {
	first, second := "first", "second"
	a := MakeApiClient(&first).GetConfig()
	b := MakeApiClient(&second).GetConfig()
	if a.DefaultHeader["Authorization"] != "Bearer first" ||
		b.DefaultHeader["Authorization"] != "Bearer second" ||
		apiClient.GetConfig().DefaultHeader["Authorization"] != "" {
		t.Fatal("clients share authorization headers")
	}
	if a.HTTPClient.Timeout <= 0 {
		t.Fatal("missing HTTP timeout")
	}
}
