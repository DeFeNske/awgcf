package register

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ViRb3/wgcf/v2/cmd/shared"
	"github.com/spf13/viper"
)

func TestRegisterPreservesIncompleteAccount(t *testing.T) {
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "account.toml")
	const original = "device_id = 'partial'"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(path)
	if err := registerAccount(); !errors.Is(err, shared.ErrExistingAccount) {
		t.Fatalf("expected existing account error, got %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != original {
		t.Fatal("existing account changed")
	}
}
