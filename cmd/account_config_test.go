package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ViRb3/wgcf/v2/cmd/generate"
	"github.com/spf13/viper"
)

func TestAccountConfigErrors(t *testing.T) {
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "account.toml")
	viper.SetConfigFile(path)
	if err := readAccountConfig(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("device_id = ["), 0600); err != nil {
		t.Fatal(err)
	}
	if readAccountConfig() == nil {
		t.Fatal("broken TOML was ignored")
	}
}

func TestGenerateConfigFlags(t *testing.T) {
	if generate.Cmd.InheritedFlags().Lookup("config") != RootCmd.PersistentFlags().Lookup("config") ||
		generate.Cmd.PersistentFlags().Lookup("awg-config") == nil {
		t.Fatal("generate must inherit the account flag and expose its own AWG flag")
	}
}
