package cmd

import (
	"errors"
	"log"
	"os"

	"github.com/ViRb3/wgcf/v2/cmd/generate"
	"github.com/ViRb3/wgcf/v2/cmd/register"
	. "github.com/ViRb3/wgcf/v2/cmd/shared"
	"github.com/ViRb3/wgcf/v2/cmd/status"
	"github.com/ViRb3/wgcf/v2/cmd/trace"
	"github.com/ViRb3/wgcf/v2/cmd/update"
	"github.com/ViRb3/wgcf/v2/config"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var cfgFile string

var RootCmd = &cobra.Command{
	Use:   "wgcf",
	Short: "WireGuard Cloudflare Warp utility",
	Long: FormatMessage("", `
wgcf is a utility for Cloudflare Warp that allows you to create and
manage accounts, assign license keys, and generate WireGuard profiles.
Project website: https://github.com/ViRb3/wgcf`),
	Run: func(cmd *cobra.Command, args []string) {
		if err := cmd.Help(); err != nil {
			log.Fatalf("%+v\n", err)
		}
	},
}

func Execute() error {
	return RootCmd.Execute()
}

func init() {
	cobra.OnInitialize(initConfig)
	RootCmd.PersistentFlags().StringVar(&cfgFile, "config", "wgcf-account.toml", "Configuration file")
	RootCmd.AddCommand(register.Cmd)
	RootCmd.AddCommand(update.Cmd)
	RootCmd.AddCommand(generate.Cmd)
	RootCmd.AddCommand(status.Cmd)
	RootCmd.AddCommand(trace.Cmd)
}

func initConfig() {
	initConfigDefaults()
	viper.SetConfigFile(cfgFile)
	viper.SetEnvPrefix("WGCF")
	viper.AutomaticEnv()
	if err := readAccountConfig(); err != nil {
		log.Fatalf("Cannot read account file %q: %v", cfgFile, err)
	}
}

func readAccountConfig() error {
	err := viper.ReadInConfig()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		log.Println("Using config file:", viper.ConfigFileUsed())
	}
	return err
}

func initConfigDefaults() {
	viper.SetDefault(config.DeviceId, "")
	viper.SetDefault(config.AccessToken, "")
	viper.SetDefault(config.PrivateKey, "")
	viper.SetDefault(config.LicenseKey, "")
}
