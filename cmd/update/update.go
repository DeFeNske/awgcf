package update

import (
	"log"
	"slices"

	"github.com/ViRb3/wgcf/v2/cloudflare"
	. "github.com/ViRb3/wgcf/v2/cmd/shared"
	"github.com/ViRb3/wgcf/v2/config"
	"github.com/cockroachdb/errors"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var deviceName string
var licenseKey string
var removeDevices []string
var deactivateDevices []string
var activateDevices []string

var shortMsg = "Updates the current Cloudflare Warp account, preparing it for connection"

var Cmd = &cobra.Command{
	Use:   "update",
	Short: shortMsg,
	Long: FormatMessage(shortMsg, `
If a new/different license key is provided, the current device will be bound to the new key and its parent account. 
Please note that there is a maximum limit of 5 active devices linked to the same account at a given time.`),
	Run: func(cmd *cobra.Command, args []string) {
		RunCommandFatal(updateAccount)
	},
}

func init() {
	Cmd.PersistentFlags().StringVarP(&deviceName, "name", "n", "", "Update this device's name")
	Cmd.PersistentFlags().StringVarP(&licenseKey, "license-key", "l", "", "Update this device's license key")
	Cmd.PersistentFlags().StringSliceVar(&removeDevices, "remove", []string{}, "Remove devices by their ID (can be used multiple times)")
	Cmd.PersistentFlags().StringSliceVar(&deactivateDevices, "deactivate", []string{}, "Deactivate devices by their ID (can be used multiple times)")
	Cmd.PersistentFlags().StringSliceVar(&activateDevices, "activate", []string{}, "Activate devices by their ID (can be used multiple times)")
}

func updateAccount() error {
	if err := EnsureConfigValidAccount(); err != nil {
		return errors.WithStack(err)
	}

	actions, err := planActions(removeDevices, deactivateDevices, activateDevices)
	if err != nil {
		return err
	}

	ctx := CreateContext()
	if licenseKey != "" {
		ctx.LicenseKey = licenseKey
	}

	account, err := cloudflare.GetAccount(ctx)
	if err != nil {
		return errors.WithStack(err)
	}
	if account.License != ctx.LicenseKey {
		log.Println("Updated license key detected, re-binding device to new account")
		if _, err := cloudflare.UpdateLicenseKey(ctx); err != nil {
			return errors.WithStack(err)
		}
		viper.Set(config.LicenseKey, ctx.LicenseKey)
		if err := viper.WriteConfig(); err != nil {
			return errors.WithStack(err)
		}
	}

	boundDevices, err := cloudflare.GetBoundDevices(ctx)
	if err != nil {
		return errors.WithStack(err)
	}
	if err := validateDevices(actions, boundDevices); err != nil {
		return err
	}
	boundDevice, err := cloudflare.FindDevice(boundDevices, ctx.DeviceId)
	if err != nil {
		return errors.WithStack(err)
	}
	if boundDevice.Name == nil || (deviceName != "" && deviceName != *boundDevice.Name) {
		log.Println("Setting device name")
		if _, err := SetDeviceName(ctx, deviceName); err != nil {
			return errors.WithStack(err)
		}
	}

	for _, action := range actions {
		log.Printf("%s device: %s", action.kind, action.id)
		if action.kind == "remove" {
			err = cloudflare.DeleteBoundDevice(ctx, action.id)
		} else {
			_, err = cloudflare.UpdateSourceBoundDeviceActive(ctx, action.id, action.kind == "activate")
		}
		if err != nil {
			return errors.WithStack(err)
		}
	}

	// refresh in case e.g. account type changed
	account, err = cloudflare.GetAccount(ctx)
	if err != nil {
		return errors.WithStack(err)
	}
	boundDevices, err = cloudflare.GetBoundDevices(ctx)
	if err != nil {
		return errors.WithStack(err)
	}

	PrintAccountDetails(account, boundDevices)

	log.Println("Successfully updated Cloudflare Warp account")
	return nil
}

type deviceAction struct {
	kind string
	id   string
}

func planActions(remove, deactivate, activate []string) ([]deviceAction, error) {
	var actions []deviceAction
	seen := make(map[string]string)
	for _, group := range []struct {
		kind string
		ids  []string
	}{
		{"remove", remove},
		{"deactivate", deactivate},
		{"activate", activate},
	} {
		for _, id := range group.ids {
			if id == "" {
				return nil, errors.New("empty device ID")
			}
			if previous, ok := seen[id]; ok {
				if previous != group.kind {
					return nil, errors.Errorf("conflicting actions for %s: %s and %s", id, previous, group.kind)
				}
				continue
			}
			seen[id] = group.kind
			actions = append(actions, deviceAction{group.kind, id})
		}
	}
	return actions, nil
}

func validateDevices(actions []deviceAction, devices []cloudflare.BoundDevice) error {
	for _, action := range actions {
		if !slices.ContainsFunc(devices, func(device cloudflare.BoundDevice) bool {
			return device.Id == action.id
		}) {
			return errors.Errorf("device not found: %s", action.id)
		}
	}
	return nil
}
