package amnezianodes

import (
	"errors"
	"strings"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	wgoamnezia "github.com/asciimoth/wgo/amnesia"

	"github.com/asciimoth/almagest/lib/nodekit"
)

const fieldUseVLESS = "useVLESS"

// Only the protocol selection and API settings are durable. Both WireGuard
// private keys and VLESS credentials belong to the imported runtime profile.
type managedAmneziaConfig struct {
	useVLESS               bool
	connectionSecret       string
	serverCountryCode      string
	tlsConfigName          string
	gatewayURL             string
	gatewayPublicKeySecret string
	storageID              string
}

func (c managedAmneziaConfig) serviceProtocol() string {
	if c.useVLESS {
		return wgoamnezia.ServiceProtocolVLESS
	}
	return wgoamnezia.ServiceProtocolAWG
}

func (c managedAmneziaConfig) validateProfileProtocol(profile *wgoamnezia.Profile) error {
	if profile.VLESS != nil && !c.useVLESS {
		return errors.New("the profile uses VLESS. Turn on Use VLESS or select a WireGuard profile")
	}
	if profile.VLESS == nil && c.useVLESS {
		return errors.New("the profile uses WireGuard. Turn off Use VLESS or select a VLESS profile")
	}
	return nil
}

func (c managedAmneziaConfig) values() map[string]any {
	return map[string]any{
		fieldUseVLESS:               c.useVLESS,
		fieldConnectionSecret:       c.connectionSecret,
		fieldServerCountryCode:      c.serverCountryCode,
		nodekit.TLSConfigFieldID:    c.tlsConfigName,
		fieldGatewayURL:             c.gatewayURL,
		fieldGatewayPublicKeySecret: c.gatewayPublicKeySecret,
		fieldStorageID:              c.storageID,
	}
}

func readManagedAmneziaConfig(cfg configer.Config) managedAmneziaConfig {
	var out managedAmneziaConfig
	if cfg == nil {
		return out
	}
	out.useVLESS = configer.Bool(cfg, configer.Path{fieldUseVLESS}, false)
	out.connectionSecret = configer.String(cfg, configer.Path{fieldConnectionSecret}, "")
	out.serverCountryCode = configer.String(cfg, configer.Path{fieldServerCountryCode}, "")
	out.tlsConfigName = nodekit.ReadTLSConfigName(cfg)
	out.gatewayURL = configer.String(cfg, configer.Path{fieldGatewayURL}, "")
	out.gatewayPublicKeySecret = configer.String(cfg, configer.Path{fieldGatewayPublicKeySecret}, "")
	out.storageID = configer.String(cfg, configer.Path{fieldStorageID}, "")
	out.normalize()
	return out
}

func (c *managedAmneziaConfig) normalize() {
	c.connectionSecret = strings.TrimSpace(c.connectionSecret)
	c.serverCountryCode = strings.ToLower(strings.TrimSpace(c.serverCountryCode))
	c.tlsConfigName = nodekit.NormalizeTLSConfigName(c.tlsConfigName)
	c.gatewayURL = strings.TrimSpace(c.gatewayURL)
	c.gatewayPublicKeySecret = strings.TrimSpace(c.gatewayPublicKeySecret)
	c.storageID = strings.TrimSpace(c.storageID)
}

func (c managedAmneziaConfig) commonConfig() amneziaConfig {
	return amneziaConfig{
		connectionSecret:       c.connectionSecret,
		serverCountryCode:      c.serverCountryCode,
		tlsConfigName:          c.tlsConfigName,
		gatewayURL:             c.gatewayURL,
		gatewayPublicKeySecret: c.gatewayPublicKeySecret,
		storageID:              c.storageID,
	}
}

func applyManagedAmneziaConfigValues(c *managedAmneziaConfig, values map[string]any) {
	if value, ok := formular.BoolValue(values[fieldUseVLESS]); ok {
		c.useVLESS = value
	}
	if value, ok := formular.StringValue(values[fieldConnectionSecret]); ok {
		c.connectionSecret = value
	}
	if value, ok := formular.StringValue(values[fieldServerCountryCode]); ok {
		c.serverCountryCode = value
	}
	if value, ok := nodekit.TLSConfigValueFromAny(values[nodekit.TLSConfigFieldID]); ok {
		c.tlsConfigName = value
	}
	if value, ok := formular.StringValue(values[fieldGatewayURL]); ok {
		c.gatewayURL = value
	}
	if value, ok := formular.StringValue(values[fieldGatewayPublicKeySecret]); ok {
		c.gatewayPublicKeySecret = value
	}
	c.normalize()
}

func validateManagedAmneziaConfig(c managedAmneziaConfig) error {
	return validateAmneziaConfig(c.commonConfig())
}

func validateManagedAmneziaConfigField(c managedAmneziaConfig, fieldID string) error {
	return validateAmneziaConfigField(c.commonConfig(), fieldID)
}
