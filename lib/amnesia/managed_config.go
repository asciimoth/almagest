package amnesianodes

import (
	"errors"
	"strings"

	"github.com/asciimoth/configer/configer"
	"github.com/asciimoth/formular"
	wgoamnesia "github.com/asciimoth/wgo/amnesia"

	"github.com/asciimoth/almagest/lib/nodekit"
)

const fieldUseVLESS = "useVLESS"

// Only the protocol selection and API settings are durable. Both WireGuard
// private keys and VLESS credentials belong to the imported runtime profile.
type managedAmnesiaConfig struct {
	useVLESS               bool
	connectionSecret       string
	serverCountryCode      string
	tlsConfigName          string
	gatewayURL             string
	gatewayPublicKeySecret string
	storageID              string
}

func (c managedAmnesiaConfig) serviceProtocol() string {
	if c.useVLESS {
		return wgoamnesia.ServiceProtocolVLESS
	}
	return wgoamnesia.ServiceProtocolAWG
}

func (c managedAmnesiaConfig) validateProfileProtocol(profile *wgoamnesia.Profile) error {
	if profile.VLESS != nil && !c.useVLESS {
		return errors.New("the profile uses VLESS. Turn on Use VLESS or select a WireGuard profile")
	}
	if profile.VLESS == nil && c.useVLESS {
		return errors.New("the profile uses WireGuard. Turn off Use VLESS or select a VLESS profile")
	}
	return nil
}

func (c managedAmnesiaConfig) values() map[string]any {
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

func readManagedAmnesiaConfig(cfg configer.Config) managedAmnesiaConfig {
	var out managedAmnesiaConfig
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

func (c *managedAmnesiaConfig) normalize() {
	c.connectionSecret = strings.TrimSpace(c.connectionSecret)
	c.serverCountryCode = strings.ToLower(strings.TrimSpace(c.serverCountryCode))
	c.tlsConfigName = nodekit.NormalizeTLSConfigName(c.tlsConfigName)
	c.gatewayURL = strings.TrimSpace(c.gatewayURL)
	c.gatewayPublicKeySecret = strings.TrimSpace(c.gatewayPublicKeySecret)
	c.storageID = strings.TrimSpace(c.storageID)
}

func (c managedAmnesiaConfig) commonConfig() amnesiaConfig {
	return amnesiaConfig{
		connectionSecret:       c.connectionSecret,
		serverCountryCode:      c.serverCountryCode,
		tlsConfigName:          c.tlsConfigName,
		gatewayURL:             c.gatewayURL,
		gatewayPublicKeySecret: c.gatewayPublicKeySecret,
		storageID:              c.storageID,
	}
}

func applyManagedAmnesiaConfigValues(c *managedAmnesiaConfig, values map[string]any) {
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

func validateManagedAmnesiaConfig(c managedAmnesiaConfig) error {
	return validateAmnesiaConfig(c.commonConfig())
}

func validateManagedAmnesiaConfigField(c managedAmnesiaConfig, fieldID string) error {
	return validateAmnesiaConfigField(c.commonConfig(), fieldID)
}
