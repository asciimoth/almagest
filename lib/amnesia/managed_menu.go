package amnesianodes

import (
	"strconv"

	"github.com/asciimoth/formular"

	"github.com/asciimoth/almagest/lib/nodekit"
)

func (n *managedAmnesiaNode) sendMenuSnapshot() {
	nodekit.SendNodeMenuSnapshot(n.W, n.ID, false, n.menuBlocks()...)
}

func (n *managedAmnesiaNode) sendForcedMenuSnapshot() {
	nodekit.SendNodeMenuSnapshot(n.W, n.ID, true, n.menuBlocks()...)
}

func (n *managedAmnesiaNode) menuBlocks() []formular.Block {
	blocks := make([]formular.Block, 0, 3)
	if n.captchaPrompt != nil {
		blocks = append(blocks, n.captchaBlock())
	}
	return append(blocks, n.statusBlock(), n.configBlock())
}

func (n *managedAmnesiaNode) sendStatusBlock() {
	nodekit.SendNodeBlockSnapshot(n.W, n.ID, n.statusBlock())
}

func (n *managedAmnesiaNode) sendConfigBlock() {
	nodekit.SendNodeBlockSnapshot(n.W, n.ID, n.configBlock())
}

func (n *managedAmnesiaNode) statusBlock() formular.Block {
	errText := n.formError
	if errText == "" {
		errText = n.runtimeError
	}
	items := []formular.Item{
		nodekit.ReadonlyTextField("state", "State", n.stateText()),
		nodekit.ReadonlyTextField("inputFormat", "Input format", n.inputFormat.String()),
		nodekit.ReadonlyTextField("profile", "Profile", n.profileStatus.name),
		nodekit.ReadonlyTextField("country", "Server country", n.profileStatus.serverCountry),
		nodekit.ReadonlyStringListField("addresses", "Tunnel addresses", n.profileStatus.addresses),
		nodekit.ReadonlyStringListField("dns", "DNS servers", n.profileStatus.dns),
		nodekit.ReadonlyTextField("mtu", "Effective MTU", strconv.Itoa(n.profileStatus.mtu)),
	}
	// The UDP carrier budget and device byte counters only exist for WireGuard.
	if !n.config.useVLESS {
		items = append(items,
			nodekit.ReadonlyTextField("profileMTU", "Profile MTU ceiling", strconv.Itoa(n.profileStatus.profileMTU)),
			nodekit.ReadonlyTextField("carrierMaxUDP", "Carrier UDP payload", strconv.Itoa(n.profileStatus.carrierMaxUDP)),
			nodekit.ReadonlyTextField("mtuSource", "MTU source", amnesiaMTUSourceText(n.profileStatus)),
			nodekit.ReadonlyTextField("rxBytes", "RX bytes", strconv.FormatUint(n.runtimeStats.RxBytes, 10)),
			nodekit.ReadonlyTextField("txBytes", "TX bytes", strconv.FormatUint(n.runtimeStats.TxBytes, 10)),
		)
	}
	items = append(items,
		nodekit.ReadonlyTextField("installationUUID", "Installation UUID", n.installationUUID),
		nodekit.ReadonlyTextField("error", "Error", errText),
	)
	return formular.Block{ID: "status", Order: 10, Generation: 1, Items: items}
}

func amnesiaMTUSourceText(status amnesiaProfileStatus) string {
	if status.mtuConstraint == nil {
		return "unknown"
	}
	return status.mtuConstraint.Source + ": " + status.mtuConstraint.Reason
}

func (n *managedAmnesiaNode) configBlock() formular.Block {
	statusErr := n.formError != ""
	connection := nodekit.ConfigSecretNameField(
		fieldConnectionSecret, "Connection secret", n.config.connectionSecret,
		statusErr, n.formError,
	)
	country := nodekit.ConfigTextField(
		fieldServerCountryCode, "Server country", n.config.serverCountryCode,
		statusErr, n.formError, false,
	)
	country.Placeholder = "us"
	gatewayURL := nodekit.ConfigTextField(
		fieldGatewayURL, "Gateway URL", n.config.gatewayURL,
		statusErr, n.formError, false,
	)
	gatewayURL.Placeholder = "https://gateway.example.test"
	gatewayKey := nodekit.ConfigSecretNameField(
		fieldGatewayPublicKeySecret, "Gateway public key secret", n.config.gatewayPublicKeySecret,
		statusErr, n.formError,
	)
	return formular.Block{ID: "config", Order: 20, Generation: 1, Form: true, Items: []formular.Item{
		connection,
		nodekit.ConfigCheckbox(fieldUseVLESS, "Use VLESS", n.config.useVLESS),
		country,
		nodekit.TLSConfigSelectorItem(&n.Base, n.config.tlsConfigName, n.tlsConfigErr),
		gatewayURL,
		gatewayKey,
	}}
}
