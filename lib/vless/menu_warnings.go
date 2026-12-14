package vless

import (
	"slices"

	"github.com/asciimoth/almagest/lib/streamtransport"
	"github.com/asciimoth/formular"
)

func (c config) plaintextWarnings() []formular.Item {
	protocolField, port := "encryption", "out"
	if c.server {
		protocolField, port = "decryption", "listen"
	}
	noTransportSecurity := formular.FieldEquals(transportSecurityField, "none")
	noVLESSSecurity := formular.FieldEquals(protocolField, "none")
	httpTransport := formular.AnyStateConditions(
		formular.FieldEquals("network", "ws"), formular.FieldEquals("network", "grpc"),
		formular.FieldEquals("network", "httpupgrade"), formular.FieldEquals("network", "http"),
		formular.FieldEquals("network", "xhttp"), formular.AllStateConditions(
			formular.FieldEquals("network", "raw"), formular.FieldEquals("headerType", "http")))
	warnings := []formular.Item{
		plaintextWarning("plaintextVLESS", "The **"+port+"** Network carries the VLESS UUID and any unencrypted application traffic in plaintext.",
			formular.AllStateConditions(noTransportSecurity, noVLESSSecurity,
				formular.FieldNotEquals("network", "quic"), formular.FieldNotEquals("network", "kcp"))),
		plaintextWarning("plaintextHTTP", "HTTP headers on the **"+port+"** Network are exposed in plaintext even with VLESS Encryption.",
			formular.AllStateConditions(noTransportSecurity, formular.NotStateCondition(noVLESSSecurity), httpTransport)),
		plaintextWarning("plaintextMKCP", "mKCP can expose the VLESS UUID and application traffic on the **"+port+"** Network without an encrypted UDP mask.",
			formular.AllStateConditions(formular.FieldEquals("network", "kcp"), noTransportSecurity, noVLESSSecurity, c.mkcpMayExposeTraffic())),
	}
	if c.server {
		return append(warnings, plaintextWarning("plaintextFallback", "Fallback rules forward TLS-decrypted traffic over the **fallback** Network without adding encryption.",
			formular.FieldNotEmpty("fallbacks")))
	}
	return append(warnings, plaintextWarning("plaintextDownload", "The XHTTP download uses plaintext HTTP on the **out** Network.",
		formular.AllStateConditions(formular.FieldEquals("network", "xhttp"), formular.FieldNotEquals("xhttpMode", "stream-one"),
			formular.FieldEquals("downloadSecurity", "none"))))
}

func (c config) mkcpMayExposeTraffic() formular.StateCondition {
	customMasks := formular.FieldNotEmpty("mkcpMasks")
	if c.stream.MKCPMasks != "" {
		masks, err := c.stream.MKCPMaskList()
		if err == nil && slices.ContainsFunc(masks, func(mask streamtransport.MKCPMask) bool {
			return mask.Type == "salamander" || mask.Type == "mkcp-legacy" && mask.Settings.Header == "" && mask.Settings.Value != ""
		}) {
			// The frontend can compare the saved JSON. Keep the warning
			// conditional on unverified masks while the draft is edited.
			customMasks = formular.AllStateConditions(customMasks, formular.FieldNotEquals("mkcpMasks", c.stream.MKCPMasks))
		}
	}
	return formular.AnyStateConditions(customMasks,
		formular.AllStateConditions(formular.FieldEmpty("mkcpMasks"), formular.FieldEmpty("mkcpSeed")))
}

func plaintextWarning(id, text string, visible formular.StateCondition) formular.Item {
	item := formular.Item{Type: formular.ItemLabel, ID: id, Format: formular.TextMarkdown, Text: "**Warning.** " + text}
	formular.VisibleWhen(visible)(&item)
	return item
}
