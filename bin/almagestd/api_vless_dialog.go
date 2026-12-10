package main

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"

	"github.com/asciimoth/almagest/bin/api"
	almagest "github.com/asciimoth/almagest/lib"
	"github.com/asciimoth/almagest/lib/vless"
	"github.com/asciimoth/formular"
	"github.com/asciimoth/pasta/pasta"
)

const vlessBuiltInSecurity = "built-in"

type vlessShareDialog struct {
	id, row    string
	node       uint64
	generation uint64
	importing  bool
	preview    [2][sha256.Size]byte
	previewed  bool
}

func (d *vlessShareDialog) matches(workspace string, node uint64, base formular.MessageBase, dialogID string) bool {
	return d != nil && workspace == almagest.MainWorkspace && d.node == node &&
		base.MenuID == pasta.NodeMenuID(node) && d.generation == base.MenuGeneration && d.id == dialogID
}

// Private dialog messages travel in the reply to the originating API request.
// Workspace menu notifications are shared by every subscriber to that node.
func (s *apiSession) handlePrivateFormular(workspace string, node uint64, message any) (any, bool) {
	switch m := message.(type) {
	case formular.ButtonPressMessage:
		if message, ok := s.openVlessShareDialog(workspace, node, m); ok {
			return message, true
		}
	case formular.DialogActionMessage:
		return s.runVlessDialogAction(workspace, node, m), true
	case formular.DialogCancelMessage:
		if s.vlessDialog.matches(workspace, node, m.MessageBase, m.DialogID) {
			s.vlessDialog = nil
		}
		return struct{}{}, true
	}
	return nil, false
}

func (s *apiSession) openVlessShareDialog(workspace string, node uint64, m formular.ButtonPressMessage) (formular.DialogCreateMessage, bool) {
	importing := m.ButtonID == "importShare"
	if workspace != almagest.MainWorkspace || m.MenuID != pasta.NodeMenuID(node) ||
		m.BlockID != "config" || (!importing && m.ButtonID != "exportShare") {
		return formular.DialogCreateMessage{}, false
	}
	snapshot, ok := s.engine.NodeSnapshot(workspace, node)
	if !ok || snapshot.Placeholder {
		return formular.DialogCreateMessage{}, false
	}
	d := &vlessShareDialog{id: rand.Text(), node: node, generation: m.MenuGeneration, importing: importing}
	switch snapshot.Class {
	case vless.NodeTypeVlessClient:
		if len(m.ElementPath) != 0 {
			return formular.DialogCreateMessage{}, false
		}
	case vless.NodeTypeVlessServer:
		if importing || len(m.ElementPath) != 1 || m.ElementPath[0].ArrayFieldID != "users" || m.ElementPath[0].ElementID == "" {
			return formular.DialogCreateMessage{}, false
		}
		d.row = m.ElementPath[0].ElementID
	default:
		return formular.DialogCreateMessage{}, false
	}
	s.vlessDialog = d
	var catalog map[string]string
	if s.admin.localizedContent != nil {
		catalog = s.admin.localizedContent.Panel(s.currentLocale())
	}
	return formular.DialogCreate(m.MenuID, d.generation, d.definition(catalog)), true
}

func (d *vlessShareDialog) definition(catalog map[string]string) formular.Dialog {
	text := func(key, fallback string) string {
		if value := catalog["vless.share."+key]; value != "" {
			return value
		}
		return fallback
	}
	if d.importing {
		return formular.FormDialog(d.id, text("import_title", "Import VLESS share link"), "", []formular.Item{
			formular.SecretTextField("uri", text("link", "Share link"), "", formular.Required),
			formular.TextField("localEndpoint", text("local_endpoint", "Configured external TLS wrapper or forwarder address (optional)"), ""),
		},
			formular.DialogAction{ID: "preview", Label: text("preview", "Preview")},
			formular.DialogAction{ID: "apply", Label: text("apply", "Apply to this client"), RequiresSuccessOf: "preview"})
	}
	endpoint := formular.TextField("endpoint", text("endpoint_override", "Public endpoint override (optional)"), "")
	choices := []any{vlessBuiltInSecurity}
	if d.row != "" {
		endpoint.Label = text("server_endpoint", "Public server address and port")
		formular.Required(&endpoint)
		choices = append(choices, "reality")
	}
	choices = append(choices, "tls", "none")
	security := formular.TextField("security", text("security", "Endpoint security"), vlessBuiltInSecurity, formular.AllowedValues(choices...))
	security.Help = text("security_help", "Select tls for an external TLS endpoint or none for a plain stream.")
	tls := formular.VisibleWhen(formular.FieldEquals("security", "tls"))
	items := []formular.Item{endpoint, security,
		formular.TextField("sni", text("sni", "External TLS server name"), "", tls, formular.Required),
		formular.TextField("alpn", text("alpn", "External TLS ALPN (optional)"), "", tls)}
	if d.row != "" {
		reality := formular.VisibleWhen(formular.FieldEquals("security", "reality"))
		items = append(items,
			formular.TextField("serverName", text("server_name", "REALITY server name"), "", reality),
			formular.TextField("shortId", text("short_id", `REALITY short ID (use "" for the empty ID)`), "", reality))
	}
	return formular.FormDialog(d.id, text("export_title", "Export VLESS share link"), "", items,
		formular.DialogAction{ID: "export", Label: text("export", "Export credential-bearing link")})
}

func (s *apiSession) runVlessDialogAction(workspace string, node uint64, m formular.DialogActionMessage) formular.DialogActionResultMessage {
	result := m.Result(formular.StatusError)
	d := s.vlessDialog
	if !d.matches(workspace, node, m.MessageBase, m.DialogID) {
		result.Text = "This dialog is no longer active."
		return result
	}
	if s.admin.secrets == nil {
		result.Text = "Secrets storage is unavailable."
		return result
	}

	input := vlessDialogInput(m.Values)
	action := vless.ShareAction{Node: node}
	var method api.SecretsMethod
	if d.importing {
		action.URI, action.LocalEndpoint = input.text("uri"), input.text("localEndpoint")
		digest := [2][sha256.Size]byte{sha256.Sum256([]byte(action.URI)), sha256.Sum256([]byte(action.LocalEndpoint))}
		switch m.ActionID {
		case "preview":
			d.previewed = false
			method = api.MethodVLESSPreview
		case "apply":
			if !d.previewed || d.preview != digest {
				result.Text = "Preview these settings before applying."
				return result
			}
			method = api.MethodVLESSImport
		default:
			result.Text = "Unknown import action."
			return result
		}
		value, err := vless.RunShareAction(s.engine, string(method), action)
		if err != nil {
			result.Text = err.Error()
			return result
		}
		result.Status, result.Text = formular.StatusOK, value
		if method == api.MethodVLESSPreview {
			d.preview, d.previewed = digest, true
		} else {
			result.Close = true
			s.vlessDialog = nil
		}
		return result
	}

	if m.ActionID != "export" {
		result.Text = "Unknown export action."
		return result
	}
	action.ShareOptions = d.exportOptions(input)
	value, err := vless.RunShareAction(s.engine, string(api.MethodVLESSExport), action)
	if err != nil {
		result.Text = err.Error()
		return result
	}
	result.Status, result.Text = formular.StatusOK, value
	return result
}

type vlessDialogInput map[string]any

func (values vlessDialogInput) text(key string) string {
	value, _ := formular.StringValue(values[key])
	return strings.TrimSpace(value)
}

func (d *vlessShareDialog) exportOptions(values vlessDialogInput) vless.ShareOptions {
	options := vless.ShareOptions{Row: d.row, Endpoint: values.text("endpoint"), Security: values.text("security")}
	switch options.Security {
	case vlessBuiltInSecurity:
		options.Security = ""
	case "tls":
		options.SNI, options.ALPN = values.text("sni"), values.text("alpn")
	case "reality":
		options.ServerName = values.text("serverName")
		if id := values.text("shortId"); id != "" {
			if id == `""` {
				id = ""
			}
			options.ShortID = &id
		}
	}
	return options
}
