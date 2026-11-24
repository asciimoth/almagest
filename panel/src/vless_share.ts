import { text } from "./localization.js";

// Share results belong to the initiating panel. Nothing from this dialog goes
// into menu snapshots, notifications, the clipboard, or the event log.
export function openVlessShare(
  node: number, importing: boolean, row: string,
  request: (method: string, payload: Record<string, unknown>) => Promise<unknown>,
): void {
  const dialog = document.createElement("dialog");
  const form = document.createElement("form");
  const title = document.createElement("h2");
  title.textContent = importing
    ? text("vless.share.import_title", "Import VLESS share link")
    : text("vless.share.export_title", "Export VLESS share link");
  dialog.className = "vless-share";
  dialog.setAttribute("aria-label", title.textContent);
  form.append(title);
  const input = (label: string, type = "text"): HTMLInputElement => {
    const wrapper = document.createElement("label");
    wrapper.textContent = label;
    const field = document.createElement("input");
    field.type = type;
    field.autocomplete = "off";
    field.spellcheck = false;
    wrapper.append(field);
    const line = document.createElement("p");
    line.append(wrapper);
    form.append(line);
    return field;
  };
  const uri = importing ? input(text("vless.share.link", "Share link"), "password") : null;
  const local = importing ? input(text("vless.share.local_endpoint", "Configured external TLS wrapper or forwarder address (optional)")) : null;
  const endpoint = importing ? null : input(row
    ? text("vless.share.server_endpoint", "Public server address and port")
    : text("vless.share.endpoint_override", "Public endpoint override (optional)"));
  const security = document.createElement("select");
  if (!importing) {
    security.add(new Option(text("vless.share.builtin", "Built-in security"), ""));
    if (row) security.add(new Option(text("vless.share.reality", "REALITY"), "reality"));
    security.add(new Option(text("vless.share.external_tls", "External TLS"), "tls"));
    security.add(new Option(text("vless.share.plain", "Plain stream"), "none"));
    security.setAttribute("aria-label", text("vless.share.security", "Endpoint security"));
    form.append(security);
  }
  const sni = importing ? null : input(text("vless.share.sni", "External TLS server name"));
  const alpn = importing ? null : input(text("vless.share.alpn", "External TLS ALPN (optional)"));
  const serverName = row ? input(text("vless.share.server_name", "REALITY server name")) : null;
  const shortId = row ? input(text("vless.share.short_id", 'REALITY short ID (use "" for the empty ID)')) : null;
  const updateSecurity = (): void => {
    for (const field of [serverName, shortId]) {
      if (field?.parentElement) field.parentElement.hidden = security.value !== "reality";
    }
    for (const field of [sni, alpn]) {
      if (field?.parentElement) field.parentElement.hidden = security.value !== "tls";
    }
  };
  security.addEventListener("change", updateSecurity);
  updateSecurity();

  const output = document.createElement("pre");
  output.setAttribute("role", "status");
  const submit = document.createElement("button");
  const cancel = document.createElement("button");
  submit.type = "submit";
  const previewLabel = text("vless.share.preview", "Preview");
  submit.textContent = importing ? previewLabel : text("vless.share.export", "Export credential-bearing link");
  cancel.type = "button";
  cancel.textContent = text("action.close", "Close");
  cancel.onclick = () => dialog.close();
  let preview: { uri: string; localEndpoint: string } | undefined;
  form.oninput = () => {
    preview = undefined;
    output.textContent = "";
    if (importing) submit.textContent = previewLabel;
  };
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    const profile = { uri: uri?.value ?? "", localEndpoint: local?.value.trim() ?? "" };
    const matchesPreview = preview?.uri === profile.uri && preview.localEndpoint === profile.localEndpoint;
    const method = importing ? (matchesPreview ? "vless_import" : "vless_preview") : "vless_export";
    const selectedID = security.value === "reality" ? shortId?.value.trim() : undefined;
    const payload = importing
      ? { node, ...profile }
      : { node, row, endpoint: endpoint?.value.trim(), security: security.value,
          ...(security.value === "reality" ? { serverName: serverName?.value.trim() } : {}),
          ...(selectedID ? { shortId: selectedID === '""' ? "" : selectedID } : {}),
          sni: security.value === "tls" ? sni?.value.trim() : "",
          alpn: security.value === "tls" ? alpn?.value.trim() : "" };
    // Freeze the input used for this preview until its response arrives.
    for (const control of form.elements) {
      if (control instanceof HTMLInputElement || control instanceof HTMLSelectElement) control.disabled = true;
    }
    submit.disabled = true;
    try {
      const result = await request(method, payload);
      if (!dialog.open) return;
      if (method === "vless_import") { dialog.close(); return; }
      if (typeof result !== "string") throw new Error(text("vless.share.invalid_response", "Invalid share response"));
      output.textContent = result;
      if (importing) {
        preview = profile;
        submit.textContent = text("vless.share.apply", "Apply to this client");
      }
    } catch (error) {
      preview = undefined;
      if (importing) submit.textContent = previewLabel;
      output.textContent = error instanceof Error ? error.message : text("vless.share.request_failed", "Share request failed");
    } finally {
      for (const control of form.elements) {
        if (control instanceof HTMLInputElement || control instanceof HTMLSelectElement) control.disabled = false;
      }
      submit.disabled = false;
    }
  };
  form.append(output, submit, cancel);
  dialog.append(form);
  dialog.addEventListener("close", () => dialog.remove(), { once: true });
  document.body.append(dialog);
  dialog.showModal();
}
