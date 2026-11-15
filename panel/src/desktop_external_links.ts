import { EMBEDDED_DOCS_SOURCE } from "./embedded_docs_protocol.js";

/** Route external anchor clicks from the desktop package to the host OS.
 *
 * Tauri's navigation hook sees changes in the current webview, but a link with
 * target="_blank" requests a new webview before that hook runs. Listen in the
 * desktop entry points so daemon panels and the web demo keep browser behavior.
 * Tauri installs its IPC bridge only in the main frame. Embedded docs must send
 * the link to their parent; only the main frame may call the supplied opener.
 */
export function setupDesktopExternalLinks(
  doc: Document,
  open: (url: string) => void,
): void {
  const win = doc.defaultView;
  if (!win) return;
  if (win.parent === win) {
    win.addEventListener("message", (event: MessageEvent<unknown>) => {
      const frame = doc.querySelector<HTMLIFrameElement>("#desktop-docs-frame");
      if (event.origin !== win.location.origin || !frame || event.source !== frame.contentWindow) return;
      const data = event.data;
      if (typeof data !== "object" || data === null
        || !("source" in data) || data.source !== EMBEDDED_DOCS_SOURCE
        || !("kind" in data) || data.kind !== "docs-open-external-link"
        || !("url" in data) || typeof data.url !== "string") return;
      // Check forwarded URLs as well as clicks. Rust applies its own scheme
      // policy before passing a URL to the OS.
      const url = externalLinkURL(data.url, win.location);
      if (url) open(url.href);
    });
  }

  const handle = (event: MouseEvent): void => {
    if (event.defaultPrevented || event.button > 1) return;
    const target = event.target;
    const element = target instanceof win.Element ? target : null;
    const anchor = element?.closest<HTMLAnchorElement>("a[href]");
    if (!anchor) return;

    const url = externalLinkURL(anchor.href, win.location);
    if (!url) return;
    event.preventDefault();
    if (win.parent !== win) {
      win.parent.postMessage({
        source: EMBEDDED_DOCS_SOURCE,
        kind: "docs-open-external-link",
        url: url.href,
      }, win.location.origin);
    } else {
      open(url.href);
    }
  };
  doc.addEventListener("click", handle, { capture: true });
  doc.addEventListener("auxclick", handle, { capture: true });
}

function externalLinkURL(value: string, location: Location): URL | null {
  try {
    const url = new URL(value, location.href);
    if (url.protocol === "mailto:") return url;
    if ((url.protocol === "http:" || url.protocol === "https:") && url.origin !== location.origin) return url;
  } catch {
    // An invalid URL must not reach the native opener.
  }
  return null;
}
