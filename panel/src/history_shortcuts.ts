import { isKeyboardShortcut } from "./pasta_model.js";

function historyShortcut(event: KeyboardEvent): "undo" | "redo" | null {
  if (event.defaultPrevented || event.isComposing || event.altKey
    || event.ctrlKey === event.metaKey) return null;
  if (isKeyboardShortcut(event, "KeyZ", "z")) return event.shiftKey ? "redo" : "undo";
  if (!event.shiftKey && isKeyboardShortcut(event, "KeyY", "y")) return "redo";
  return null;
}

export function graphHistoryShortcut(event: KeyboardEvent, canvas: HTMLCanvasElement): "undo" | "redo" | null {
  return event.target === canvas ? historyShortcut(event) : null;
}

export function setupDesktopTextHistory(doc: Document): void {
  const win = doc.defaultView;
  if (!win || !win.navigator.platform.startsWith("Linux")) return;

  // WebKitGTK keeps native edit history but has no default Ctrl+Z binding.
  doc.addEventListener("keydown", (event) => {
    const action = historyShortcut(event);
    if (!action || !event.ctrlKey) return;
    const field = event.composedPath()[0];
    if (!(field instanceof win.HTMLElement)) return;
    if (field instanceof win.HTMLInputElement) {
      if (!["text", "search", "email", "url", "tel", "password", "number"].includes(field.type)) return;
      if (field.disabled || field.readOnly) return;
    } else if (field instanceof win.HTMLTextAreaElement) {
      if (field.disabled || field.readOnly) return;
    } else if (!field.isContentEditable) return;

    if (doc.execCommand(action)) event.preventDefault();
  });
}
