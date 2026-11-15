type LiteGraphKeyCanvas = {
  _key_callback: EventListener;
  node_panel?: unknown;
  options_panel?: unknown;
  deselectAllNodes(): void;
};

// Escape is a page fallback. LiteGraph 0.7 consumes Escape on the canvas even
// when it has no panel to close. Keep its handler for other keys and for its
// own open panels, then let an unused Escape reach the window bubble phase.
export function installGraphSelectionEscape(
  win: Window,
  graphElement: HTMLCanvasElement,
  graphCanvas: LiteGraphKeyCanvas,
  isGraphActive: () => boolean,
  hasSelection: () => boolean,
  selectionCleared: () => void,
): void {
  graphElement.removeEventListener("keydown", graphCanvas._key_callback, true);
  graphElement.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || graphCanvas.node_panel || graphCanvas.options_panel) {
      graphCanvas._key_callback(event);
    }
  }, true);

  win.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || event.repeat || event.isComposing || !isGraphActive()) return;
    const target = event.target;
    const elementClass = (win as Window & { HTMLElement: typeof HTMLElement }).HTMLElement;
    if (target instanceof elementClass && (
      target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)
    )) return;

    // An open dialog can close after keydown. Its path also identifies a popup
    // that a key handler removed during dispatch without preventDefault.
    if (event.composedPath().some((part) => part instanceof elementClass
      && part.matches('dialog, [role="dialog"], .graphdialog, .litecontextmenu'))) return;
    if (win.document.querySelector('dialog[open], [role="dialog"][aria-modal="true"], .graphdialog, .litecontextmenu')) return;

    // Run after all keydown listeners, including listeners added to window
    // later. A handler that consumes Escape keeps the graph selection intact.
    queueMicrotask(() => {
      if (event.defaultPrevented || event.cancelBubble || !isGraphActive() || !hasSelection()) return;
      graphCanvas.deselectAllNodes();
      selectionCleared();
    });
  });
}
