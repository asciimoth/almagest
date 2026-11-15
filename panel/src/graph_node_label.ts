/** Fit one line to its measured width. Keep complete grapheme clusters (including
 * combined accents and emoji). The source label is never changed. */
export function trimGraphLabel(ctx: Pick<CanvasRenderingContext2D, "measureText">, text: string, width: number): string {
  const line = text.replace(/\s+/gu, " ");
  if (ctx.measureText(line).width <= width) return line;
  const suffix = "...";
  if (ctx.measureText(suffix).width > width) return "";
  const parts = Array.from(new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(line), (part) => part.segment);
  let low = 0;
  let high = parts.length;
  while (low < high) {
    const middle = Math.ceil((low + high) / 2);
    if (ctx.measureText(parts.slice(0, middle).join("") + suffix).width <= width) low = middle;
    else high = middle - 1;
  }
  return parts.slice(0, low).join("") + suffix;
}

/** Draw at the normal font size. Labels reserve height, but never set width. */
export function drawGraphNodeLabel(ctx: CanvasRenderingContext2D, node: any, label: string): void {
  if (!label || node.flags?.collapsed) return;
  ctx.save();
  try {
    ctx.font = "12px Arial";
    ctx.fillStyle = "#cdd6f4";
    ctx.textAlign = "center";
    ctx.textBaseline = "bottom";
    ctx.fillText(trimGraphLabel(ctx, label, Math.max(0, node.size[0] - 18)), node.size[0] / 2, node.size[1] - 7);
  } finally {
    ctx.restore();
  }
}

/** Use a DOM tooltip so graph zoom cannot shrink the full label. The caller
 * resolves the current node from graph coordinates, not stale hover state.
 * Return a reset hook for graph rebuilds and a disposer for temporary canvases. */
export function installGraphLabelHover(element: HTMLCanvasElement, labelAt: (event: PointerEvent) => string): { reset(): void; dispose(): void } {
  const document = element.ownerDocument;
  const window = document.defaultView!;
  let timer: number | undefined;
  let tooltip: HTMLDivElement | undefined;
  const reset = (): void => {
    window.clearTimeout(timer);
    timer = undefined;
    tooltip?.remove();
    tooltip = undefined;
  };
  const move = (event: PointerEvent): void => {
    reset();
    if (event.buttons || event.pointerType === "touch") return;
    const label = labelAt(event);
    if (!label) return;
    timer = window.setTimeout(() => {
      if (!element.isConnected || labelAt(event) !== label) return;
      tooltip = document.createElement("div");
      tooltip.setAttribute("role", "tooltip");
      tooltip.textContent = label;
      // Inline styles also work in desktop and standalone preview documents.
      Object.assign(tooltip.style, {
        position: "fixed", zIndex: "10000", pointerEvents: "none",
        whiteSpace: "pre-wrap", overflowWrap: "anywhere", overflow: "auto",
        maxWidth: "min(480px, calc(100vw - 16px))", maxHeight: "calc(100vh - 16px)",
        padding: "8px", borderRadius: "4px", background: "#11111b", color: "#cdd6f4",
        font: "12px Arial", border: "1px solid #585b70",
      });
      document.body.append(tooltip);
      const bounds = tooltip.getBoundingClientRect();
      tooltip.style.left = `${Math.max(8, Math.min(event.clientX + 12, window.innerWidth - bounds.width - 8))}px`;
      tooltip.style.top = `${Math.max(8, Math.min(event.clientY + 16, window.innerHeight - bounds.height - 8))}px`;
    }, 700);
  };
  element.addEventListener("pointermove", move);
  const events = ["pointerleave", "pointerdown", "pointercancel", "wheel"];
  for (const event of events) element.addEventListener(event, reset);
  const windowEvents = ["blur", "resize", "keydown", "pointerdown"];
  for (const event of windowEvents) window.addEventListener(event, reset);
  window.addEventListener("scroll", reset, true);
  return { reset, dispose() {
    reset();
    element.removeEventListener("pointermove", move);
    for (const event of events) element.removeEventListener(event, reset);
    for (const event of windowEvents) window.removeEventListener(event, reset);
    window.removeEventListener("scroll", reset, true);
  } };
}
