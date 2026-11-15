/** Only the rendered graph is used for hit tests. Backend IDs remain in data. */
export interface RenderedLink {
  id: number;
  origin_id: number;
  origin_slot: number;
  target_id: number;
  target_slot: number;
  data?: { pastaId?: number };
}
interface LinkCanvas {
  canvas: HTMLCanvasElement;
  ds: { scale: number };
  visible_links: RenderedLink[];
  visible_nodes: unknown[];
  graph: {
    getNodeById(id: number): { getConnectionPos(input: boolean, slot: number): ArrayLike<number> } | null;
    getNodeOnPos(x: number, y: number, nodes: unknown[], margin: number): unknown;
  } | null;
  convertEventToCanvasOffset(event: MouseEvent): ArrayLike<number>;
  computeConnectionPoint(a: ArrayLike<number>, b: ArrayLike<number>, t: number): ArrayLike<number>;
  showLinkMenu(link: RenderedLink, event: MouseEvent): void;
}

/** Use the actual slots, including expanded multi-link inputs. The panel uses
 * LiteGraph's default spline renderer. Its t=0.5 point is the link midpoint.
 */
export function linkMidpoint(canvas: LinkCanvas, link: RenderedLink): [number, number] | null {
  const a = canvas.graph?.getNodeById(link.origin_id)?.getConnectionPos(false, link.origin_slot);
  const b = canvas.graph?.getNodeById(link.target_id)?.getConnectionPos(true, link.target_slot);
  if (!a || !b) return null;
  const point = canvas.computeConnectionPoint(a, b, 0.5);
  return [point[0]!, point[1]!];
}

/** Test the complete curve in screen pixels, so zoom does not shrink the target. */
export function graphLinkAt(canvas: LinkCanvas, event: MouseEvent): RenderedLink | null {
  const position = canvas.convertEventToCanvasOffset(event);
  if (canvas.graph?.getNodeOnPos(position[0]!, position[1]!, canvas.visible_nodes, 5)) return null;
  const tolerance = ((event as PointerEvent).pointerType === "touch" ? 14 : 6) / canvas.ds.scale;
  for (const link of canvas.visible_links) {
    const a = canvas.graph?.getNodeById(link.origin_id)?.getConnectionPos(false, link.origin_slot);
    const b = canvas.graph?.getNodeById(link.target_id)?.getConnectionPos(true, link.target_slot);
    if (!a || !b) continue;
    const steps = Math.min(512, Math.max(16, Math.ceil(Math.hypot(b[0]! - a[0]!, b[1]! - a[1]!) * canvas.ds.scale / 8)));
    let previous = a;
    for (let i = 1; i <= steps; i++) {
      const next = canvas.computeConnectionPoint(a, b, i / steps);
      const dx = next[0]! - previous[0]!;
      const dy = next[1]! - previous[1]!;
      const length = dx * dx + dy * dy;
      const t = length === 0 ? 0 : Math.max(0, Math.min(1,
        ((position[0]! - previous[0]!) * dx + (position[1]! - previous[1]!) * dy) / length));
      if (Math.hypot(position[0]! - previous[0]! - t * dx, position[1]! - previous[1]! - t * dy) <= tolerance) return link;
      previous = next;
    }
  }
  return null;
}

/** Touch opens a menu only on release. Panning, pinch, cancel, and blur must
 * never open it from LiteGraph's pointer-down callback or a browser long press.
 */
export function installGraphLinkTouch(canvas: LinkCanvas, open: (link: RenderedLink, event: MouseEvent) => void): void {
  const doc = canvas.canvas.ownerDocument;
  let tap: { id: number; x: number; y: number; link: RenderedLink } | null = null;
  const cancel = (): void => { tap = null; };
  doc.addEventListener("pointerdown", (event) => {
    if (event.pointerType !== "touch") return;
    cancel();
    if (!event.isPrimary || event.button !== 0 || event.target !== canvas.canvas) return;
    const link = graphLinkAt(canvas, event);
    if (link) tap = { id: event.pointerId, x: event.clientX, y: event.clientY, link };
  }, { capture: true });
  doc.addEventListener("pointermove", (event) => {
    if (tap?.id === event.pointerId && Math.hypot(event.clientX - tap.x, event.clientY - tap.y) > 8) cancel();
  }, { capture: true });
  doc.addEventListener("pointercancel", cancel, { capture: true });
  doc.defaultView?.addEventListener("blur", cancel);
  doc.defaultView?.addEventListener("pagehide", cancel);
  doc.addEventListener("pointerup", (event) => {
    const released = tap;
    cancel();
    if (!released || released.id !== event.pointerId || !event.isPrimary
      || Math.hypot(event.clientX - released.x, event.clientY - released.y) > 8
      || graphLinkAt(canvas, event)?.id !== released.link.id) return;
    const rect = canvas.canvas.getBoundingClientRect();
    const hit = doc.elementFromPoint?.(event.clientX, event.clientY);
    if (event.clientX < rect.left || event.clientX >= rect.right
      || event.clientY < rect.top || event.clientY >= rect.bottom || (hit && hit !== canvas.canvas)) return;
    // Finish the canvas release before the menu takes focus.
    queueMicrotask(() => open(released.link, event));
  }, { capture: true });
}
