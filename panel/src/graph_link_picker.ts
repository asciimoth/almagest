import type { NodeClassSnapshot, PortSnapshot, WorkspaceSnapshotUpdate } from "./pasta_model.js";

type PortSpec = Pick<PortSnapshot, "direction" | "types">;

/** Match Pasta portsSharedType, including loop links and ambiguous type lists.
 * LiteGraph accepts any type intersection, but Pasta needs one resolved type.
 * An empty type list is invalid; only any/any is a wildcard.
 */
export function portsCanLink(a: PortSpec, b: PortSpec): boolean {
  if (a.direction === b.direction) return false;
  if (a.types.includes("pasta/loop") && b.types.includes("pasta/loop")) return true;
  const left = a.types.filter((type) => type !== "pasta/loop");
  const right = b.types.filter((type) => type !== "pasta/loop");
  if (!left.length || !right.length) return false;
  if (left.includes("any/any") || right.includes("any/any")) return true;
  if (left.length > 1 && right.length > 1) return false;
  return left.some((type) => right.includes(type));
}

/** Keep backend class order. Pending creates also reserve unique classes. */
export function linkPickerClasses(
  snapshot: WorkspaceSnapshotUpdate,
  pendingClasses: string[],
  portID?: number,
  secondPortID?: number,
): NodeClassSnapshot[] {
  const source = portID === undefined ? undefined : snapshot.ports[String(portID)];
  if (portID !== undefined && (!source || !snapshot.nodes[String(source.node)])) return [];
  const second = secondPortID === undefined ? undefined : snapshot.ports[String(secondPortID)];
  if (secondPortID !== undefined && (!source || !second || !snapshot.nodes[String(second.node)]
    || source.direction === second.direction)) return [];
  const used = new Set([...Object.values(snapshot.nodes).map((node) => node.class), ...pendingClasses]);
  // Insertion needs a compatible port on each side of the new node. Each
  // comparison uses the full Pasta type rules, including wildcards and loops.
  return snapshot.classes.filter((cls) => (!cls.unique || !used.has(cls.class))
    && [source, second].every((endpoint) => !endpoint || cls.initial_ports.some(
      (port) => (port.direction === "left" || port.direction === "right") && portsCanLink(endpoint, port as PortSpec),
    )));
}

/** Use runtime port order, not IDs, names, or the class preview order. */
export function firstLinkTarget(snapshot: WorkspaceSnapshotUpdate, sourceID: number, nodeID: number): number | null {
  const source = snapshot.ports[String(sourceID)];
  const node = snapshot.nodes[String(nodeID)];
  if (!source || !node || source.node === nodeID || !snapshot.nodes[String(source.node)]) return null;
  const ids = source.direction === "left" ? node.right_ports : node.left_ports;
  return ids.find((id) => {
    const target = snapshot.ports[String(id)];
    return target?.node === nodeID && portsCanLink(source, target);
  }) ?? null;
}

/** The state that must be read before LiteGraph clears a completed drag. */
export interface LinkDropCanvas {
  canvas: HTMLCanvasElement;
  graph: { getNodeOnPos(x: number, y: number, nodes: unknown[], margin: number): unknown } | null;
  visible_nodes: unknown[];
  read_only: boolean;
  allow_interaction: boolean;
  live_mode?: boolean;
  connecting_node?: unknown;
  connecting_input?: { pastaPortId?: number } | null;
  connecting_output?: { pastaPortId?: number } | null;
  convertEventToCanvasOffset(event: MouseEvent): [number, number] | Float32Array;
}

/** Only a primary release on empty canvas starts creation. Node hits (including
 * incompatible ports) stay with the normal connection handler. Bounds matter
 * for touch: implicit pointer capture keeps the canvas as the event target even
 * when the finger leaves it. Pinch, blur, and cancel clear connecting_node first.
 */
export function droppedLinkPort(canvas: LinkDropCanvas, event: MouseEvent): number | undefined {
  const position = linkDropPosition(canvas, event);
  if (!position) return undefined;
  if (canvas.graph!.getNodeOnPos(position[0]!, position[1]!, canvas.visible_nodes, 5)) return undefined;
  return (canvas.connecting_output || canvas.connecting_input)?.pastaPortId;
}

/** Shared release guards for the empty-canvas picker and explicit port drops. */
export function linkDropPosition(canvas: LinkDropCanvas, event: MouseEvent): [number, number] | Float32Array | undefined {
  if (!canvas.graph || canvas.read_only || !canvas.allow_interaction || canvas.live_mode
    || !canvas.connecting_node || event.button !== 0 || (event as PointerEvent).isPrimary === false
    || (event.type !== "mouseup" && event.type !== "pointerup")) return undefined;
  const rect = canvas.canvas.getBoundingClientRect();
  if (event.clientX < rect.left || event.clientX >= rect.right
    || event.clientY < rect.top || event.clientY >= rect.bottom) return undefined;
  const hit = canvas.canvas.ownerDocument.elementFromPoint?.(event.clientX, event.clientY);
  if (hit && hit !== canvas.canvas) return undefined;
  return canvas.convertEventToCanvasOffset(event);
}

export type GraphSearchDialog = HTMLDivElement & { close(): void };

/** Keep the stock keyboard picker, with a touch cancel button and input events
 * for mobile keyboards. Fit it to the visual viewport when the keyboard opens.
 * Graph zoom and dialog placement must not change the node's spawn position.
 */
export function fitGraphSearchDialog(dialog: GraphSearchDialog, event: MouseEvent, cancelLabel: string): void {
  const win = dialog.ownerDocument.defaultView!;
  dialog.classList.add("pasta-node-picker");
  dialog.setAttribute("role", "dialog");
  const cancel = dialog.ownerDocument.createElement("button");
  cancel.type = "button";
  cancel.textContent = cancelLabel;
  cancel.className = "node-picker-cancel";
  cancel.addEventListener("click", () => dialog.close());
  dialog.insertBefore(cancel, dialog.querySelector(".helper"));
  const input = dialog.querySelector("input")!;
  const searchLabel = dialog.querySelector(".name")?.textContent ?? "Search";
  input.setAttribute("aria-label", searchLabel);
  dialog.setAttribute("aria-label", searchLabel);
  const clearTap = installGraphTouchTap(dialog, ".lite-search-item, .node-picker-cancel");
  input.addEventListener("input", () => {
    // LiteGraph 0.7 refreshes search only on keydown. Mobile IME and paste can
    // change the text without that event. Use its existing debounced refresh.
    input.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Unidentified" }));
  });
  const fit = (): void => {
    const viewport = win.visualViewport;
    const x = viewport?.offsetLeft ?? 0;
    const y = viewport?.offsetTop ?? 0;
    const width = viewport?.width ?? win.innerWidth;
    const height = viewport?.height ?? win.innerHeight;
    const margin = 8;
    dialog.style.transform = "none";
    dialog.style.width = `${Math.min(360, width - margin * 2)}px`;
    dialog.style.maxHeight = `${height - margin * 2}px`;
    const bounds = dialog.getBoundingClientRect();
    dialog.style.left = `${Math.max(x + margin, Math.min(event.clientX - 80, x + width - bounds.width - margin))}px`;
    dialog.style.top = `${Math.max(y + margin, Math.min(event.clientY - 20, y + height - bounds.height - margin))}px`;
  };
  const close = dialog.close;
  let closed = false;
  dialog.close = () => {
    if (closed) return;
    closed = true;
    clearTap();
    win.removeEventListener("resize", fit);
    win.visualViewport?.removeEventListener("resize", fit);
    win.visualViewport?.removeEventListener("scroll", fit);
    close.call(dialog);
  };
  win.addEventListener("resize", fit);
  win.visualViewport?.addEventListener("resize", fit);
  win.visualViewport?.addEventListener("scroll", fit);
  fit();
}

/** Activate menu items on a completed touch tap, even without mouse events. */
export function installGraphTouchTap(container: HTMLElement, selector: string): () => void {
  // A canvas drag can suppress compatibility mouse events on touch devices.
  // Activate a deliberate tap ourselves. A scroll, pinch, or canceled pointer
  // must not select a result. Ignore a later native click from the same tap.
  let tap: { id: number; x: number; y: number; target: HTMLElement } | null = null;
  let touchTarget: HTMLElement | null = null;
  container.addEventListener("pointerdown", (pointer) => {
    if (pointer.pointerType !== "touch") return;
    tap = null;
    if (!pointer.isPrimary) return;
    const target = (pointer.target as Element).closest<HTMLElement>(selector);
    if (target) tap = { id: pointer.pointerId, x: pointer.clientX, y: pointer.clientY, target };
  });
  container.addEventListener("pointermove", (pointer) => {
    if (tap?.id === pointer.pointerId && Math.hypot(pointer.clientX - tap.x, pointer.clientY - tap.y) > 8) tap = null;
  });
  container.addEventListener("pointercancel", () => { tap = null; });
  container.addEventListener("pointerup", (pointer) => {
    const released = tap;
    tap = null;
    if (!released || released.id !== pointer.pointerId || !pointer.isPrimary
      || Math.hypot(pointer.clientX - released.x, pointer.clientY - released.y) > 8
      || !released.target.contains(pointer.target as Node)) return;
    touchTarget = released.target;
    pointer.preventDefault();
    released.target.click();
  });
  container.addEventListener("click", (click) => {
    if (!click.isTrusted || !touchTarget?.contains(click.target as Node)) return;
    click.preventDefault();
    click.stopImmediatePropagation();
  }, { capture: true });
  return () => { tap = null; };
}
