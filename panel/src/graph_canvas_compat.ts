/** The small LiteGraph surface used by the desktop wheel compatibility code. */
export interface ZoomableGraphCanvas {
  allow_dragcanvas: boolean;
  ds: {
    scale: number;
    changeScale(scale: number, center: [number, number]): void;
  };
  graph: { change(): void } | null;
}

/** The small LiteGraph surface needed when a hidden canvas becomes visible. */
export interface DrawableGraphCanvas {
  setDirty(foreground: boolean, background: boolean): void;
  draw(forceForeground: boolean, forceBackground: boolean): void;
}

export interface PinchZoomGraphCanvas {
  allow_dragcanvas: boolean;
  ds: {
    scale: number;
    offset: [number, number] | Float32Array;
    changeScale(scale: number, center: [number, number]): void;
  };
  graph: { change(): void } | null;
}

export interface SearchableGraphCanvas {
  search_box?: (HTMLElement & { close(): void }) | null;
  allow_searchbox: boolean;
  read_only: boolean;
  allow_interaction: boolean;
  canvas: HTMLCanvasElement;
  processContextMenu(node: unknown, event: MouseEvent): void;
  visible_nodes: unknown[];
  graph: {
    getNodeOnPos(x: number, y: number, nodes: unknown[], margin: number): unknown;
  } | null;
  convertEventToCanvasOffset(event: MouseEvent): [number, number] | Float32Array;
  showSearchBox(event: MouseEvent): void;
}

type TouchPointer = Pick<PointerEvent, "pointerId" | "pointerType" | "clientX" | "clientY">;

/** Add the two-pointer zoom behavior that LiteGraph 0.7 does not implement. */
export class GraphPinchZoom {
  private readonly pointers = new Map<number, { x: number; y: number }>();
  private pinching = false;
  private previousCenter: [number, number] | null = null;
  private previousDistance = 0;

  constructor(
    private readonly canvas: PinchZoomGraphCanvas,
    private readonly element: Pick<HTMLElement, "getBoundingClientRect">,
  ) {}

  start(event: TouchPointer): boolean {
    if (event.pointerType !== "touch" || !this.canvas.allow_dragcanvas) return false;
    this.pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (this.pointers.size < 2) return this.pinching;
    this.pinching = true;
    this.rememberGeometry();
    return true;
  }

  move(event: TouchPointer): boolean {
    if (event.pointerType !== "touch" || !this.pointers.has(event.pointerId)) return false;
    this.pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (!this.pinching || this.pointers.size < 2) return this.pinching;

    const geometry = this.geometry();
    if (!geometry) return true;
    if (!this.previousCenter || this.previousDistance <= 0) {
      this.previousCenter = geometry.center;
      this.previousDistance = geometry.distance;
      return true;
    }
    const rect = this.element.getBoundingClientRect();
    const oldCenter: [number, number] = [
      this.previousCenter[0] - rect.left,
      this.previousCenter[1] - rect.top,
    ];
    this.canvas.ds.changeScale(this.canvas.ds.scale * geometry.distance / this.previousDistance, oldCenter);
    this.canvas.ds.offset[0] += (geometry.center[0] - this.previousCenter[0]) / this.canvas.ds.scale;
    this.canvas.ds.offset[1] += (geometry.center[1] - this.previousCenter[1]) / this.canvas.ds.scale;
    this.previousCenter = geometry.center;
    this.previousDistance = geometry.distance;
    this.canvas.graph?.change();
    return true;
  }

  end(event: TouchPointer): boolean {
    if (event.pointerType !== "touch" || !this.pointers.has(event.pointerId)) return false;
    const handled = this.pinching;
    this.pointers.delete(event.pointerId);
    if (this.pointers.size === 0) {
      this.pinching = false;
      this.previousCenter = null;
      this.previousDistance = 0;
    } else if (this.pointers.size >= 2) {
      this.rememberGeometry();
    }
    return handled;
  }

  cancel(): void {
    this.pointers.clear();
    this.pinching = false;
    this.previousCenter = null;
    this.previousDistance = 0;
  }

  private rememberGeometry(): void {
    const geometry = this.geometry();
    this.previousCenter = geometry?.center ?? null;
    this.previousDistance = geometry?.distance ?? 0;
  }

  private geometry(): { center: [number, number]; distance: number } | null {
    const [first, second] = [...this.pointers.values()];
    if (!first || !second) return null;
    return {
      center: [(first.x + second.x) / 2, (first.y + second.y) / 2],
      distance: Math.hypot(second.x - first.x, second.y - first.y),
    };
  }
}

/**
 * Use the flat node search for background right-clicks in every panel host.
 *
 * LiteGraph calls processContextMenu from mouse/pointer down. Its canvas-only
 * contextmenu listener can miss the later browser event: the search dialog may
 * already cover the pointer. Capture that event on the document and match the
 * opening position so the browser menu stays closed without affecting later
 * right-clicks inside the search dialog.
 * Disable its automatic search paths. The panel handles link drops separately
 * with Pasta port metadata, after LiteGraph finishes the release event.
 * showSearchBox itself does not require allow_searchbox to be true.
 *
 * A touch long press or second pinch pointer must not open a background picker.
 * Check the event first so a mouse works after touch input.
 * Node and port menus must stay disabled: they change only the local mirror.
 */
export function installGraphNodePicker(
  canvas: SearchableGraphCanvas,
  lastPointerType: () => string | null,
  openLinkMenu?: (event: MouseEvent) => boolean,
): void {
  canvas.allow_searchbox = false;
  // The panel disables LiteGraph's mouse-leave timeout so users can reach
  // picker controls. Close on an outside press instead, before canvas input
  // starts a selection or pan. Do not consume the press or close for controls
  // inside the picker. mousedown also covers browsers without Pointer Events.
  const dismissOutside = (event: Event): void => {
    const picker = canvas.search_box;
    if (picker && !event.composedPath().includes(picker)) picker.close();
  };
  canvas.canvas.ownerDocument.addEventListener("pointerdown", dismissOutside, { capture: true });
  canvas.canvas.ownerDocument.addEventListener("mousedown", dismissOutside, { capture: true });
  let openedAt: { x: number; y: number; time: number } | null = null;
  canvas.canvas.ownerDocument.addEventListener("contextmenu", (event) => {
    if (!openedAt) return;
    const matches = Date.now() - openedAt.time < 5000
      && Math.abs(event.clientX - openedAt.x) <= 2
      && Math.abs(event.clientY - openedAt.y) <= 2;
    if (!matches) return;
    openedAt = null;
    event.preventDefault();
    event.stopPropagation();
  }, { capture: true });
  canvas.processContextMenu = (node, event) => {
    const pointerType = (event as PointerEvent).pointerType || lastPointerType();
    if (pointerType === "touch" || node || event.button !== 2) return;
    if (!canvas.graph || canvas.read_only || !canvas.allow_interaction) return;
    const position = canvas.convertEventToCanvasOffset(event);
    if (canvas.graph.getNodeOnPos(position[0], position[1], canvas.visible_nodes, 5)) return;
    openedAt = { x: event.clientX, y: event.clientY, time: Date.now() };
    if (!openLinkMenu?.(event)) canvas.showSearchBox(event);
    event.preventDefault();
    event.stopPropagation();
  };
}

/**
 * Apply one standard WheelEvent to LiteGraph.
 *
 * LiteGraph 0.7 listens for legacy `mousewheel` events. WebKitGTK sends the
 * standard `wheel` event instead, so the Tauri panel supplies this adapter.
 * The zoom center uses canvas-local coordinates, as DragAndScale requires.
 */
export function applyStandardWheelZoom(
  canvas: ZoomableGraphCanvas,
  element: Pick<HTMLElement, "getBoundingClientRect">,
  event: Pick<WheelEvent, "clientX" | "clientY" | "deltaY" | "preventDefault">,
): boolean {
  if (!canvas.graph || !canvas.allow_dragcanvas || !Number.isFinite(event.deltaY) || event.deltaY === 0) {
    return false;
  }

  const rect = element.getBoundingClientRect();
  const factor = event.deltaY < 0 ? 1.1 : 1 / 1.1;
  canvas.ds.changeScale(canvas.ds.scale * factor, [event.clientX - rect.left, event.clientY - rect.top]);
  canvas.graph.change();
  event.preventDefault();
  return true;
}

/** Force a complete frame after the graph panel returns from `display: none`. */
export function redrawRevealedGraph(canvas: DrawableGraphCanvas): void {
  canvas.setDirty(true, true);
  canvas.draw(true, true);
}
