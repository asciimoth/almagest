interface PanCanvas {
  canvas: HTMLCanvasElement;
  graph: { change(): void } | null;
  allow_dragcanvas: boolean;
  pointer_is_down: boolean;
  dragging_canvas: boolean;
  _mousedown_callback: EventListener;
  ds: { scale: number; offset: [number, number] | Float32Array };
  processMouseDown(event: MouseEvent): unknown;
  processMouseUp(event: MouseEvent): unknown;
  setDirty(foreground: boolean, background: boolean): void;
}

/**
 * Reserve mouse right-button input until click or drag is known. LiteGraph
 * opens menus and changes node selection on down, which would interrupt a pan.
 * Replay its down/up pair only for a click. Touch and pen retain native input.
 * Document listeners track a drag outside the canvas without pointer capture
 * (capture would retarget picker events). The threshold uses screen pixels.
 * This adapter is shared by daemon, webdemo, and native desktop panels.
 */
export function installGraphRightDrag(canvas: PanCanvas, pointerEvents: boolean): void {
  const element = canvas.canvas;
  const doc = element.ownerDocument;
  const prefix = pointerEvents ? "pointer" : "mouse";
  // LiteGraph binds down in capture mode during construction. Move that
  // listener after our interceptor; adding another capture listener alone
  // would let LiteGraph open the picker before we can recognize a drag.
  element.removeEventListener(`${prefix}down`, canvas._mousedown_callback, true);
  let gesture: { down: MouseEvent; id: number | undefined; x: number; y: number; dragged: boolean } | null = null;
  let released: { x: number; y: number; time: number } | null = null;
  const cancel = (): void => {
    if (!gesture) return;
    gesture = null;
    canvas.pointer_is_down = false;
    canvas.dragging_canvas = false;
  };
  const matches = (event: MouseEvent): boolean => Boolean(gesture
    && (!pointerEvents || gesture.id === (event as PointerEvent).pointerId));
  element.addEventListener(`${prefix}down`, (raw) => {
    const event = raw as PointerEvent;
    if (event.button !== 2 || (event.pointerType && event.pointerType !== "mouse")
      || event.isPrimary === false || !canvas.graph || !canvas.allow_dragcanvas
      || canvas.pointer_is_down || gesture) return;
    gesture = { down: event, id: event.pointerId, x: event.clientX, y: event.clientY, dragged: false };
    canvas.pointer_is_down = true;
    element.focus({ preventScroll: true });
    event.preventDefault();
    event.stopImmediatePropagation();
  }, { capture: true });
  element.addEventListener(`${prefix}down`, canvas._mousedown_callback, true);
  doc.addEventListener(`${prefix}move`, (raw) => {
    const event = raw as MouseEvent;
    if (!matches(event) || !gesture) return;
    if (!(event.buttons & 2) || !canvas.pointer_is_down || !canvas.graph || !canvas.allow_dragcanvas) {
      cancel();
      return;
    }
    if (Math.hypot(event.clientX - gesture.down.clientX, event.clientY - gesture.down.clientY) > 4) {
      gesture.dragged = true;
    }
    if (gesture.dragged) {
      canvas.dragging_canvas = true;
      canvas.ds.offset[0] += (event.clientX - gesture.x) / canvas.ds.scale;
      canvas.ds.offset[1] += (event.clientY - gesture.y) / canvas.ds.scale;
      gesture.x = event.clientX;
      gesture.y = event.clientY;
      canvas.setDirty(true, true);
      canvas.graph.change();
    }
    event.preventDefault();
    event.stopPropagation();
  }, { capture: true });
  doc.addEventListener(`${prefix}up`, (raw) => {
    const event = raw as MouseEvent;
    if (event.button !== 2 || !matches(event) || !gesture) return;
    const current = gesture;
    const active = canvas.pointer_is_down && canvas.graph && canvas.allow_dragcanvas;
    if (active && Math.hypot(event.clientX - current.down.clientX, event.clientY - current.down.clientY) > 4) {
      current.dragged = true;
    }
    if (active && current.dragged) {
      // Include the final displacement even if the browser omitted a move.
      canvas.ds.offset[0] += (event.clientX - current.x) / canvas.ds.scale;
      canvas.ds.offset[1] += (event.clientY - current.y) / canvas.ds.scale;
      canvas.setDirty(true, true);
      canvas.graph?.change();
    }
    cancel();
    released = { x: event.clientX, y: event.clientY, time: Date.now() };
    if (active && !current.dragged) {
      canvas.processMouseDown(current.down);
      canvas.processMouseUp(event);
    }
    event.preventDefault();
    event.stopPropagation();
  }, { capture: true });
  doc.addEventListener("contextmenu", (event) => {
    // Browsers emit contextmenu either on down or after up. Suppress both,
    // including a release outside the canvas or over the newly opened picker.
    if (!gesture && !(released && Date.now() - released.time < 1000
      && Math.abs(event.clientX - released.x) <= 2 && Math.abs(event.clientY - released.y) <= 2)) return;
    released = null;
    event.preventDefault();
  }, { capture: true });
  doc.addEventListener("pointercancel", (event) => { if (matches(event)) cancel(); }, { capture: true });
  doc.defaultView?.addEventListener("blur", cancel);
  doc.defaultView?.addEventListener("pagehide", cancel);
}
