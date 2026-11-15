/** LiteGraph's input fields are not all present in its public type declarations. */
interface SelectionCanvas {
  processMouseDown(event: MouseEvent): unknown;
  processMouseUp(event: MouseEvent): unknown;
  deselectAllNodes(): void;
  convertEventToCanvasOffset(event: MouseEvent): [number, number];
  graph: {
    getNodeOnPos(x: number, y: number, nodes: unknown[], margin?: number): unknown;
    getGroupOnPos(x: number, y: number): unknown;
  } | null;
  visible_nodes: unknown[];
  visible_links: { _pos?: [number, number] }[];
  read_only: boolean;
  live_mode: boolean;
  allow_interaction: boolean;
  dragging_canvas: boolean;
  pointer_is_down: boolean;
  connecting_node: unknown;
  dragging_rectangle: Float32Array | null;
}

/**
 * Install once on the prototype, before LiteGraph binds its input listeners.
 * All panel hosts use this rule. Input type, not host or screen width, decides
 * whether a drag selects: touch and pen keep their existing controls.
 *
 * Let LiteGraph initialize its document listeners and pointer state first, then
 * replace only an empty-background pan with its native selection rectangle.
 * Space sets dragging_canvas before pointer-down, so Space-drag still pans.
 * Modifiers, nodes (including ports), groups, and link centers keep their actions.
 * Native move/up and the panel's cancel/blur cleanup own the rectangle lifetime.
 */
export function installGraphDragSelection(prototype: SelectionCanvas): void {
  const up = prototype.processMouseUp;
  prototype.processMouseUp = function (event: MouseEvent): unknown {
    // LiteGraph replaces selection only when the rectangle hits a node. Clear
    // first so an empty rectangle also replaces it. Shift keeps additive use.
    // Do this on release: a canceled drag must keep the previous selection.
    if (event.button === 0 && (event as PointerEvent).isPrimary !== false
      && this.graph && this.dragging_rectangle && !event.shiftKey) {
      const [x, y] = this.convertEventToCanvasOffset(event);
      const rectangle = this.dragging_rectangle;
      // Match LiteGraph's area/click split. A small Ctrl-click on a node must
      // still toggle that node within the existing selection.
      if ((Math.abs(rectangle[2]!) > 10 && Math.abs(rectangle[3]!) > 10)
        || !this.graph.getNodeOnPos(x, y, this.visible_nodes)) this.deselectAllNodes();
    }
    return up.call(this, event);
  };
  const down = prototype.processMouseDown;
  prototype.processMouseDown = function (event: MouseEvent): unknown {
    const pointer = event as PointerEvent;
    let start: [number, number] | null = null;
    if ((!pointer.pointerType || pointer.pointerType === "mouse")
      && pointer.isPrimary !== false && event.button === 0
      && !event.ctrlKey && !event.metaKey && !event.altKey && !event.shiftKey
      && this.graph && this.allow_interaction && !this.read_only && !this.live_mode
      && !this.dragging_canvas && !this.pointer_is_down && !this.connecting_node) {
      const position = this.convertEventToCanvasOffset(event);
      const [x, y] = [position[0], position[1]];
      const onLink = this.visible_links.some(({ _pos: p }) => p
        && Math.abs(x - p[0]) <= 4 && Math.abs(y - p[1]) <= 4);
      if (!onLink && !this.graph.getNodeOnPos(x, y, this.visible_nodes, 5)
        && !this.graph.getGroupOnPos(x, y)) start = position;
    }
    const result = down.call(this, event);
    if (start && this.dragging_canvas) {
      this.dragging_canvas = false;
      this.dragging_rectangle = new Float32Array([start[0], start[1], 1, 1]);
    }
    return result;
  };
}
