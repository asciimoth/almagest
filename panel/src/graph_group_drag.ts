interface DragNode {
  id: string | number;
  is_selected?: boolean;
}

interface GroupDragCanvas {
  processNodeSelected(node: DragNode, event?: MouseEvent): void;
  onNodeSelected?: (node: DragNode) => void;
  node_dragged: DragNode | null;
  selected_nodes: Record<string, DragNode>;
  dragging_canvas: boolean;
  multi_select: boolean;
}

/**
 * Keep the selection when a plain press starts a drag on a selected node.
 * LiteGraph already moves selected nodes together, but its default press handler
 * replaces the selection first. Patch only that selection call, after native
 * hit testing has chosen a node drag. Ports, widgets, resize handles, double
 * clicks, and disabled interaction therefore keep their existing input paths.
 *
 * Install once before canvas creation in every panel host. Mouse, touch, and
 * pen share this rule. Modifiers and multi_select retain LiteGraph's selection
 * rules. Native move/up and the panel's cancel/blur handlers own the drag; the
 * existing position flush saves all moved nodes in one optimistic batch.
 */
export function installGraphGroupDrag(prototype: GroupDragCanvas): void {
  const select = prototype.processNodeSelected;
  prototype.processNodeSelected = function (node: DragNode, event?: MouseEvent): void {
    if (event && (event.type === "mousedown" || event.type === "pointerdown")
      && event.button === 0 && (event as PointerEvent).isPrimary !== false
      && !event.shiftKey && !event.ctrlKey && !event.metaKey && !event.altKey
      && !this.multi_select && !this.dragging_canvas
      && this.node_dragged === node && node.is_selected && this.selected_nodes[node.id] === node) {
      // Keep the node callback without emitting a false selection change or
      // clearing the selected nodes' link highlights.
      this.onNodeSelected?.(node);
      return;
    }
    select.call(this, node, event);
  };
}
