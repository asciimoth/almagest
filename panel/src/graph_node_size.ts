type GraphNode = {
  getTitle(): string;
  computeSize(): number[] | Float32Array;
};

type GraphTextCanvas = {
  ctx: CanvasRenderingContext2D;
  title_text_font: string;
};

/**
 * Keep LiteGraph's port/widget layout, but measure the title with the font used
 * to draw it. Its default character-count estimate omits the title icon and
 * can underestimate wide glyphs. Use the host canvas so browser and desktop
 * font substitution is included. Canvas measurements are in graph units;
 * viewport zoom and device pixel ratio must not change the node size.
 */
export function computeGraphNodeSize(
  node: GraphNode,
  canvas: GraphTextCanvas,
  titleHeight: number,
): [number, number] {
  const size = node.computeSize();
  const ctx = canvas.ctx;
  ctx.save();
  try {
    ctx.font = canvas.title_text_font;
    ctx.textAlign = "left";
    const metrics = ctx.measureText(String(node.getTitle()));
    // drawNodeShape starts the title at NODE_TITLE_HEIGHT, after the icon.
    // Include glyph overhang and a right margin inside the node border.
    const width = Math.max(metrics.width, metrics.actualBoundingBoxRight ?? 0);
    return [Math.max(size[0]!, Math.ceil(titleHeight + width + 10)), size[1]!];
  } finally {
    ctx.restore();
  }
}
