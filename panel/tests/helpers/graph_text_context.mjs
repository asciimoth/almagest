// Deterministic font metrics for tests without a browser canvas. Wide glyphs
// exceed LiteGraph's estimate; browser tests also check real font metrics.
export function graphTextContext() {
  const stack = [];
  return {
    font: "12px Arial",
    textAlign: "center",
    save() { stack.push([this.font, this.textAlign]); },
    restore() { [this.font, this.textAlign] = stack.pop(); },
    measureText(text) {
      const width = [...text].reduce((sum, char) => sum + (char === "i" ? 3 : 14), 0);
      return { width, actualBoundingBoxRight: width + 0.5 };
    },
  };
}
