import assert from "node:assert/strict";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { trimGraphLabel, drawGraphNodeLabel, installGraphLabelHover } from "../public/build/graph_node_label.js";
import { graphTextContext } from "./helpers/graph_text_context.mjs";

const metrics = { measureText: (text) => ({ width: [...text].length * 10 }) };
test("labels fit measured width, retain short text, and use three dots", () => {
  assert.equal(trimGraphLabel(metrics, "short", 50), "short");
  assert.equal(trimGraphLabel(metrics, "long label", 60), "lon...");
  assert.equal(trimGraphLabel(metrics, "long label", 30), "...");
  assert.equal(trimGraphLabel(metrics, "long label", 29), "");
  assert.equal(trimGraphLabel(metrics, "a\nb\tc", 100), "a b c");
  for (const text of ["W".repeat(100), "界".repeat(100), "🌐".repeat(100), "e\u0301".repeat(100), "👩‍💻".repeat(100)]) {
    for (const width of [0, 30, 50, 70, 123]) {
      const fitted = trimGraphLabel(metrics, text, width);
      assert.ok(metrics.measureText(fitted).width <= width);
      if (fitted) {
        assert.ok(fitted.endsWith("..."));
        const prefix = fitted.slice(0, -3);
        const boundaries = [...new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(text)].map((part) => part.index);
        assert.ok(boundaries.includes(prefix.length), "never split an emoji or accent");
      }
    }
  }
});

test("drawing preserves size, label, and context and does not compress glyphs", () => {
  const ctx = graphTextContext();
  const node = { size: [140, 80], flags: {} };
  const label = "label ".repeat(100);
  const calls = [];
  ctx.fillText = (...args) => { assert.equal(ctx.font, "12px Arial"); calls.push(args); };
  drawGraphNodeLabel(ctx, node, label);
  assert.equal(calls[0].length, 3, "no canvas maxWidth compression");
  assert.ok(ctx.measureText(calls[0][0]).width <= 122);
  assert.deepEqual(node.size, [140, 80]);
  node.flags.collapsed = true;
  drawGraphNodeLabel(ctx, node, label);
  drawGraphNodeLabel(ctx, node, "");
  assert.equal(calls.length, 1);
});

test("hover waits, uses plain full text, and clears on movement and graph changes", () => {
  const dom = new JSDOM("<canvas></canvas>");
  const { window } = dom;
  const element = window.document.querySelector("canvas");
  let pending;
  window.setTimeout = (fn, delay) => { assert.equal(delay, 700); pending = fn; return 1; };
  window.clearTimeout = () => { pending = undefined; };
  let label = "<script>full label</script>\nsecond line";
  const hover = installGraphLabelHover(element, () => label);
  const move = (options = {}) => element.dispatchEvent(new window.MouseEvent("pointermove", { clientX: 20, clientY: 30, ...options }));
  const tooltip = () => window.document.querySelector('[role="tooltip"]');
  move();
  assert.equal(tooltip(), null);
  pending();
  assert.equal(tooltip().textContent, label);
  assert.equal(tooltip().querySelector("script"), null);
  for (const type of ["pointerleave", "pointerdown", "pointercancel", "wheel"]) {
    element.dispatchEvent(new window.Event(type));
    assert.equal(tooltip(), null);
    assert.equal(pending, undefined);
    move(); pending();
  }
  for (const type of ["blur", "resize", "keydown", "pointerdown", "scroll"]) {
    window.dispatchEvent(new window.Event(type));
    assert.equal(tooltip(), null);
    move(); pending();
  }
  hover.reset();
  assert.equal(tooltip(), null);
  move({ buttons: 1 });
  assert.equal(pending, undefined);
  move();
  label = "changed";
  pending();
  assert.equal(tooltip(), null, "reject stale labels after an update");
  hover.dispose();
  move();
  assert.equal(pending, undefined);
  window.close();
});
