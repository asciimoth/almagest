import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { installGraphDragSelection } from "../public/build/graph_drag_selection.js";

const source = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");
function setup(t) {
  const dom = new JSDOM('<canvas tabindex="0"></canvas>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  dom.window.eval(source);
  const { LGraph, LGraphCanvas, LGraphNode } = dom.window;
  installGraphDragSelection(LGraphCanvas.prototype);
  const graph = new LGraph();
  const canvas = new LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.canvas = dom.window.document.querySelector("canvas");
  canvas.allow_searchbox = false;
  canvas.ds.scale = 2;
  canvas.ds.offset = [10, 20];
  const node = new LGraphNode("test");
  node.pos = [80, 100];
  graph.add(node);
  canvas.visible_nodes = [node];
  function send(phase, x = 100, y = 120, options = {}) {
    const { pointerType = "mouse", isPrimary = true, ...init } = options;
    const event = new dom.window.MouseEvent(`${pointerType ? "pointer" : "mouse"}${phase}`, {
      clientX: x, clientY: y, bubbles: true, cancelable: true, ...init,
    });
    Object.defineProperties(event, {
      which: { value: (init.button ?? 0) + 1 },
      pointerType: { value: pointerType }, isPrimary: { value: isPrimary },
    });
    canvas[`processMouse${{ down: "Down", move: "Move", up: "Up" }[phase]}`](event);
  }
  return { canvas, graph, node, send };
}

for (const pointerType of ["mouse", ""]) {
  for (const reverse of [false, true]) {
    test(`native box selection with zoom and pan (${pointerType || "legacy"}, reverse=${reverse})`, (t) => {
      const { canvas, node, send } = setup(t);
      const start = reverse ? [700, 500] : [100, 120];
      const end = reverse ? [100, 120] : [700, 500];
      send("down", ...start, { pointerType });
      assert.ok(canvas.dragging_rectangle);
      assert.equal(canvas.dragging_canvas, false);
      send("move", ...end, { pointerType });
      send("up", ...end, { pointerType });
      assert.equal(canvas.selected_nodes[node.id], node);
      assert.equal(canvas.dragging_rectangle, null);
      assert.deepEqual(Array.from(canvas.ds.offset), [10, 20]);
    });
  }
}

for (const options of [
  { pointerType: "touch" }, { pointerType: "pen" }, { isPrimary: false },
  { button: 1 }, { shiftKey: true }, { altKey: true }, { metaKey: true },
]) {
  test(`other input does not start plain box selection: ${JSON.stringify(options)}`, (t) => {
    const { canvas, send } = setup(t);
    send("down", 100, 120, options);
    assert.equal(canvas.dragging_rectangle, null);
  });
}
for (const [field, value] of [
  ["read_only", true], ["live_mode", true], ["allow_interaction", false],
  ["dragging_canvas", true], ["allow_dragcanvas", false],
]) {
  test(`respects canvas state ${field}`, (t) => {
    const { canvas, send } = setup(t);
    canvas[field] = value;
    send("down");
    assert.equal(canvas.dragging_rectangle, null);
  });
}
test("Ctrl still selects and node drags still move nodes", (t) => {
  const { canvas, node, send } = setup(t);
  send("down", 100, 120, { ctrlKey: true });
  assert.ok(canvas.dragging_rectangle);
  send("up");
  send("down", 220, 260);
  assert.equal(canvas.dragging_rectangle, null);
  assert.equal(canvas.node_dragged, node);
});
test("link center retains its menu", (t) => {
  const { canvas, send } = setup(t);
  canvas.visible_links = [{ _pos: [40, 40] }];
  let opened = 0;
  canvas.showLinkMenu = () => opened++;
  send("down");
  assert.equal(opened, 1);
  assert.equal(canvas.dragging_rectangle, null);
});
test("right click retains its context menu", (t) => {
  const { canvas, send } = setup(t);
  let opened = 0;
  canvas.processContextMenu = () => opened++;
  send("down", 100, 120, { button: 2 });
  assert.equal(opened, 1);
  assert.equal(canvas.dragging_rectangle, null);
});

test("Space key and middle button still pan", (t) => {
  const { canvas, send } = setup(t);
  canvas.processKey({ type: "keydown", keyCode: 32, target: { localName: "canvas" }, preventDefault() {}, stopPropagation() {}, stopImmediatePropagation() {} });
  send("down");
  send("move", 140, 160);
  assert.equal(canvas.dragging_rectangle, null);
  assert.deepEqual(Array.from(canvas.ds.offset), [30, 40]);
  send("up", 140, 160);
  canvas.processKey({ type: "keyup", keyCode: 32, target: { localName: "canvas" }, preventDefault() {}, stopPropagation() {}, stopImmediatePropagation() {} });
  send("down", 100, 120, { button: 1 });
  send("move", 140, 160, { button: 1 });
  assert.deepEqual(Array.from(canvas.ds.offset), [50, 60]);
});

test("port drags still start connections", (t) => {
  const { canvas, node, send } = setup(t);
  node.addOutput("out", "number");
  const [x, y] = node.getConnectionPos(false, 0);
  send("down", (x + 10) * 2, (y + 20) * 2);
  assert.equal(canvas.dragging_rectangle, null);
  assert.equal(canvas.connecting_node, node);
});

test("group drags retain group movement", (t) => {
  const { canvas, graph, send } = setup(t);
  const group = new canvas.canvas.ownerDocument.defaultView.LGraphGroup("group");
  group.pos = [20, 20];
  graph.add(group);
  send("down");
  assert.equal(canvas.dragging_rectangle, null);
  assert.equal(canvas.selected_group, group);
});

test("all panel hosts install the rule in shared initialization", async () => {
  const app = await readFile(new URL("../src/app.ts", import.meta.url), "utf8");
  assert.match(app, /installGraphDragSelection\(LGraphCanvas\.prototype\)/);
  const init = app.slice(app.indexOf("function initGraph()"), app.indexOf("function installDesktopGraphWheel()"));
  assert.ok(init.indexOf("installLiteGraphPointerGuard();") < init.indexOf("new LGraphCanvas("));
});

for (const ctrlKey of [false, true]) {
  test(`empty area replaces previous selection (Ctrl=${ctrlKey})`, (t) => {
    const { canvas, node, send } = setup(t);
    canvas.selectNodes([node]);
    let changed = 0;
    canvas.onSelectionChange = () => changed++;
    send("down", 800, 600, { ctrlKey });
    assert.equal(canvas.selected_nodes[node.id], node, "keep selection until release");
    send("move", 900, 700, { ctrlKey });
    send("up", 900, 700, { ctrlKey });
    assert.deepEqual(Object.keys(canvas.selected_nodes), []);
    assert.equal(node.is_selected, false);
    assert.ok(changed > 0, "update the side panel for empty selection");
  });
}

test("Shift area selection keeps previous selection even for an empty area", (t) => {
  const { canvas, node, send } = setup(t);
  canvas.selectNodes([node]);
  send("down", 800, 600, { ctrlKey: true, shiftKey: true });
  send("move", 900, 700, { ctrlKey: true, shiftKey: true });
  send("up", 900, 700, { ctrlKey: true, shiftKey: true });
  assert.equal(canvas.selected_nodes[node.id], node);
});

test("secondary pointer release cannot clear the current selection", (t) => {
  const { canvas, node, send } = setup(t);
  canvas.selectNodes([node]);
  send("down", 800, 600);
  send("up", 900, 700, { isPrimary: false });
  assert.equal(canvas.selected_nodes[node.id], node);
  assert.ok(canvas.dragging_rectangle);
});

test("new area replaces old nodes with the nodes it contains", (t) => {
  const { canvas, graph, node, send } = setup(t);
  const old = new node.constructor("old");
  old.pos = [800, 800];
  graph.add(old);
  canvas.selectNodes([old]);
  send("down", 100, 120);
  send("move", 700, 500);
  send("up", 700, 500);
  assert.deepEqual(Object.keys(canvas.selected_nodes), [String(node.id)]);
  assert.equal(old.is_selected, false);
});

test("Ctrl-click still adds a node to an existing selection", (t) => {
  const { canvas, graph, node, send } = setup(t);
  const old = new node.constructor("old");
  old.pos = [800, 800];
  graph.add(old);
  canvas.selectNodes([old]);
  send("down", 220, 260, { ctrlKey: true });
  send("up", 220, 260, { ctrlKey: true });
  assert.equal(canvas.selected_nodes[old.id], old);
  assert.equal(canvas.selected_nodes[node.id], node);
});
