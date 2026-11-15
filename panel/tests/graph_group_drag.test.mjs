import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { installGraphGroupDrag } from "../public/build/graph_group_drag.js";
import { installGraphDragSelection } from "../public/build/graph_drag_selection.js";
import { formatPosition, nodePositionMap, selectedNodeIDs } from "../public/build/pasta_model.js";
import { preservePendingNodePositions, shouldDeferGraphUpdate } from "../public/build/graph_update_guard.js";

const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
const litegraph = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

// Use the vendored input handlers and the real panel wrappers, backend routing,
// and optimistic save callbacks. Only the transport reply and DOM layout are
// simulated. This catches changes that helper-only selection tests cannot see.
function setup(t, { host = "admin", pointer = "mouse", patch = true } = {}) {
  const dom = new JSDOM('<canvas tabindex="0"></canvas>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  const w = dom.window;
  w.eval(litegraph);
  w.LiteGraph.pointerevents_method = pointer === "legacy" ? "mouse" : "pointer";
  Object.assign(w, {
    installGraphGroupDrag: patch ? installGraphGroupDrag : () => {}, installGraphDragSelection,
    formatPosition, nodePositionMap, selectedNodeIDs,
    liteGraphWidgetSelectionGuardInstalled: false, liteGraphPointerGuardInstalled: false,
    droppedLinkPort: () => undefined, canCreateGraphNode: () => false,
    updateSidekick() {}, rendering: false, currentPanelMode: host,
    pendingNodePositions: new Map(), snapshot: { nodes: {} },
    log() {}, errorMessage: (e) => e.message,
  });
  for (const [start, end] of [
    ["function installLiteGraphWidgetSelectionGuard()", "function installPastaPalette()"],
    ["function restoreGraphSelection(", "function nodeTitle("],
    ["function flushNodePositions()", "function currentSelectedNodeIDs()"],
    ["async function backend(", "function registerLiteGraphNode()"],
  ]) w.eval(app.slice(app.indexOf(start), app.indexOf(end)));
  w.installLiteGraphWidgetSelectionGuard();
  w.installLiteGraphPointerGuard();
  const graph = w.graph = new w.LGraph();
  const canvas = w.canvas = new w.LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.canvas = w.document.querySelector("canvas");
  canvas.ds.scale = 2;
  canvas.ds.offset = [10, 20];
  canvas.allow_searchbox = false;
  canvas.allow_reconnect_links = false;
  canvas.last_mouseclick = -Infinity;
  const nodes = [[80, 100], [340, 200], [600, 300]].map((position, i) => {
    const node = new w.LGraphNode(`node ${i}`);
    node.pos = position;
    node.size = [180, 100];
    graph.add(node);
    w.snapshot.nodes[node.id] = { position: formatPosition(node.pos), label: "initial" };
    return node;
  });
  nodes[0].addOutput("out", "number");
  nodes[1].addInput("in", "number");
  const link = nodes[0].connect(0, nodes[1], 0);
  for (const node of nodes) node.size = [180, 100];
  canvas.visible_nodes = graph._nodes;
  canvas.selectNodes(nodes.slice(0, 2));
  canvas.onNodeMoved = w.flushNodePositions;
  const requests = [];
  w.request = (surface, method, payload) => new Promise((resolve, reject) => {
    requests.push({ surface, method, payload: structuredClone(payload), resolve, reject });
  });
  let refreshes = 0;
  const saved = structuredClone(w.snapshot.nodes);
  w.requestSnapshot = async () => {
    refreshes++;
    w.snapshot.nodes = preservePendingNodePositions(structuredClone(saved), w.pendingNodePositions, true);
  };
  function send(phase, x = 130, y = 110, options = {}) {
    const event = new w.MouseEvent(`${pointer === "legacy" ? "mouse" : "pointer"}${phase}`, {
      clientX: (x + canvas.ds.offset[0]) * canvas.ds.scale,
      clientY: (y + canvas.ds.offset[1]) * canvas.ds.scale,
      bubbles: true, cancelable: true, button: 0, ...options,
    });
    Object.defineProperties(event, {
      which: { value: (options.button ?? 0) + 1 },
      pointerType: { value: pointer === "legacy" ? undefined : pointer },
      isPrimary: { value: pointer === "legacy" ? undefined : options.isPrimary ?? true },
    });
    canvas[`processMouse${{ down: "Down", move: "Move", up: "Up" }[phase]}`](event);
  }
  const positions = () => nodes.map((node) => [node.pos[0], node.pos[1]]);
  return { w, canvas, graph, nodes, link, send, positions, requests, refreshes: () => refreshes };
}

for (const host of ["admin", "webdemo", "desktop"]) {
  for (const pointer of ["mouse", "legacy", "touch", "pen"]) {
    test(`${host}/${pointer}: selected nodes move immediately and save as one batch`, async (t) => {
      const s = setup(t, { host, pointer });
      const { w, canvas, nodes, link, send, requests } = s;
      let selectionChanges = 0;
      const selectedCallbacks = [];
      canvas.onSelectionChange = () => selectionChanges++;
      canvas.onNodeSelected = (node) => selectedCallbacks.push(node.id);
      send("down");
      assert.equal(canvas.node_dragged, nodes[0]);
      assert.deepEqual(selectedNodeIDs(canvas.selected_nodes), [1, 2]);
      assert.equal(canvas.highlighted_links[link.id], true);
      assert.equal(selectionChanges, 0);
      assert.deepEqual(selectedCallbacks, [1]);
      send("move", 150, 140);
      assert.deepEqual(s.positions(), [[100, 130], [360, 230], [600, 300]]);
      assert.equal(requests.length, 0, "no writes during pointer movement");
      assert.equal(shouldDeferGraphUpdate(canvas, Object.keys(w.snapshot.nodes)), true);
      send("move", 170, 150);
      send("up", 170, 150);
      assert.deepEqual(s.positions(), [[120, 140], [380, 240], [600, 300]]);
      assert.equal(requests.length, 1);
      assert.equal(requests[0].surface, "engine");
      assert.equal(requests[0].method, "move_nodes");
      assert.deepEqual(requests[0].payload, { workspace: "main", positions: {
        1: '{"x":120,"y":140}', 2: '{"x":380,"y":240}',
      } });
      assert.equal(w.pendingNodePositions.size, 2);
      assert.equal(w.snapshot.nodes[2].position, requests[0].payload.positions[2]);
      assert.equal(shouldDeferGraphUpdate(canvas, Object.keys(w.snapshot.nodes)), false);
      w.flushNodePositions(); // The release-frame fallback must not save twice.
      assert.equal(requests.length, 1);

      const stale = { 1: { position: "old", label: "updated" }, 2: { position: "old" } };
      const kept = preservePendingNodePositions(stale, w.pendingNodePositions);
      assert.equal(kept[1].label, "updated");
      assert.equal(kept[1].position, requests[0].payload.positions[1]);
      assert.equal(kept[2].position, requests[0].payload.positions[2]);
      requests[0].resolve({});
      await settle();
      preservePendingNodePositions(kept, w.pendingNodePositions);
      assert.equal(w.pendingNodePositions.size, 0);
      assert.equal(s.refreshes(), 0);
    });
  }
}

test("dragging the other selected node moves the same set", (t) => {
  const s = setup(t);
  s.send("down", 390, 210);
  s.send("move", 370, 180);
  s.send("up", 370, 180);
  assert.deepEqual(s.positions(), [[60, 70], [320, 170], [600, 300]]);
  assert.equal(s.requests[0].method, "move_nodes");
});

test("box selection can be followed by a group drag", (t) => {
  const s = setup(t);
  s.canvas.deselectAllNodes();
  s.send("down", 20, 20);
  s.send("move", 550, 310);
  s.send("up", 550, 310);
  assert.deepEqual(selectedNodeIDs(s.canvas.selected_nodes), [1, 2]);
  s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
  assert.deepEqual(s.positions(), [[100, 130], [360, 230], [600, 300]]);
  assert.equal(s.requests.length, 1);
});

test("press and release without movement keeps selection and sends no write", (t) => {
  const s = setup(t);
  s.send("down"); s.send("up");
  assert.deepEqual(selectedNodeIDs(s.canvas.selected_nodes), [1, 2]);
  assert.equal(s.requests.length, 0);
});

test("dragging an unselected node replaces selection and saves only that node", (t) => {
  const s = setup(t);
  s.send("down", 650, 310);
  s.send("move", 670, 340);
  s.send("up", 670, 340);
  assert.deepEqual(selectedNodeIDs(s.canvas.selected_nodes), [3]);
  assert.deepEqual(s.positions(), [[80, 100], [340, 200], [620, 330]]);
  assert.equal(s.requests[0].method, "set_node_position");
  assert.deepEqual(s.requests[0].payload, { workspace: "main", id: 3, position: '{"x":620,"y":330}' });
});

for (const [field, value] of [["read_only", true], ["live_mode", true], ["allow_interaction", false], ["allow_dragnodes", false]]) {
  test(`${field} prevents group movement`, (t) => {
    const s = setup(t);
    s.canvas[field] = value;
    s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
    assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
    assert.equal(s.requests.length, 0);
  });
}

// Compare actions outside the new rule to unpatched LiteGraph. In particular,
// Shift/Ctrl toggles must not become synthetic additive drag events.
for (const options of [{ shiftKey: true }, { ctrlKey: true }, { metaKey: true }, { altKey: true }, { button: 1 }, { button: 2 }]) {
  test(`other input retains native behavior: ${JSON.stringify(options)}`, (t) => {
    const states = [false, true].map((patch) => {
      const s = setup(t, { patch });
      let menus = 0;
      s.canvas.processContextMenu = () => menus++;
      s.send("down", 130, 110, options);
      s.send("move", 150, 140, options);
      s.send("up", 150, 140, options);
      return { positions: s.positions(), selected: selectedNodeIDs(s.canvas.selected_nodes),
        offset: Array.from(s.canvas.ds.offset), menus, methods: s.requests.map((r) => r.method) };
    });
    assert.deepEqual(states[1], states[0]);
  });
}

test("Space-drag pans without moving nodes", (t) => {
  const s = setup(t);
  s.canvas.processKey({ type: "keydown", keyCode: 32, target: { localName: "canvas" },
    preventDefault() {}, stopPropagation() {}, stopImmediatePropagation() {} });
  s.send("down"); s.send("move", 150, 140);
  assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
  assert.deepEqual(Array.from(s.canvas.ds.offset), [30, 50]);
  assert.equal(s.requests.length, 0);
});

for (const input of [false, true]) {
  test(`${input ? "input" : "output"} port keeps connection dragging`, (t) => {
    const s = setup(t);
    const node = s.nodes[input ? 1 : 0];
    const [x, y] = node.getConnectionPos(input, 0);
    s.send("down", x, y);
    s.send("move", x + 20, y + 30);
    assert.equal(s.canvas.connecting_node, node);
    assert.equal(s.canvas.node_dragged, null);
    assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
    assert.equal(s.requests.length, 0);
  });
}

test("widget input and its selection guard still take priority", (t) => {
  const s = setup(t);
  const widget = { options: { preserveSelection: true } };
  s.canvas.processNodeWidgets = () => widget;
  s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
  assert.deepEqual(selectedNodeIDs(s.canvas.selected_nodes), [1, 2]);
  assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
  assert.equal(s.requests.length, 0);
});

test("a resize handle changes size without moving the selection", (t) => {
  const s = setup(t);
  const node = s.nodes[0];
  s.send("down", node.pos[0] + node.size[0] - 2, node.pos[1] + node.size[1] - 2);
  assert.equal(s.canvas.resizing_node, node);
  s.send("move", 300, 240); s.send("up", 300, 240);
  assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
  assert.deepEqual(Array.from(node.size), [220, 140]);
  assert.equal(s.requests.length, 0);
});

test("node input capture can still block a drag", (t) => {
  const s = setup(t);
  s.nodes[0].onMouseDown = () => true;
  s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
  assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
  assert.equal(s.requests.length, 0);
});

test("multi_select retains its native toggle behavior", (t) => {
  const states = [false, true].map((patch) => {
    const s = setup(t, { patch });
    s.canvas.multi_select = true;
    s.send("down");
    return s.nodes.map((node) => Boolean(node.is_selected));
  });
  assert.deepEqual(states[1], states[0]);
});

test("double click retains the node action without dragging", (t) => {
  const s = setup(t, { pointer: "legacy" });
  let opened = 0;
  s.canvas.processNodeDblClicked = () => opened++;
  s.canvas.last_mouseclick = s.w.LiteGraph.getTime();
  s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
  assert.equal(opened, 1);
  assert.deepEqual(s.positions(), [[80, 100], [340, 200], [600, 300]]);
  assert.equal(s.requests.length, 0);
});

test("cancel/blur cleanup saves moved nodes once and releases native drag state", (t) => {
  const s = setup(t);
  s.send("down"); s.send("move", 150, 140);
  s.w.flushNodePositions();
  s.w.cancelLiteGraphPointerInteraction(s.canvas);
  s.w.flushNodePositions();
  assert.equal(s.canvas.node_dragged, null);
  assert.equal(s.canvas.pointer_is_down, false);
  assert.equal(s.requests.length, 1);
  assert.equal(s.requests[0].method, "move_nodes");
  assert.deepEqual(selectedNodeIDs(s.canvas.selected_nodes), [1, 2]);
});

test("a failed batch clears its pending positions and reloads the saved layout", async (t) => {
  const s = setup(t);
  s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
  s.requests[0].reject(new Error("write rejected"));
  await settle();
  assert.equal(s.refreshes(), 1);
  assert.equal(s.w.pendingNodePositions.size, 0);
  assert.equal(s.w.snapshot.nodes[1].position, '{"x":80,"y":100}');
  assert.equal(s.w.snapshot.nodes[2].position, '{"x":340,"y":200}');
});

test("an older failed batch cannot clear a more recent optimistic group move", async (t) => {
  const s = setup(t);
  s.send("down"); s.send("move", 150, 140); s.send("up", 150, 140);
  s.send("down", 150, 140); s.send("move", 170, 170); s.send("up", 170, 170);
  assert.equal(s.requests.length, 2);
  s.requests[0].reject(new Error("old write rejected"));
  await settle();
  assert.equal(s.refreshes(), 0);
  assert.equal(s.w.pendingNodePositions.size, 2);
  assert.equal(s.w.snapshot.nodes[2].position, s.requests[1].payload.positions[2]);
});

test("all hosts install group dragging before LiteGraph binds input listeners", () => {
  const init = app.slice(app.indexOf("function initGraph()"), app.indexOf("function installDesktopGraphWheel()"));
  assert.ok(init.indexOf("installLiteGraphPointerGuard();") < init.indexOf("new LGraphCanvas("));
  const guard = app.slice(app.indexOf("function installLiteGraphPointerGuard()"), app.indexOf("function normalizeLiteGraphMoveListener("));
  assert.match(guard, /installGraphGroupDrag\(LGraphCanvas.prototype\)/);
  assert.doesNotMatch(guard, /currentPanelMode/);
});
