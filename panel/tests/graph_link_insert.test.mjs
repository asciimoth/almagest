import { computeGraphNodeSize } from "../public/build/graph_node_size.js";
import { graphTextContext } from "./helpers/graph_text_context.mjs";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { insertCreatedNode, linkInsertion, sameInsertionLink } from "../public/build/graph_link_insert.js";
import { graphLinkAt, installGraphLinkTouch, linkMidpoint } from "../public/build/graph_link_menu.js";
import { firstLinkTarget, fitGraphSearchDialog, installGraphTouchTap, linkPickerClasses } from "../public/build/graph_link_picker.js";
import { installGraphNodePicker } from "../public/build/graph_canvas_compat.js";

const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
const litegraph = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");
const type = "pasta/string";
const port = (node, direction, types = [type]) => ({ node, direction, types, links: [], name: direction });
const node = (name, left_ports = [], right_ports = []) => ({ class: name, left_ports, right_ports });
const cls = (name, ports, unique = false) => ({ class: name, initial_ports: ports, unique });
const original = { right_port: 10, right_port_node: 1, left_port: 20, left_port_node: 2, type, placeholder: false };
function snapshot() {
  return {
    classes: [cls("Bridge", [port(0, "left"), port(0, "right")]),
      cls("InputOnly", [port(0, "left")]), cls("OutputOnly", [port(0, "right")]),
      cls("WrongOutput", [port(0, "left"), port(0, "right", ["pasta/int"])]),
      cls("Unique", [port(0, "left"), port(0, "right")], true)],
    nodes: { 1: node("Source", [], [10]), 2: node("Target", [20]) },
    ports: { 10: port(1, "right"), 20: port(2, "left") }, links: { 7: { ...original } },
  };
}
const insertion = { id: 7, from: 10, to: 20 };
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

function setup(t, host = "admin", pointer = "mouse") {
  const dom = new JSDOM('<canvas tabindex="0"></canvas>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  const w = dom.window;
  w.console.error = () => {}; // JSDOM has no body layout for LiteGraph menus.
  w.document.documentElement.dataset.panelMode = host;
  w.eval(litegraph);
  if (pointer !== "legacy") w.LiteGraph.pointerevents_method = "pointer";
  Object.assign(w, {
    computeGraphNodeSize,
    graphLinkAt, installGraphLinkTouch, linkMidpoint, installGraphNodePicker,
    insertCreatedNode, linkInsertion, sameInsertionLink, firstLinkTarget,
    fitGraphSearchDialog, installGraphTouchTap, linkPickerClasses,
    lastGraphPointerType: pointer, graphCreationSession: 1, pendingLinkInsertions: new Set(),
    apiTransport: { connected: true }, snapshot: snapshot(), pendingNodePlacements: [], nextPendingNodePreviewID: -1,
    paletteLabel: (c) => c.class, escapeHTMLText: (s) => s, localizedText: (_key, fallback) => fallback,
    addPendingNodePreview() {}, requestGraphRender() {}, scheduleSidekickUpdate() {},
    forgetPendingNodePlacement(p) { w.pendingNodePlacements.splice(w.pendingNodePlacements.indexOf(p), 1); },
    formatPosition: ([x, y]) => JSON.stringify({ x, y }), liteGraphPortType: (types) => types.join(","),
    shortClass: (name) => name,
  });
  function View() { this.title = "Bridge"; }
  w.LiteGraph.registerNodeType("pasta/view", View);
  const graph = new w.LGraph();
  const canvas = new w.LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.ctx = graphTextContext();
  canvas.canvas = w.document.querySelector("canvas");
  canvas.canvas.getBoundingClientRect = () => ({ left: 0, top: 0, right: 1000, bottom: 800, width: 1000, height: 800 });
  canvas.ds.scale = 2;
  canvas.ds.offset = [10, 20];
  const source = new w.LGraphNode("Source");
  source.addOutput("out", type, { pastaPortId: 10 }); source.pos = [20, 80]; graph.add(source);
  const target = new w.LGraphNode("Target");
  target.addInput("in", type, { pastaPortId: 20 }); target.pos = [400, 180]; graph.add(target);
  const link = source.connect(0, target, 0); link.data = { pastaId: 7 };
  canvas.visible_nodes = graph._nodes;
  canvas.visible_links = [link];
  link._pos = linkMidpoint(canvas, link);
  w.canvas = canvas;
  w.canvasPositionFromEvent = (e) => Array.from(canvas.convertEventToCanvasOffset(e));
  for (const [start, end] of [
    ["function disableOverlappingLiteGraphUI()", "function installLiteGraphDrawGuard()"],
    ["function installPastaPalette()", "function installLiteGraphTypeColors()"],
    ["function paletteClasses(", "function paletteLabel("],
    ["function canCreateGraphNode()", "function openDocumentation("],
  ]) w.eval(app.slice(app.indexOf(start), app.indexOf(end)));
  w.disableOverlappingLiteGraphUI(); w.installPastaPalette();
  const calls = []; const errors = [];
  w.notifyError = (message) => errors.push(message);
  w.errorMessage = (error) => error.message;
  const state = structuredClone(w.snapshot);
  let nextLink = 100;
  w.backend = async (method, params) => {
    calls.push({ method, params });
    if (method === "addNode") {
      state.nodes[3] = node(params.class, [30, 31], [32, 33]);
      // Runtime order, not the lowest ID or the preview index, chooses ports.
      state.ports[30] = port(3, "left", ["pasta/int"]);
      state.ports[31] = port(3, "left"); state.ports[32] = port(3, "right"); state.ports[33] = port(3, "right");
      return 3;
    }
    if (method === "snapshot") return structuredClone(state);
    if (method === "removeLink") { delete state.links[params.id]; return {}; }
    if (method === "addLink") {
      assert.equal(params.replaceOccupied, false);
      const id = nextLink++;
      state.links[id] = { right_port: params.from, left_port: params.to };
      return id;
    }
    if (method === "removeNodes") {
      delete state.nodes[3];
      for (const [id, link] of Object.entries(state.links)) {
        if ([31, 32].includes(link.right_port) || [31, 32].includes(link.left_port)) delete state.links[id];
      }
      return {};
    }
    assert.fail(method);
  };
  w.tryBackend = (...args) => w.backend(...args).catch(() => null);
  function event(kind, x, y, options = {}) {
    const e = new w.MouseEvent(`${pointer === "legacy" ? "mouse" : "pointer"}${kind}`, {
      clientX: x, clientY: y, bubbles: true, cancelable: true, button: 0, ...options,
    });
    Object.defineProperties(e, {
      which: { value: (options.button ?? 0) + 1 },
      pointerType: { value: pointer === "legacy" ? undefined : pointer },
      pointerId: { value: options.pointerId ?? 1 }, isPrimary: { value: options.isPrimary ?? true },
    });
    return e;
  }
  const point = (fraction = 0.5) => {
    const p = canvas.computeConnectionPoint(source.getConnectionPos(false, 0), target.getConnectionPos(true, 0), fraction);
    return [(p[0] + 10) * 2, (p[1] + 20) * 2];
  };
  function send(kind, options = {}, fraction = 0.5) {
    const e = event(kind, ...point(fraction), options);
    canvas.canvas.dispatchEvent(e); // Exercise document capture for touch.
    if (kind === "down") canvas.processMouseDown(e);
    if (kind === "up") canvas.processMouseUp(e);
    return e;
  }
  async function open() {
    send("down", { button: pointer === "touch" ? 0 : 2 }, 0.35);
    if (pointer === "touch") {
      assert.equal(w.document.querySelector(".pasta-link-menu"), null);
      send("up", {}, 0.35); await settle();
    }
    return w.document.querySelector(".pasta-link-menu");
  }
  async function select(element) {
    if (pointer === "touch") {
      element.dispatchEvent(event("down", 100, 100)); element.dispatchEvent(event("up", 100, 100));
    } else element.click();
    await settle();
  }
  return { w, canvas, graph, link, state, calls, errors, event, send, point, open, select };
}

for (const host of ["admin", "webdemo", "desktop"]) {
  for (const pointer of ["legacy", "mouse", "pen", "touch"]) {
    test(`${host}/${pointer}: insert from the curve, filter both ends, preserve midpoint and other links`, async (t) => {
      const s = setup(t, host, pointer);
      s.state.links[8] = { ...original, left_port: 99 }; // Another branch must survive.
      const menu = await s.open(); assert.ok(menu);
      await s.select(menu.querySelector(".litemenu-entry"));
      const picker = s.w.document.querySelector(".pasta-node-picker"); assert.ok(picker);
      assert.deepEqual([...picker.querySelectorAll(".lite-search-item")].map((entry) => entry.innerText), ["Bridge", "Unique"]);
      const midpoint = linkMidpoint(s.canvas, s.link);
      s.canvas.ds.scale = 0.5; s.canvas.ds.offset = [900, 900];
      const entry = picker.querySelector(".lite-search-item");
      await s.select(entry); entry.click(); await settle(); // Duplicate click must not insert twice.
      assert.deepEqual(s.calls.map((c) => c.method), ["addNode", "snapshot", "removeLink", "addLink", "addLink"]);
      const preview = s.w.LiteGraph.createNode("pasta/view"); preview.addInput("left", type); preview.addOutput("right", type);
      const size = computeGraphNodeSize(preview, s.canvas, s.w.LiteGraph.NODE_TITLE_HEIGHT);
      assert.deepEqual(JSON.parse(s.calls[0].params.position), { x: midpoint[0] - size[0] / 2, y: midpoint[1] - size[1] / 2 });
      assert.deepEqual(s.calls.slice(3).map((c) => [c.params.from, c.params.to]), [[10, 31], [32, 20]]);
      assert.ok(!s.state.links[7]); assert.ok(s.state.links[8]);
      assert.deepEqual(s.errors, []);
      assert.equal(Object.keys(s.graph.links).length, 1, "local graph waits for backend notifications");
    });
  }
}

for (const state of ["read_only", "allow_interaction", "live_mode", "disconnected", "missing link"]) {
  for (const pointer of ["mouse", "touch"]) {
    test(`${pointer}: link menu stays closed for ${state}`, async (t) => {
      const s = setup(t, "admin", pointer);
      if (state === "read_only" || state === "live_mode") s.canvas[state] = true;
      if (state === "allow_interaction") s.canvas.allow_interaction = false;
      if (state === "disconnected") s.w.apiTransport.connected = false;
      if (state === "missing link") delete s.w.snapshot.links[7];
      assert.equal(await s.open(), null); assert.deepEqual(s.calls, []);
    });
  }
}
for (const action of ["pan", "pinch", "cancel", "blur", "long press"]) {
  test(`touch ${action} does not open a link menu`, async (t) => {
    const s = setup(t, "webdemo", "touch"); s.send("down");
    if (action === "pan") s.send("move", {}, 0.7);
    if (action === "pinch") s.send("down", { pointerId: 2, isPrimary: false });
    if (action === "cancel") s.send("cancel");
    if (action === "blur") s.w.dispatchEvent(new s.w.Event("blur"));
    if (action === "long press") s.send("down", { button: 2 });
    else s.send("up");
    await settle(); assert.equal(s.w.document.querySelector(".pasta-link-menu"), null); assert.deepEqual(s.calls, []);
  });
}

for (const change of ["removed", "changed", "session", "unique", "pending", "disconnected"]) {
  test(`selection rechecks the link and class: ${change}`, async (t) => {
    const s = setup(t); s.w.snapshot.classes[0].unique = true;
    await s.select((await s.open()).querySelector(".litemenu-entry"));
    if (change === "removed") delete s.w.snapshot.links[7];
    if (change === "changed") s.w.snapshot.links[7].left_port = 99;
    if (change === "session") s.w.graphCreationSession++;
    if (change === "unique") s.w.snapshot.nodes[4] = node("Bridge");
    if (change === "pending") s.w.pendingLinkInsertions.add(7);
    if (change === "disconnected") s.w.apiTransport.connected = false;
    await s.select(s.w.document.querySelector(".lite-search-item")); assert.deepEqual(s.calls, []);
  });
}

for (const action of ["cancel menu", "cancel picker", "escape picker", "delete"]) {
  test(`${action} keeps existing menu behavior`, async (t) => {
    const s = setup(t, "desktop", "touch"); const menu = await s.open();
    const entries = menu.querySelectorAll(".litemenu-entry");
    if (action === "cancel menu") await s.select(entries[2]);
    else if (action === "delete") await s.select(entries[1]);
    else {
      await s.select(entries[0]);
      if (action === "cancel picker") await s.select(s.w.document.querySelector(".node-picker-cancel"));
      else s.w.document.querySelector("input").dispatchEvent(new s.w.KeyboardEvent("keydown", { keyCode: 27, key: "Escape" }));
    }
    assert.deepEqual(s.calls.map((c) => c.method), action === "delete" ? ["removeLink"] : []);
    assert.equal(s.w.document.querySelector(".pasta-node-picker"), null);
  });
}

for (const state of ["placeholder", "endpoint placeholder", "no matches"]) {
  test(`insert is disabled for ${state}, deletion remains available`, async (t) => {
    const s = setup(t);
    if (state === "placeholder") s.w.snapshot.links[7].placeholder = true;
    if (state === "endpoint placeholder") s.w.snapshot.nodes[1].placeholder = true;
    if (state === "no matches") s.w.snapshot.classes = [];
    const entries = (await s.open()).querySelectorAll(".litemenu-entry");
    assert.ok(entries[0].classList.contains("disabled")); assert.ok(!entries[1].classList.contains("disabled"));
  });
}

test("two-end filtering respects direction, missing ports, unique reservations, wildcard and ambiguous types", () => {
  const s = snapshot();
  assert.deepEqual(linkPickerClasses(s, [], 10, 20).map((c) => c.class), ["Bridge", "Unique"]);
  assert.deepEqual(linkPickerClasses(s, ["Unique"], 10, 20).map((c) => c.class), ["Bridge"]);
  assert.deepEqual(linkPickerClasses(s, [], 10, 10), []);
  assert.deepEqual(linkPickerClasses(s, [], 10, 99), []);
  s.ports[20].types = ["any/any"];
  assert.ok(linkPickerClasses(s, [], 10, 20).some((c) => c.class === "WrongOutput"));
  s.ports[20].types = [type, "pasta/int"];
  s.classes[0].initial_ports[1].types = [type, "pasta/bool"];
  assert.ok(!linkPickerClasses(s, [], 10, 20).some((c) => c.class === "Bridge"));
});

for (const failure of ["snapshot", "missing runtime output", "original removed", "remove", "first link", "second link"]) {
  test(`failed insertion restores the original when possible: ${failure}`, async (t) => {
    const s = setup(t); const backend = s.w.backend;
    let snapshots = 0; let links = 0;
    s.w.backend = async (method, params) => {
      if (method === "snapshot" && ++snapshots === 1) {
        if (failure === "snapshot") throw Error("snapshot failed");
        if (failure === "missing runtime output") s.state.nodes[3].right_ports = [];
        if (failure === "original removed") delete s.state.links[7];
      }
      if (method === "removeLink" && failure === "remove") throw Error("remove failed");
      if (method === "addLink") {
        links++;
        if ((links === 1 && failure === "first link") || (links === 2 && failure === "second link")) throw Error("link failed");
      }
      return backend(method, params);
    };
    await s.w.addPastaNodeAt("Bridge", [300, 200], undefined, insertion);
    assert.equal(s.errors.length, 1); assert.ok(!s.state.nodes[3]);
    const restored = Object.values(s.state.links).filter((link) => link.right_port === 10 && link.left_port === 20);
    assert.equal(restored.length, failure === "original removed" ? 0 : 1);
    assert.equal(s.w.pendingLinkInsertions.size, 0);
  });
}

for (const step of ["addNode", "snapshot", "removeLink", "first link"]) {
  test(`session change after ${step} stops all further requests`, async (t) => {
    const s = setup(t); const backend = s.w.backend;
    s.w.backend = async (method, params) => {
      const result = await backend(method, params);
      if (method === step || (step === "first link" && method === "addLink")) s.w.graphCreationSession++;
      return result;
    };
    await s.w.addPastaNodeAt("Bridge", [300, 200], undefined, insertion);
    assert.equal(s.calls.at(-1).method, step === "first link" ? "addLink" : step);
  });
}

for (const blocked of ["outside", "overlay"]) {
  test(`touch release ${blocked} does not open a menu under pointer capture`, async (t) => {
    const s = setup(t, "admin", "touch"); s.send("down");
    if (blocked === "outside") s.canvas.canvas.getBoundingClientRect = () => ({ left: 0, top: 0, right: 100, bottom: 100 });
    else s.w.document.elementFromPoint = () => s.w.document.body;
    s.send("up"); await settle();
    assert.equal(s.w.document.querySelector(".pasta-link-menu"), null);
  });
}

test("keyboard opens the picker from the focused link action", async (t) => {
  const s = setup(t); const menu = await s.open();
  assert.equal(s.w.document.activeElement, menu.querySelector(".litemenu-entry"));
  s.w.document.activeElement.dispatchEvent(new s.w.KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
  assert.ok(s.w.document.querySelector(".pasta-node-picker"));
  assert.deepEqual(s.calls, []);
});

test("a failed create retains the link and releases the pending insertion", async (t) => {
  const s = setup(t);
  s.w.tryBackend = async () => null;
  await s.w.addPastaNodeAt("Bridge", [300, 200], undefined, insertion);
  assert.ok(s.state.links[7]); assert.deepEqual(s.calls, []);
  assert.equal(s.w.pendingLinkInsertions.size, 0);
  assert.equal(s.w.pendingNodePlacements.length, 0);
});

test("a pending insertion prevents a second creation on the same link", async (t) => {
  const s = setup(t); let finish;
  s.w.tryBackend = () => new Promise((resolve) => { finish = resolve; });
  const first = s.w.addPastaNodeAt("Bridge", [300, 200], undefined, insertion);
  await s.w.addPastaNodeAt("Bridge", [300, 200], undefined, insertion);
  assert.equal(s.w.pendingNodePlacements.length, 1);
  finish(null); await first;
  assert.equal(s.w.pendingLinkInsertions.size, 0);
});

test("rollback reports an occupied endpoint without replacing the concurrent edit", async (t) => {
  const s = setup(t); const backend = s.w.backend; let links = 0;
  s.w.backend = async (method, params) => {
    if (method === "addLink" && ++links >= 2) {
      assert.equal(params.replaceOccupied, false);
      s.state.links[999] = { right_port: 90, left_port: 20 };
      throw Error("port is occupied");
    }
    return backend(method, params);
  };
  await s.w.addPastaNodeAt("Bridge", [300, 200], undefined, insertion);
  assert.deepEqual(s.state.links[999], { right_port: 90, left_port: 20 });
  assert.ok(!s.state.nodes[3]); assert.equal(s.errors.length, 1);
  assert.equal(s.w.pendingNodePlacements.length, 0);
});

test("insertion API requests explicitly disable occupied-port replacement", async (t) => {
  const s = setup(t); const calls = [];
  s.w.parseIDResponse = () => 123;
  s.w.requestDecoded = (surface, method, params) => { calls.push({ surface, method, params }); return 123; };
  s.w.eval(app.slice(app.indexOf("async function backend("), app.indexOf("async function tryBackend(")));
  await s.w.backend("addLink", { from: 10, to: 31, replaceOccupied: false });
  assert.equal(calls[0].params.replace_occupied, false);
  assert.equal(calls[0].method, "add_link");
});
