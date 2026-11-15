import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { droppedLinkPort, firstLinkTarget, fitGraphSearchDialog, linkPickerClasses, portsCanLink } from "../public/build/graph_link_picker.js";
import { GraphPinchZoom, installGraphNodePicker } from "../public/build/graph_canvas_compat.js";
import { droppedLinkAdapter } from "../public/build/graph_link_adapter.js";
import { installGraphDragSelection } from "../public/build/graph_drag_selection.js";
import { installGraphGroupDrag } from "../public/build/graph_group_drag.js";

const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
const litegraph = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");
const type = "almagest/network";
const port = (direction, types = [type], node = 1) => ({ direction, types, node, name: "port", links: [] });
const cls = (name, ports, unique = false) => ({ class: name, initial_ports: ports, unique });
const node = (name, left = [], right = []) => ({ class: name, left_ports: left, right_ports: right });
function snapshot(direction = "right") {
  return {
    classes: [cls("Target", [port(direction === "right" ? "left" : "right")]), cls("WrongSide", [port(direction)]),
      cls("WrongType", [port("left", ["pasta/string"])]), cls("Unique", [port("left")], true), cls("NoPorts", [])],
    nodes: { 1: node("Source", direction === "left" ? [10] : [], direction === "right" ? [10] : []) },
    ports: { 10: port(direction) }, links: {},
  };
}

for (const [name, a, b, expected] of [
  ["exact", [type], [type], true],
  ["different", [type], ["pasta/string"], false],
  ["case sensitive", [type], ["almagest/Network"], false],
  ["empty is invalid", [], [type], false],
  ["empty and wildcard", [], ["any/any"], false],
  ["wildcard", ["any/any"], [type], true],
  ["two wildcards", ["any/any"], ["any/any"], true],
  ["one multi-type", [type, "pasta/string"], [type], true],
  ["ambiguous multi-type", [type, "pasta/string"], [type, "pasta/int"], false],
  ["loop", ["pasta/loop"], ["pasta/loop"], true],
  ["loop excludes wildcard", ["pasta/loop"], ["any/any"], false],
  ["loop plus ordinary", ["pasta/loop", type], ["any/any"], true],
  ["loop takes priority", ["pasta/loop", type, "pasta/int"], ["pasta/loop", type, "pasta/string"], true],
]) {
  test(`Pasta port compatibility: ${name}`, () => {
    assert.equal(portsCanLink(port("left", a), port("right", b)), expected);
    assert.equal(portsCanLink(port("right", b), port("left", a)), expected);
    assert.equal(portsCanLink(port("left", a), port("left", b)), false);
    assert.equal(portsCanLink(port("right", a), port("right", b)), false);
  });
}

for (const direction of ["left", "right"]) {
  test(`class filtering and first runtime port from ${direction}`, () => {
    const s = snapshot(direction);
    s.classes[3].initial_ports[0].direction = direction === "right" ? "left" : "right";
    assert.deepEqual(linkPickerClasses(s, [], 10).map((c) => c.class), ["Target", "Unique"]);
    s.nodes[2] = node("Unique");
    assert.deepEqual(linkPickerClasses(s, [], 10).map((c) => c.class), ["Target"]);
    delete s.nodes[2];
    assert.deepEqual(linkPickerClasses(s, ["Unique"], 10).map((c) => c.class), ["Target"]);
    assert.ok(linkPickerClasses(s, []).some((c) => c.class === "NoPorts"));
    s.nodes[3] = node("Target", [30, 50, 40], [30, 50, 40]);
    s.ports[30] = port(direction, [type], 3); // Wrong side must never win.
    s.ports[40] = port(direction === "left" ? "right" : "left", [type], 3);
    s.ports[50] = { ...s.ports[40] };
    assert.equal(firstLinkTarget(s, 10, 3), 50); // Node order, not numeric ID.
    assert.equal(firstLinkTarget(s, 10, 1), null);
    delete s.ports[10];
    assert.deepEqual(linkPickerClasses(s, [], 10), []);
    assert.equal(firstLinkTarget(s, 10, 3), null);
  });
}

// Use the panel's actual callbacks and vendored dispatcher. The host supplies
// only transport/state; all three entry points use these same graph functions.
function setup(t, host = "admin", pointerType = "mouse", direction = "right") {
  const dom = new JSDOM('<canvas tabindex="0"></canvas>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  const w = dom.window;
  w.console.debug = () => {}; // LiteGraph logs expected incompatible node drops.
  w.document.documentElement.dataset.panelMode = host;
  w.eval(litegraph);
  Object.assign(w, {
    installGraphDragSelection, installGraphGroupDrag,
    droppedLinkPort, droppedLinkAdapter, firstLinkTarget, fitGraphSearchDialog, linkPickerClasses,
    pendingLinkAdapters: new Map(),
    liteGraphPointerGuardInstalled: false, graphCreationSession: 1,
    apiTransport: { connected: true }, snapshot: snapshot(direction), pendingNodePlacements: [], nextPendingNodePreviewID: -1,
    paletteLabel: (c) => c.class, escapeHTMLText: (s) => s, localizedText: (_key, fallback) => fallback,
    addPendingNodePreview() {}, requestGraphRender() {},
    forgetPendingNodePlacement(p) { w.pendingNodePlacements.splice(w.pendingNodePlacements.indexOf(p), 1); },
    formatPosition: ([x, y]) => JSON.stringify({ x, y }),
  });
  w.eval(app.slice(app.indexOf("function installLiteGraphPointerGuard()"), app.indexOf("function cancelLiteGraphPointerInteraction(")));
  w.installLiteGraphPointerGuard();
  w.eval(app.slice(app.indexOf("function cancelLiteGraphPointerInteraction("), app.indexOf("function recoverLostGraphMouseUp(")));
  w.eval(app.slice(app.indexOf("function cancelLiteGraphConnectionState("), app.indexOf("function installLiteGraphTypeColors()")));
  w.eval(app.slice(app.indexOf("function paletteClasses("), app.indexOf("function paletteLabel(")));
  w.eval(app.slice(app.indexOf("function canCreateGraphNode()"), app.indexOf("function openDocumentation(")));
  if (pointerType !== "legacy") w.LiteGraph.pointerevents_method = "pointer";
  const graph = new w.LGraph();
  const canvas = new w.LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.canvas = w.document.querySelector("canvas");
  canvas.canvas.getBoundingClientRect = () => ({ left: 0, top: 0, width: 800, height: 600, right: 800, bottom: 600 });
  canvas.ds.scale = 2;
  canvas.ds.offset = [10, 20];
  // Read this setting from initGraph so the test covers the app integration.
  assert.match(app, /canvas.allow_reconnect_links = false/);
  canvas.allow_reconnect_links = false;
  const origin = new w.LGraphNode("Source");
  origin.pos = [60, 60];
  if (direction === "right") origin.addOutput("port", type, { pastaPortId: 10 });
  else origin.addInput("port", type, { pastaPortId: 10 });
  graph.add(origin);
  canvas.visible_nodes = graph._nodes;
  w.canvas = canvas;
  w.canvasPositionFromEvent = (e) => Array.from(canvas.convertEventToCanvasOffset(e));
  installGraphNodePicker(canvas, () => pointerType);
  w.installPastaPalette();
  w.LiteGraph.ContextMenu = function () { assert.fail("local-only menus must stay disabled"); };
  const requests = [];
  w.tryBackend = async (method, params) => {
    requests.push({ method, params });
    if (method === "addNode") return 3;
    if (method === "snapshot") {
      const s = structuredClone(w.snapshot);
      s.nodes[3] = node("Target", [31, 32, 33], [31, 32, 33]);
      s.ports[31] = port(direction, [type], 3);
      s.ports[32] = port(direction === "left" ? "right" : "left", [type], 3);
      s.ports[33] = { ...s.ports[32] };
      return s;
    }
    return 1;
  };
  function event(kind, x, y, options = {}) {
    const e = new w.MouseEvent(`${pointerType === "legacy" ? "mouse" : "pointer"}${kind}`, {
      button: 0, clientX: x, clientY: y, bubbles: true, cancelable: true, ...options,
    });
    Object.defineProperty(e, "which", { value: (options.button ?? 0) + 1 });
    if (pointerType !== "legacy") {
      Object.defineProperty(e, "pointerType", { value: pointerType });
      Object.defineProperty(e, "pointerId", { value: options.pointerId ?? 1 });
      Object.defineProperty(e, "isPrimary", { value: options.isPrimary ?? true });
    }
    return e;
  }
  function start() {
    const p = origin.getConnectionPos(direction === "left", 0);
    canvas.processMouseDown(event("down", (p[0] + 10) * 2, (p[1] + 20) * 2));
    assert.equal((canvas.connecting_input || canvas.connecting_output).pastaPortId, 10);
  }
  function release(x = 700, y = 400, options) {
    canvas.processMouseUp(event("up", x, y, options));
  }
  return { w, canvas, graph, origin, start, release, event, requests };
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

for (const host of ["admin", "webdemo", "desktop"]) {
  for (const pointer of ["legacy", "mouse", "pen", "touch"]) {
    for (const direction of ["left", "right"]) {
      test(`${host}: ${pointer} drag from ${direction} opens picker and connects first suitable port`, async (t) => {
        const s = setup(t, host, pointer, direction);
        s.start();
        s.release();
        assert.equal(s.canvas.connecting_node, null);
        const picker = s.w.document.querySelector(".pasta-node-picker");
        assert.ok(picker);
        assert.equal(s.w.document.activeElement, picker.querySelector("input"));
        const entries = [...picker.querySelectorAll(".helper .litegraph")];
        assert.equal(entries[0].innerText, "Target");
        assert.ok(!entries.some((entry) => entry.innerText === "WrongSide"));
        // A viewport change while search is open must not change spawn position.
        s.canvas.ds.offset = [100, 200];
        entries[0].click();
        await settle();
        assert.deepEqual(s.requests.map((r) => r.method), ["addNode", "snapshot", "addLink"]);
        assert.deepEqual(JSON.parse(s.requests[0].params.position), { x: 340, y: 180 });
        assert.deepEqual({ ...s.requests[2].params }, direction === "right" ? { from: 10, to: 32 } : { from: 32, to: 10 });
        assert.equal(s.w.document.querySelector(".pasta-node-picker"), null);
      });
    }
  }
}

for (const state of ["read_only", "allow_interaction", "live_mode", "disconnected", "outside", "overlay", "second pointer", "canceled", "pinch", "node body", "wrong port", "deleted source"]) {
  test(`no link picker or mutation: ${state}`, (t) => {
    const s = setup(t, "admin", "touch");
    s.start();
    if (state === "read_only") s.canvas.read_only = true;
    if (state === "allow_interaction") s.canvas.allow_interaction = false;
    if (state === "live_mode") s.canvas.live_mode = true;
    if (state === "disconnected") s.w.apiTransport.connected = false;
    if (state === "overlay") s.w.document.elementFromPoint = () => s.w.document.body;
    if (state === "canceled") s.w.cancelLiteGraphPointerInteraction(s.canvas);
    if (state === "pinch") {
      const pinch = new GraphPinchZoom(s.canvas, s.canvas.canvas);
      pinch.start(s.event("down", 700, 400));
      assert.equal(pinch.start(s.event("down", 600, 400, { pointerId: 2, isPrimary: false })), true);
      s.w.cancelLiteGraphPointerInteraction(s.canvas);
      pinch.end(s.event("up", 600, 400, { pointerId: 2, isPrimary: false }));
    }
    if (state === "deleted source") {
      delete s.w.snapshot.ports[10];
      s.w.cancelLiteGraphConnectionState(s.canvas); // The graph rebuild cancels removed origins.
    }
    if (state === "node body" || state === "wrong port") {
      const target = new s.w.LGraphNode("Other");
      target.pos = [330, 160];
      target.addInput("in", "pasta/string");
      s.graph.add(target);
      if (state === "wrong port") {
        const p = target.getConnectionPos(true, 0);
        s.release((p[0] + 10) * 2, (p[1] + 20) * 2);
      } else s.release();
    } else s.release(state === "outside" ? 900 : 700, 400, { isPrimary: state !== "second pointer" });
    assert.equal(s.w.document.querySelector(".pasta-node-picker"), null);
    assert.deepEqual(s.requests, []);
  });
}

test("touch input refreshes search and Cancel leaves the graph unchanged", async (t) => {
  const s = setup(t, "webdemo", "touch");
  s.start(); s.release();
  const input = s.w.document.querySelector(".pasta-node-picker input");
  input.value = "missing";
  input.dispatchEvent(new s.w.Event("input"));
  await new Promise((resolve) => setTimeout(resolve, 300));
  assert.equal(s.w.document.querySelectorAll(".helper .litegraph").length, 0);
  s.w.document.querySelector(".node-picker-cancel").click();
  assert.equal(s.w.document.querySelector(".pasta-node-picker"), null);
  assert.deepEqual(s.requests, []);
});

test("Escape cancels and a later background picker has no link origin", async (t) => {
  const s = setup(t);
  s.start(); s.release();
  s.w.document.querySelector("input").dispatchEvent(new s.w.KeyboardEvent("keydown", { key: "Escape", keyCode: 27 }));
  assert.equal(s.w.document.querySelector(".pasta-node-picker"), null);
  s.canvas.processMouseDown(s.event("down", 700, 400, { button: 2 }));
  const entries = [...s.w.document.querySelectorAll(".helper .litegraph")];
  assert.ok(entries.some((entry) => entry.innerText === "NoPorts"));
  entries[0].click();
  await settle();
  assert.deepEqual(s.requests.map((r) => r.method), ["addNode"]);
});

for (const change of ["unique added", "source removed", "session changed", "disconnected"]) {
  test(`stale picker selection is ignored: ${change}`, async (t) => {
    const s = setup(t);
    s.w.snapshot.classes[0].unique = true;
    s.start(); s.release();
    if (change === "unique added") s.w.snapshot.nodes[2] = node("Target");
    if (change === "source removed") delete s.w.snapshot.ports[10];
    if (change === "session changed") s.w.graphCreationSession++;
    if (change === "disconnected") s.w.apiTransport.connected = false;
    s.w.document.querySelector(".helper .litegraph").click();
    await settle();
    assert.deepEqual(s.requests, []);
  });
}

for (const failure of ["create", "snapshot", "source removed", "ports changed", "session after create", "session after snapshot"]) {
  test(`create flow stops safely: ${failure}`, async (t) => {
    const s = setup(t);
    const backend = s.w.tryBackend;
    s.w.tryBackend = async (method, params) => {
      const result = await backend(method, params);
      if ((failure === "create" && method === "addNode") || (failure === "snapshot" && method === "snapshot")) return null;
      if (failure === "session after create" && method === "addNode") s.w.graphCreationSession++;
      if (failure === "session after snapshot" && method === "snapshot") s.w.graphCreationSession++;
      if (failure === "source removed" && method === "snapshot") delete result.ports[10];
      if (failure === "ports changed" && method === "snapshot") result.nodes[3].left_ports = [];
      return result;
    };
    await s.w.addPastaNodeAt("Target", [100, 200], 10);
    assert.ok(!s.requests.some((r) => r.method === "addLink"));
    if (failure === "create") assert.equal(s.w.pendingNodePlacements.length, 0);
  });
}

test("pending create reserves a unique class before notifications arrive", async (t) => {
  const s = setup(t);
  s.w.snapshot.classes[0].unique = true;
  let resolve;
  s.w.tryBackend = () => new Promise((done) => { resolve = done; });
  const first = s.w.addPastaNodeAt("Target", [100, 200], 10);
  assert.ok(!s.w.paletteClasses(10).some((c) => c.class === "Target"));
  await s.w.addPastaNodeAt("Target", [100, 200], 10);
  assert.equal(s.w.pendingNodePlacements.length, 1);
  resolve(null);
  await first;
  assert.ok(s.w.paletteClasses(10).some((c) => c.class === "Target"));
});

for (const direction of ["left", "right"]) {
  test(`occupied ${direction} port keeps its old link when creation is canceled`, (t) => {
    const s = setup(t, "admin", "touch", direction);
    const peer = new s.w.LGraphNode("Peer");
    peer.pos = [400, 20];
    s.graph.add(peer);
    if (direction === "left") {
      peer.addOutput("out", type);
      peer.connect(0, s.origin, 0);
    } else {
      peer.addInput("in", type);
      s.origin.connect(0, peer, 0);
    }
    const before = Object.keys(s.graph.links);
    s.start();
    assert.deepEqual(Object.keys(s.graph.links), before);
    s.release();
    s.w.document.querySelector(".node-picker-cancel").click();
    assert.deepEqual(Object.keys(s.graph.links), before);
    assert.deepEqual(s.requests, []);
  });
}

test("successful drop on an existing port does not open search", (t) => {
  const s = setup(t);
  const target = new s.w.LGraphNode("Target");
  target.pos = [330, 160];
  target.addInput("in", type);
  s.graph.add(target);
  s.start();
  const p = target.getConnectionPos(true, 0);
  s.release((p[0] + 10) * 2, (p[1] + 20) * 2);
  assert.equal(Object.keys(s.graph.links).length, 1);
  assert.equal(s.w.document.querySelector(".pasta-node-picker"), null);
});

test("a compatibility mouse release after touch does not open a second picker", (t) => {
  const s = setup(t, "admin", "touch");
  s.start(); s.release();
  const picker = s.canvas.search_box;
  s.release();
  assert.equal(s.canvas.search_box, picker);
  assert.equal(s.w.document.querySelectorAll(".pasta-node-picker").length, 1);
});

test("visual viewport resize keeps the picker above the keyboard and removes listeners on close", (t) => {
  const s = setup(t, "admin", "touch");
  const viewport = new s.w.EventTarget();
  Object.assign(viewport, { width: 390, height: 800, offsetLeft: 0, offsetTop: 0 });
  Object.defineProperty(s.w, "visualViewport", { value: viewport });
  s.start(); s.release();
  const dialog = s.canvas.search_box;
  dialog.getBoundingClientRect = () => ({ width: 360, height: 280 });
  viewport.height = 320;
  viewport.dispatchEvent(new s.w.Event("resize"));
  assert.equal(dialog.style.transform, "none");
  assert.equal(dialog.style.left, "22px");
  assert.equal(dialog.style.top, "32px");
  assert.equal(dialog.style.maxHeight, "304px");
  dialog.close();
  viewport.height = 200;
  viewport.dispatchEvent(new s.w.Event("resize"));
  assert.equal(dialog.style.maxHeight, "304px");
});

for (const action of ["tap", "scroll", "cancel", "pinch", "release outside", "cancel button"]) {
  test(`picker handles touch without compatibility mouse events: ${action}`, async (t) => {
    const s = setup(t, "webdemo", "touch");
    s.start(); s.release();
    const dialog = s.canvas.search_box;
    const entry = dialog.querySelector(action === "cancel button" ? ".node-picker-cancel" : ".helper .litegraph");
    entry.dispatchEvent(s.event("down", 100, 100));
    if (action === "scroll") entry.dispatchEvent(s.event("move", 100, 130));
    if (action === "cancel") entry.dispatchEvent(s.event("cancel", 100, 100));
    if (action === "pinch") entry.dispatchEvent(s.event("down", 110, 100, { isPrimary: false, pointerId: 2 }));
    (action === "release outside" ? dialog : entry).dispatchEvent(s.event("up", 100, 100));
    await settle();
    if (action === "tap") {
      assert.deepEqual(s.requests.map((r) => r.method), ["addNode", "snapshot", "addLink"]);
      // Some browsers also dispatch click after pointerup. The selection is
      // consumed once even if a detached result receives a second click.
      entry.click();
      await settle();
      assert.equal(s.requests.filter((r) => r.method === "addNode").length, 1);
      assert.equal(dialog.isConnected, false);
    } else {
      assert.deepEqual(s.requests, []);
      assert.equal(dialog.isConnected, action !== "cancel button");
    }
  });
}
