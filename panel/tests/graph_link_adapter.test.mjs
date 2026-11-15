import { computeGraphNodeSize } from "../public/build/graph_node_size.js";
import { graphTextContext } from "./helpers/graph_text_context.mjs";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { LINK_ADAPTERS, adapterConnection, createLinkAdapter, droppedLinkAdapter } from "../public/build/graph_link_adapter.js";
import { droppedLinkPort } from "../public/build/graph_link_picker.js";
import { installGraphDragSelection } from "../public/build/graph_drag_selection.js";
import { installGraphGroupDrag } from "../public/build/graph_group_drag.js";

const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
const litegraph = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");
const port = (node, direction, type, name = direction) => ({ node, direction, types: [type], name, links: [] });
const node = (className, left_ports = [], right_ports = []) => ({ class: className, left_ports, right_ports, placeholder: false });
function snapshot(rule = LINK_ADAPTERS[0]) {
  return {
    classes: LINK_ADAPTERS.map((a) => ({ class: a.className, unique: false, initial_ports: [
      port(0, "left", a.from, a.input), port(0, "right", a.to, a.output),
    ] })),
    nodes: { 1: node("Source", [], [10]), 2: node("Target", [20]) },
    ports: { 10: port(1, "right", rule.from), 20: port(2, "left", rule.to) }, links: {},
  };
}
for (const rule of LINK_ADAPTERS) {
  test(`${rule.className}: both drag directions choose the same graph direction`, () => {
    const s = snapshot(rule);
    const expected = { from: 10, to: 20, adapter: rule };
    assert.deepEqual(adapterConnection(s, 10, 20), expected);
    assert.deepEqual(adapterConnection(s, 20, 10), expected);
  });
}
for (const [name, change] of [
  ["compatible", (s) => { s.ports[20].types = s.ports[10].types; }],
  ["wildcard", (s) => { s.ports[20].types = ["any/any"]; }],
  ["shared loop", (s) => { s.ports[10].types.push("pasta/loop"); s.ports[20].types.push("pasta/loop"); }],
  ["empty types", (s) => { s.ports[10].types = []; }],
  ["ambiguous types", (s) => { s.ports[10].types.push("almagest/dns"); }],
  ["unknown pair", (s) => { s.ports[10].types = ["pasta/string"]; }],
  ["no implicit chain", (s) => { s.ports[20].types = ["almagest/dns"]; }],
  ["wrong side", (s) => { s.ports[20].direction = "right"; s.nodes[2].right_ports = [20]; }],
  ["self link", (s) => { s.ports[20].node = 1; s.nodes[1].left_ports = [20]; }],
  ["missing node", (s) => { delete s.nodes[1]; }],
  ["missing port", (s) => { delete s.ports[10]; }],
  ["stale membership", (s) => { s.nodes[1].right_ports = []; }],
  ["placeholder", (s) => { s.nodes[2].placeholder = true; }],
  ["unavailable class", (s) => { s.classes.shift(); }],
  ["changed class ports", (s) => { s.classes[0].initial_ports[0].name = "Changed"; }],
  ["unique already used", (s) => { s.classes[0].unique = true; s.nodes[3] = node(LINK_ADAPTERS[0].className); }],
]) test(`no adapter for ${name}`, () => {
  const s = snapshot(); change(s);
  assert.equal(adapterConnection(s, 10, 20), null);
});
test("pending creation reserves unique classes; loop marker alone does not block adaptation", () => {
  const s = snapshot();
  s.classes[0].unique = true;
  assert.equal(adapterConnection(s, 10, 20, [LINK_ADAPTERS[0].className]), null);
  s.ports[10].types.push("pasta/loop");
  assert.ok(adapterConnection(s, 10, 20));
});

// Exercise failures with a mutable API state, including an unrelated link.
// The fake enforces non-replacement and node-removal cascade semantics.
function backendFixture(rule = LINK_ADAPTERS[0]) {
  const state = snapshot(rule);
  state.links[99] = { right_port: 90, left_port: 91 };
  const calls = [];
  const api = {
    active: () => true, canEdit: () => true,
    snapshot: async () => { calls.push("snapshot"); return structuredClone(state); },
    addNode: async (className) => {
      calls.push("addNode");
      state.nodes[3] = node(className, [31, 30], [32, 33]);
      // Never guess runtime IDs or select an unrelated same-type port.
      state.ports[31] = port(3, "left", rule.from, "Other");
      state.ports[30] = port(3, "left", rule.from, rule.input);
      state.ports[32] = port(3, "right", rule.to, "Other");
      state.ports[33] = port(3, "right", rule.to, rule.output);
      return 3;
    },
    setPosition: async () => { calls.push("setPosition"); },
    addLink: async (from, to) => {
      calls.push([from, to]);
      if (Object.values(state.links).some((l) => l.right_port === from || l.left_port === to)) throw new Error("occupied");
      state.links[100 + Object.keys(state.links).length] = { right_port: from, left_port: to };
    },
    removeNode: async (id) => {
      calls.push("removeNode"); assert.equal(id, 3); delete state.nodes[3];
      for (const [key, link] of Object.entries(state.links)) {
        if ([30, 33].includes(link.left_port) || [30, 33].includes(link.right_port)) delete state.links[key];
      }
    },
  };
  return { state, calls, api, connection: adapterConnection(state, 10, 20) };
}
for (const rule of LINK_ADAPTERS) test(`${rule.className}: runtime ports form two links and preserve unrelated links`, async () => {
  const f = backendFixture(rule);
  await createLinkAdapter(f.api, f.connection);
  assert.deepEqual(f.calls, ["snapshot", "addNode", "setPosition", "snapshot", [10, 30], [33, 20]]);
  assert.equal(Object.keys(f.state.links).length, 3);
  assert.ok(f.state.links[99]);
});
for (const failure of ["before snapshot", "creation", "position", "runtime snapshot", "missing runtime port", "removed endpoint", "first link", "second link", "occupied source", "occupied target"]) {
  test(`failure at ${failure} preserves existing links and removes the partial adapter`, async () => {
    const f = backendFixture();
    const fail = async () => { throw new Error("test failure"); };
    if (failure === "before snapshot") f.api.snapshot = fail;
    if (failure === "creation") f.api.addNode = fail;
    if (failure === "position") f.api.setPosition = fail;
    const read = f.api.snapshot;
    let reads = 0;
    f.api.snapshot = async () => {
      if (++reads === 2) {
        if (failure === "runtime snapshot") throw new Error("test failure");
        if (failure === "missing runtime port") delete f.state.ports[33];
        if (failure === "removed endpoint") delete f.state.nodes[2];
      }
      return read();
    };
    const add = f.api.addLink;
    f.api.addLink = async (from, to) => {
      if ((failure === "first link" && from === 10) || (failure === "second link" && from === 33)) return fail();
      return add(from, to);
    };
    if (failure === "occupied source") f.state.links[98] = { right_port: 10, left_port: 92 };
    if (failure === "occupied target") f.state.links[98] = { right_port: 92, left_port: 20 };
    const before = structuredClone(f.state.links);
    await assert.rejects(createLinkAdapter(f.api, f.connection));
    assert.equal(f.state.nodes[3], undefined);
    assert.deepEqual(f.state.links, before);
  });
}
for (const stage of ["snapshot", "addNode", "setPosition", "first link"]) test(`session ends after ${stage}: no later mutation or cleanup`, async () => {
  const f = backendFixture(); let active = true;
  const method = stage === "first link" ? "addLink" : stage;
  const original = f.api[method];
  f.api.active = () => active;
  f.api[method] = async (...args) => { const result = await original(...args); active = false; return result; };
  await createLinkAdapter(f.api, f.connection);
  assert.equal(f.calls.includes("removeNode"), false);
  assert.equal(f.calls.some((call) => Array.isArray(call) && call[0] === 33), false);
});
test("edit permission lost within the same session cleans up; cleanup failures report both errors", async () => {
  const f = backendFixture(); let editable = true;
  f.api.canEdit = () => editable;
  f.api.setPosition = async () => { editable = false; };
  await assert.rejects(createLinkAdapter(f.api, f.connection), /no longer editable/);
  assert.equal(f.state.nodes[3], undefined);
  const g = backendFixture();
  g.api.setPosition = async () => { throw new Error("position failed"); };
  g.api.removeNode = async () => { throw new Error("cleanup failed"); };
  await assert.rejects(createLinkAdapter(g.api, g.connection), /position failed.*cleanup failed/);
});

function setup(t, host = "admin", pointer = "mouse", reverse = false, rule = LINK_ADAPTERS[0]) {
  const dom = new JSDOM('<canvas tabindex="0"></canvas>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  const w = dom.window;
  w.console.debug = () => {};
  w.document.documentElement.dataset.panelMode = host;
  w.eval(litegraph);
  if (pointer !== "legacy") w.LiteGraph.pointerevents_method = "pointer";
  const f = backendFixture(rule);
  const errors = [];
  Object.assign(w, {
    computeGraphNodeSize,
    installGraphDragSelection, installGraphGroupDrag,
    adapterConnection, createLinkAdapter, droppedLinkAdapter, droppedLinkPort,
    liteGraphPointerGuardInstalled: false, graphCreationSession: 1, pendingLinkAdapters: new Map(),
    apiTransport: { connected: true }, snapshot: f.state, pendingNodePlacements: [],
    localizedText: (_key, fallback) => fallback, shortClass: (s) => s,
    formatPosition: ([x, y]) => JSON.stringify({ x, y }), liteGraphPortType: (types) => types.join(","),
    notifyError: (message) => errors.push(message), errorMessage: (error) => error.message,
    rendering: false, liteLinkToPasta: new Map(), scheduleSidekickUpdate() {},
    tryBackend: (...args) => { f.calls.push(args); },
  });
  for (const [start, end] of [
    ["function registerLiteGraphNode()", "function initGraph()"],
    ["function installLiteGraphPointerGuard()", "function cancelLiteGraphPointerInteraction("],
    ["function cancelLiteGraphConnectionState(", "function installPastaPalette("],
    ["function canCreateGraphNode()", "async function addPastaNodeAt("],
  ]) w.eval(app.slice(app.indexOf(start), app.indexOf(end)));
  w.registerLiteGraphNode();
  w.installLiteGraphPointerGuard();
  const graph = new w.LGraph();
  const canvas = new w.LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.ctx = graphTextContext();
  canvas.canvas = w.document.querySelector("canvas");
  canvas.canvas.getBoundingClientRect = () => ({ left: 0, top: 0, right: 1200, bottom: 800 });
  canvas.ds.scale = 1.5; canvas.ds.offset = [10, 20];
  canvas.allow_reconnect_links = false;
  canvas.showSearchBox = () => { f.calls.push("picker"); };
  const source = w.LiteGraph.createNode("pasta/view");
  source.addOutput("out", rule.from, { pastaPortId: 10 }); source.pos = [20, 80]; graph.add(source);
  const target = w.LiteGraph.createNode("pasta/view");
  target.addInput("in", rule.to, { pastaPortId: 20 }); target.pos = [450, 180]; graph.add(target);
  canvas.visible_nodes = graph._nodes; w.canvas = canvas;
  w.backend = async (method, params) => {
    if (method === "snapshot") return f.api.snapshot();
    if (method === "addNode") return f.api.addNode(params.class);
    if (method === "setNodePosition") { f.state.nodes[params.id].position = params.position; return f.api.setPosition(params.id); }
    if (method === "addLink") { assert.equal(params.replaceOccupied, false); return f.api.addLink(params.from, params.to); }
    if (method === "removeNodes") return f.api.removeNode(params.ids[0]);
    assert.fail(method);
  };
  function event(kind, point, options = {}) {
    const e = new w.MouseEvent(`${pointer === "legacy" ? "mouse" : "pointer"}${kind}`, {
      button: 0, clientX: (point[0] + 10) * 1.5, clientY: (point[1] + 20) * 1.5,
      bubbles: true, cancelable: true, ...options,
    });
    Object.defineProperty(e, "which", { value: (options.button ?? 0) + 1 });
    if (pointer !== "legacy") {
      Object.defineProperties(e, { pointerType: { value: pointer }, pointerId: { value: 1 }, isPrimary: { value: options.isPrimary ?? true } });
    }
    return e;
  }
  const origin = reverse ? target : source;
  const destination = reverse ? source : target;
  const start = () => canvas.processMouseDown(event("down", origin.getConnectionPos(reverse, 0)));
  const release = (point = destination.getConnectionPos(!reverse, 0), options) => canvas.processMouseUp(event("up", point, options));
  return { ...f, w, canvas, graph, source, target, start, release, errors, event };
}
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
for (const host of ["admin", "webdemo", "desktop"]) {
  for (const pointer of ["mouse", "touch", "legacy"]) {
    for (const reverse of [false, true]) test(`${host}/${pointer}/${reverse ? "reverse" : "forward"}: actual port drag creates centered adapter`, async (t) => {
      const f = setup(t, host, pointer, reverse);
      f.start(); assert.ok(f.canvas.connecting_node);
      f.release(); await settle();
      assert.deepEqual(f.calls, ["snapshot", "addNode", "setPosition", "snapshot", [10, 30], [33, 20]]);
      assert.deepEqual(f.errors, []);
      const position = JSON.parse(f.state.nodes[3].position);
      const preview = f.w.LiteGraph.createNode("pasta/view");
      preview.addInput("Network", "almagest/network"); preview.addOutput("Tun", "almagest/tun");
      preview.title = LINK_ADAPTERS[0].className;
      const size = computeGraphNodeSize(preview, f.canvas, f.w.LiteGraph.NODE_TITLE_HEIGHT);
      const a = f.source.getConnectionPos(false, 0), b = f.target.getConnectionPos(true, 0);
      assert.equal(position.x + size[0] / 2, (a[0] + b[0]) / 2);
      assert.equal(position.y + size[1] / 2, (a[1] + b[1]) / 2);
      assert.equal(f.canvas.connecting_node, null);
      assert.equal(f.w.pendingLinkAdapters.size, 0);
    });
  }
}
for (const state of ["read_only", "allow_interaction", "live_mode", "disconnected", "unavailable", "placeholder", "body", "outside", "overlay", "secondary", "canceled", "same side"]) {
  test(`port drop does not adapt when ${state}`, async (t) => {
    const f = setup(t, "admin", "touch");
    f.start();
    if (["read_only", "live_mode"].includes(state)) f.canvas[state] = true;
    if (state === "allow_interaction") f.canvas.allow_interaction = false;
    if (state === "disconnected") f.w.apiTransport.connected = false;
    if (state === "unavailable") f.state.classes = [];
    if (state === "placeholder") f.state.nodes[2].placeholder = true;
    if (state === "overlay") f.w.document.elementFromPoint = () => f.w.document.body;
    if (state === "canceled") f.w.cancelLiteGraphConnectionState(f.canvas);
    let point;
    if (state === "body") point = [500, 210];
    if (state === "outside") point = [-100, -100];
    if (state === "same side") point = f.source.getConnectionPos(false, 0);
    f.release(point, state === "secondary" ? { isPrimary: false } : {});
    await settle();
    assert.equal(f.calls.includes("addNode"), false);
  });
}
test("duplicate drops during creation submit only one adapter", async (t) => {
  const f = setup(t);
  let resume;
  const original = f.api.addNode;
  f.api.addNode = async (...args) => { await new Promise((resolve) => { resume = resolve; }); return original(...args); };
  f.start(); f.release(); await settle();
  f.start(); f.release(); await settle();
  resume(); await settle();
  assert.equal(f.calls.filter((call) => call === "addNode").length, 1);
});
test("ordinary compatible drops still use the direct backend callback", async (t) => {
  const f = setup(t);
  f.state.ports[20].types = ["almagest/network"];
  f.target.inputs[0].type = "almagest/network";
  f.start(); f.release(); await settle();
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0][0], "addLink");
});

test("expanded input slots retain their Pasta ID; a later mouse release cannot duplicate a touch drop", async (t) => {
  const f = setup(t, "desktop", "touch");
  f.target.addInput("in 2", "almagest/tun", { pastaPortId: 20 });
  f.start(); f.release(f.target.getConnectionPos(true, 1));
  f.canvas.processMouseUp(new f.w.MouseEvent("mouseup", { button: 0, clientX: 690, clientY: 330 }));
  await settle();
  assert.equal(f.calls.filter((call) => call === "addNode").length, 1);
  assert.ok(f.calls.some((call) => Array.isArray(call) && call[0] === 33 && call[1] === 20));
});

test("UI reports adapter failure and preserves an occupied target link", async (t) => {
  const f = setup(t);
  f.state.links[98] = { right_port: 92, left_port: 20 };
  const before = structuredClone(f.state.links);
  f.start(); f.release(); await settle();
  assert.deepEqual(f.state.links, before);
  assert.equal(f.state.nodes[3], undefined);
  assert.deepEqual(f.errors, ["occupied"]);
  assert.equal(f.w.pendingLinkAdapters.size, 0);
});

test("fresh snapshot can disable an adapter before any mutation", async () => {
  const f = backendFixture();
  f.state.classes = [];
  await assert.rejects(createLinkAdapter(f.api, f.connection), /ports or adapter class changed/);
  assert.deepEqual(f.calls, ["snapshot"]);
});

test("UI session switch during creation cannot position or delete a node on the next backend", async (t) => {
  const f = setup(t, "desktop");
  const add = f.api.addNode;
  f.api.addNode = async (...args) => { const id = await add(...args); f.w.graphCreationSession++; return id; };
  f.start(); f.release(); await settle();
  assert.deepEqual(f.calls, ["snapshot", "addNode"]);
  assert.deepEqual(f.errors, []);
});

test("a second canvas cannot create adapters in the active workspace", async (t) => {
  const f = setup(t);
  f.start();
  f.w.canvas = { graph: f.graph, read_only: false, allow_interaction: true, live_mode: false };
  f.release(); await settle();
  assert.equal(f.calls.includes("addNode"), false);
});

test("port label uses the same drop area as a direct link", async (t) => {
  const f = setup(t, "admin", "touch");
  const point = Array.from(f.target.getConnectionPos(true, 0));
  point[0] += 20;
  f.start(); f.release(point); await settle();
  assert.equal(f.calls.filter((call) => call === "addNode").length, 1);
  assert.deepEqual(f.errors, []);
});
