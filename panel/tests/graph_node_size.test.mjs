import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { createContext, runInContext } from "node:vm";
import { computeGraphNodeSize } from "../public/build/graph_node_size.js";
import { graphTextContext } from "./helpers/graph_text_context.mjs";

const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
const litegraph = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");

function setup() {
  const context = createContext({ console });
  runInContext(litegraph, context);
  const canvas = new context.LGraphCanvas(null, null, { skip_render: true, skip_events: true });
  canvas.ctx = graphTextContext();
  return { context, canvas, node: new context.LGraphNode("Node") };
}

for (const title of ["W".repeat(80), "界".repeat(60), "Широкое имя узла WWW", "🌐".repeat(40), "i".repeat(100), ""]) {
  test(`title fits without changing port and widget height: ${title.slice(0, 20)}`, () => {
    const { context, canvas, node } = setup();
    node.title = title;
    node.addInput("Input", "*");
    node.addOutput("Output", "*");
    node.addWidget("button", "Trigger", null, () => {});
    const original = node.computeSize();
    const font = canvas.ctx.font;
    const alignment = canvas.ctx.textAlign;
    const size = computeGraphNodeSize(node, canvas, context.LiteGraph.NODE_TITLE_HEIGHT);
    assert.ok(size[0] >= 30 + canvas.ctx.measureText(title).actualBoundingBoxRight + 10);
    assert.ok(size[0] >= original[0], "keep the port and widget minimum width");
    assert.equal(size[1], original[1]);
    assert.equal(canvas.ctx.font, font);
    assert.equal(canvas.ctx.textAlign, alignment);
    const outputInset = node.pos[0] + node.size[0] - node.getConnectionPos(false, 0)[0];
    node.size = size;
    assert.equal(node.getConnectionPos(false, 0)[0], node.pos[0] + size[0] - outputInset);
  });
}

test("sizing uses the drawing font and ignores viewport zoom", () => {
  const { node, canvas } = setup();
  node.title = "WWWWWWWWWWWWWWWWWWWW";
  canvas.title_text_font = "24px serif";
  canvas.ctx.measureText = function (text) {
    assert.equal(this.font, "24px serif");
    assert.equal(this.textAlign, "left");
    assert.equal(text, node.getTitle());
    return { width: 400.25, actualBoundingBoxRight: 402.75 };
  };
  for (const scale of [0.25, 1, 4]) {
    canvas.ds.scale = scale;
    assert.equal(computeGraphNodeSize(node, canvas, 30)[0], 443);
  }
});

test("renaming recalculates width without accumulating size or label height", () => {
  const { node, canvas } = setup();
  node.title = "W".repeat(200);
  node.size = computeGraphNodeSize(node, canvas, 30);
  const wide = node.size[0];
  node.title = "Short";
  node.size = computeGraphNodeSize(node, canvas, 30);
  assert.ok(node.size[0] < wide);
  assert.deepEqual([...computeGraphNodeSize(node, canvas, 30)], [...node.size]);
});

test("text metrics without glyph bounds still reserve the full title width", () => {
  const { node, canvas } = setup();
  canvas.ctx.measureText = () => ({ width: 400.25 });
  assert.equal(computeGraphNodeSize(node, canvas, 30)[0], 441);
});

test("shared panel render sizes normal, placeholder, and pending nodes", () => {
  const { context, canvas } = setup();
  const name = "W".repeat(80);
  const model = { name, label: "A label", left_ports: [], right_ports: [], position: "", class: "test/Wide" };
  const graph = new context.LGraph();
  Object.assign(context, {
    canvas, graph, computeGraphNodeSize, graphLabelHover: undefined,
    snapshot: { nodes: { 1: model, 2: { ...model, placeholder: true } }, links: {}, ports: {} },
    pendingNodePlacements: [{ className: name, previewID: -1 }],
    liteLinkToPasta: new Map(), PASTA_TRIGGER_CLASS: "pasta/Trigger",
    DEFAULT_NODE_TITLE_COLOR: "#123456",
    selectedNodeIDs: () => [], cancelLiteGraphConnectionState() {}, updateSidekick() {},
    typeColor: () => null, portTypeColor: () => null, scheduleSidekickUpdate() {},
    parsePosition: () => [10, 20], shortClass: (s) => s,
    nodeClassByName: () => ({ class: name, initial_ports: [] }),
  });
  runInContext(app.slice(app.indexOf("function registerLiteGraphNode()"), app.indexOf("function initGraph()")), context);
  context.registerLiteGraphNode();
  runInContext(app.slice(app.indexOf("function renderGraph()"), app.indexOf("function drawNodeLabel(")), context);
  context.renderGraph();
  assert.equal(graph._nodes.length, 3);
  const widths = graph._nodes.map((node) => node.size[0]);
  for (const width of widths) assert.ok(width >= 30 + canvas.ctx.measureText(name).actualBoundingBoxRight + 10);
  const heights = graph._nodes.map((node) => node.size[1]);
  context.renderGraph();
  assert.deepEqual(graph._nodes.map((node) => node.size[1]), heights);
  context.snapshot.nodes[1].label = "label ".repeat(500);
  context.renderGraph();
  assert.equal(graph.getNodeById(1).size[0], widths[0], "labels do not increase width");
  context.snapshot.nodes[1].name = "Short";
  context.renderGraph();
  assert.ok(graph.getNodeById(1).size[0] < widths[0]);
  const shortNode = graph.getNodeById(1);
  assert.equal(shortNode.size[0], computeGraphNodeSize(shortNode, canvas, 30)[0],
    "a long label cannot widen a short title");
});

test("graph toggle widget sends the requested state and follows node updates", async () => {
  const { context, canvas } = setup();
  const graph = new context.LGraph();
  const requests = [];
  const model = { name: "Pulse", label: "off", left_ports: [], right_ports: [], position: "", class: "test/Pulse", on: false };
  Object.assign(context, {
    canvas, graph, computeGraphNodeSize, graphLabelHover: undefined,
    snapshot: { nodes: {
      1: model,
      2: { ...model, name: "Other", on: undefined },
      3: { ...model, name: "Placeholder", placeholder: true, on: true },
      4: { ...model, name: "Trigger", class: "pasta/Trigger", on: true },
    }, links: {}, ports: {} },
    pendingNodePlacements: [], liteLinkToPasta: new Map(), PASTA_TRIGGER_CLASS: "pasta/Trigger",
    DEFAULT_NODE_TITLE_COLOR: "#123456", localizedText: (_, fallback) => fallback,
    selectedNodeIDs: () => [], cancelLiteGraphConnectionState() {}, updateSidekick() {}, scheduleSidekickUpdate() {},
    typeColor: () => null, parsePosition: () => [0, 0],
    tryBackend: (...args) => { requests.push(args); return Promise.resolve(true); },
  });
  runInContext(app.slice(app.indexOf("function registerLiteGraphNode()"), app.indexOf("function initGraph()")), context);
  context.registerLiteGraphNode();
  runInContext(app.slice(app.indexOf("function renderGraph()"), app.indexOf("function drawNodeLabel(")), context);
  context.renderGraph();
  const node = graph.getNodeById(1);
  const widget = node.widgets[0];
  assert.equal(widget.type, "pasta-toggle");
  assert.equal(widget.value, false);
  assert.equal(widget.options.preserveSelection, true);
  assert.equal(graph.getNodeById(2).widgets, undefined);
  assert.equal(graph.getNodeById(3).widgets[0].value, true);
  assert.deepEqual(Array.from(graph.getNodeById(4).widgets, (entry) => entry.type), ["pasta-toggle", "button"]);
  assert.ok(node.size[1] > graph.getNodeById(2).size[1], "the switch reserves a row above the label");

  const drawing = [];
  const ctx = {
    save() {}, restore() {}, beginPath() {}, fill() {},
    measureText(text) { return { width: text.length * 8 }; },
    fillText(text, x, y) { drawing.push({ kind: "text", text, x, y }); },
    roundRect(x, y, width, height) { drawing.push({ kind: "track", x, y, width, height }); },
    arc(x, y, radius) { drawing.push({ kind: "thumb", x, y, radius }); },
  };
  widget.draw(ctx, node, node.size[0], 2, context.LiteGraph.NODE_WIDGET_HEIGHT);
  assert.deepEqual(drawing.map((item) => item.kind), ["text", "track", "thumb"]);
  assert.equal(drawing[0].text, "off");
  assert.equal(drawing[0].x + (3 * 8 + 9 + drawing[1].width) / 2, node.size[0] / 2);

  canvas.getCanvasWindow = () => ({});
  widget.last_y = 2;
  canvas.processNodeWidgets(node, [20, 10], { type: `${context.LiteGraph.pointerevents_method}down` });
  canvas.processNodeWidgets(node, [20, 10], { type: `${context.LiteGraph.pointerevents_method}down` });
  canvas.processNodeWidgets(node, [20, 10], { type: `${context.LiteGraph.pointerevents_method}up` });
  assert.equal(requests.length, 1);
  assert.equal(requests[0][0], "setNodeOn");
  assert.equal(requests[0][1].id, 1);
  assert.equal(requests[0][1].on, true);
  assert.equal(widget.value, true, "one click changes the visual state once");

  context.snapshot.nodes[1] = { ...model, label: "on", on: true };
  context.renderGraph();
  assert.equal(graph.getNodeById(1).widgets[0].value, true);
  const enabledWidget = graph.getNodeById(1).widgets[0];
  enabledWidget.last_y = 2;
  canvas.processNodeWidgets(graph.getNodeById(1), [20, 10], { type: `${context.LiteGraph.pointerevents_method}down` });
  assert.equal(requests.length, 2);
  assert.equal(requests[1][1].on, false);
  assert.equal(enabledWidget.value, false);
  context.snapshot.nodes[1] = { ...model, on: false };
  context.renderGraph();
  assert.equal(graph.getNodeById(1).widgets[0].value, false);
  const failedWidget = graph.getNodeById(1).widgets[0];
  failedWidget.last_y = 2;
  context.tryBackend = (...args) => { requests.push(args); return Promise.resolve(null); };
  canvas.processNodeWidgets(graph.getNodeById(1), [20, 10], { type: `${context.LiteGraph.pointerevents_method}down` });
  assert.equal(failedWidget.value, true);
  await Promise.resolve();
  assert.equal(failedWidget.value, false, "a failed request restores the workspace state");
  context.snapshot.nodes[1] = { ...model, on: undefined };
  context.renderGraph();
  assert.equal(graph.getNodeById(1).widgets, undefined);
});

test("daemon, web demo, and desktop entries use the shared panel graph", async () => {
  for (const entry of ["admin", "webdemo", "desktop"]) {
    const source = await readFile(new URL(`../public/build/${entry}.js`, import.meta.url), "utf8");
    assert.match(source, /import\("\.\/app.js"\)/);
  }
});
