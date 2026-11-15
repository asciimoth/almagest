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

test("daemon, web demo, and desktop entries use the shared panel graph", async () => {
  for (const entry of ["admin", "webdemo", "desktop"]) {
    const source = await readFile(new URL(`../public/build/${entry}.js`, import.meta.url), "utf8");
    assert.match(source, /import\("\.\/app.js"\)/);
  }
});
