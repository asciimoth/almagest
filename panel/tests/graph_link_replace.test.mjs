import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { createContext, runInContext } from "node:vm";

const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
const litegraph = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");

// Run the actual panel callbacks with the vendored graph. The backend owns
// cardinality; LiteGraph must not delete its single rendered input link first.
function setup() {
  const requests = [];
  const context = createContext({
    console, rendering: true, liteLinkToPasta: new Map(),
    scheduleSidekickUpdate() {},
    tryBackend(method, params) { requests.push([method, params]); },
  });
  runInContext(litegraph, context);
  runInContext(app.slice(app.indexOf("function registerLiteGraphNode()"), app.indexOf("function initGraph()")), context);
  runInContext("registerLiteGraphNode()", context);
  const { LiteGraph, LGraph } = context;
  const graph = new LGraph();
  const node = (left, right) => {
    const n = LiteGraph.createNode("pasta/view");
    if (left) n.addInput("in", "pasta/string", { pastaPortId: left });
    if (right) n.addOutput("out", "pasta/string", { pastaPortId: right });
    graph.add(n);
    return n;
  };
  return { context, requests, graph, node };
}

test("occupied left and right slots submit one request without local removal", () => {
  const { context, requests, graph, node } = setup();
  const target = node(10, 0);
  const source = node(0, 20);
  const oldSource = node(0, 30);
  const oldTarget = node(40, 0);
  oldSource.connect(0, target, 0);
  source.connect(0, oldTarget, 0);
  const before = Object.keys(graph.links);
  context.rendering = false;
  source.connect(0, target, 0);
  assert.deepEqual(Object.keys(graph.links), before);
  assert.equal(requests.length, 1);
  assert.equal(requests[0][0], "addLink");
  assert.equal(requests[0][1].from, 20);
  assert.equal(requests[0][1].to, 10);
});

test("incompatible drops leave old links intact and send no request", () => {
  const { context, requests, graph, node } = setup();
  const target = node(10, 0);
  const oldSource = node(0, 20);
  oldSource.connect(0, target, 0);
  const source = node(0, 30);
  source.outputs[0].type = "almagest/network";
  const before = Object.keys(graph.links);
  context.rendering = false;
  source.connect(0, target, 0);
  assert.deepEqual(Object.keys(graph.links), before);
  assert.deepEqual(requests, []);
});

test("expanded multi-link inputs keep every rendered connection", () => {
  const { context, requests, graph, node } = setup();
  const target = node(10, 0);
  target.addInput("in 2", "pasta/string", { pastaPortId: 10 });
  node(0, 20).connect(0, target, 0);
  node(0, 30).connect(0, target, 1);
  const source = node(0, 40);
  const before = Object.keys(graph.links);
  context.rendering = false;
  source.connect(0, target, 1);
  assert.deepEqual(Object.keys(graph.links), before);
  assert.equal(requests.length, 1);
  assert.equal(requests[0][1].to, 10);
});

test("panel add-link requests opt into server-side replacement", async () => {
  const calls = [];
  const context = createContext({
    parseIDResponse: () => 123,
    requestDecoded(surface, method, params) { calls.push({ surface, method, params }); return 123; },
  });
  runInContext(app.slice(app.indexOf("async function backend("), app.indexOf("async function tryBackend(")), context);
  assert.equal(await context.backend("addLink", { from: 20, to: 10 }), 123);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].surface, "engine");
  assert.equal(calls[0].method, "add_link");
  assert.equal(calls[0].params.port_a, 20);
  assert.equal(calls[0].params.port_b, 10);
  assert.equal(calls[0].params.replace_occupied, true);
});
