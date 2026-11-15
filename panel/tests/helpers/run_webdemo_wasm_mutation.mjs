import { insertCreatedNode } from "../../public/build/graph_link_insert.js";
import { LINK_ADAPTERS, adapterConnection, createLinkAdapter } from "../../public/build/graph_link_adapter.js";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const root = resolve(process.argv[2]);
const localValues = new Map();
globalThis.console = { ...globalThis.console, debug() {}, info() {}, warn() {}, error() {} };
if (process.argv[3] !== "no-storage") {
  globalThis.localStorage = {
    getItem: (key) => localValues.get(key) ?? null,
    setItem: (key, value) => localValues.set(key, String(value)),
  };
}
await import(pathToFileURL(resolve(root, "wasm_exec.js")).href);
const go = new globalThis.Go();
const bytes = await readFile(resolve(root, "almagest.wasm"));
const { instance } = await WebAssembly.instantiate(bytes, go.importObject);
void go.run(instance);

function request(id, surface, method, payload) {
  return JSON.parse(globalThis.almagestWebDemoRequest(JSON.stringify({
    version: "v1", kind: "request", id, surface, method, payload,
  })));
}

const subscribed = request("subscribe", "engine", "subscribe_notifications", { workspace: "main" });
const initial = request("initial", "engine", "workspace_snapshot", { workspace: "main" });
const classes = initial.result.snapshot.classes.map((entry) => entry.class);
const added = classes.map((className, index) => (
  request(`add-${index}`, "engine", "add_node", { workspace: "main", class: className })
));
// Exercise the same insertion helper against the actual Go workspace API.
// These nodes were created above, so this keeps the class-count assertions.
function engine(method, payload = {}) {
  const response = request(method, "engine", method, { workspace: "main", ...payload });
  if (response.error) throw new Error(JSON.stringify(response.error));
  return response.result;
}
const beforeInsertion = engine("workspace_snapshot").snapshot;
const nodeID = (className) => added[classes.indexOf(className)].result.id;
const networkPort = (id, direction) => Number(Object.keys(beforeInsertion.ports).find((idText) => {
  const port = beforeInsertion.ports[idText];
  return port.node === id && port.direction === direction && port.types.includes("almagest/network");
}));
const from = networkPort(nodeID("almagest/HttpClient"), "right");
const to = networkPort(nodeID("almagest/MockNetwork"), "left");
const bridge = nodeID("almagest/NetworkFirewall");
const originalID = engine("add_link", { port_a: from, port_b: to, replace_occupied: false }).id;
await insertCreatedNode({
  snapshot: async () => engine("workspace_snapshot").snapshot,
  removeLink: async (id) => engine("remove_link", { id }),
  addLink: async (port_a, port_b) => engine("add_link", { port_a, port_b, replace_occupied: false }).id,
  removeNode: async (id) => engine("remove_node", { id }),
  active: () => true,
}, { id: originalID, from, to }, bridge);
// Run every hardcoded rule against real runtime ports, not preview IDs. Remove
// these isolated fixtures afterward to keep the class-count checks below.
const adapters = [];
for (const rule of LINK_ADAPTERS) {
  const sourceClass = { "almagest/network": "almagest/HttpClient", "almagest/tun": "almagest/VTun", "almagest/dns": "almagest/Tun2Dns" }[rule.from];
  const targetClass = { "almagest/network": "almagest/MockNetwork", "almagest/tun": "almagest/Spoofer", "almagest/dns": "almagest/StaticDns" }[rule.to];
  const sourceID = engine("add_node", { class: sourceClass }).id;
  const targetID = engine("add_node", { class: targetClass }).id;
  const before = engine("workspace_snapshot").snapshot;
  const portID = (node, direction, type) => Number(Object.keys(before.ports).find((key) => {
    const port = before.ports[key];
    return port.node === node && port.direction === direction && port.types.includes(type);
  }));
  const from = portID(sourceID, "right", rule.from);
  const to = portID(targetID, "left", rule.to);
  let adapterID;
  await createLinkAdapter({
    snapshot: async () => engine("workspace_snapshot").snapshot,
    addNode: async (className) => { adapterID = engine("add_node", { class: className }).id; return adapterID; },
    setPosition: async (id) => engine("set_node_position", { id, position: '{"x":100,"y":200}' }),
    addLink: async (port_a, port_b) => engine("add_link", { port_a, port_b, replace_occupied: false }).id,
    removeNode: async (id) => engine("remove_node", { id }),
    active: () => true, canEdit: () => true,
  }, adapterConnection(before, from, to));
  const created = engine("workspace_snapshot").snapshot;
  const links = Object.values(created.links);
  adapters.push({
    className: rule.className,
    inputConnected: links.some((link) => link.right_port === from && link.left_port_node === adapterID && link.type === rule.from),
    outputConnected: links.some((link) => link.right_port_node === adapterID && link.left_port === to && link.type === rule.to),
    positioned: created.nodes[adapterID].position === '{"x":100,"y":200}',
  });
  for (const id of [adapterID, sourceID, targetID]) engine("remove_node", { id });
}
const snapshot = request("snapshot", "engine", "workspace_snapshot", { workspace: "main" });
const insertedLinks = Object.values(snapshot.result.snapshot.links);
const insertion = {
  originalRemoved: !snapshot.result.snapshot.links[originalID],
  inputConnected: insertedLinks.some((link) => link.right_port === from && link.left_port_node === bridge),
  outputConnected: insertedLinks.some((link) => link.right_port_node === bridge && link.left_port === to),
};
const config = request("config", "config", "snapshot", {});
const events = JSON.parse(globalThis.almagestWebDemoEvents());
process.stdout.write(JSON.stringify({
  subscribed,
  insertion,
  adapters,
  initialNodeCount: Object.keys(initial.result.snapshot.nodes).length,
  classes,
  added,
  snapshot,
  events,
  config: config.result.text,
  persistedConfig: localValues.get("almagest.webdemo.config.v1") ?? null,
}), () => process.exit(0));
