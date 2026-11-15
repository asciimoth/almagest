import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { installGraphNodePicker } from "../public/build/graph_canvas_compat.js";

const source = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");

// Exercise the vendored input dispatcher, not only the replacement callback.
// All hosts use this same canvas; mouse and Pointer Events take different paths.
function setup(t, pointerType) {
  const dom = new JSDOM('<canvas tabindex="0"></canvas>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  dom.window.eval(source);
  const { LiteGraph, LGraph, LGraphCanvas } = dom.window;
  const graph = new LGraph();
  const canvas = new LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.canvas = dom.window.document.querySelector("canvas");
  canvas.ds.scale = 2;
  canvas.ds.offset = [10, 20];
  let searches = 0;
  let position;
  canvas.showSearchBox = (event) => {
    searches++;
    position = canvas.convertEventToCanvasOffset(event);
  };
  LiteGraph.ContextMenu = function () { assert.fail("nested menus must not open"); };
  installGraphNodePicker(canvas, () => pointerType ?? null);
  function down(button = 2, type = pointerType, isPrimary = true) {
    const event = new dom.window.MouseEvent(type ? "pointerdown" : "mousedown", {
      button, clientX: 100, clientY: 120, bubbles: true, cancelable: true,
    });
    Object.defineProperty(event, "which", { value: button + 1 });
    if (type) {
      Object.defineProperty(event, "pointerType", { value: type });
      Object.defineProperty(event, "isPrimary", { value: isPrimary });
    }
    canvas.processMouseDown(event);
    return event;
  }
  return { window: dom.window, canvas, graph, down, searches: () => searches, position: () => Array.from(position) };
}

for (const type of [undefined, "mouse", "pen"]) {
  test(`background right-click opens one flat picker (${type ?? "legacy mouse"})`, (t) => {
    const s = setup(t, type);
    const event = s.down();
    assert.equal(s.searches(), 1);
    assert.equal(event.defaultPrevented, true);
    assert.deepEqual(s.position(), [40, 40]);
    assert.equal(s.canvas.allow_searchbox, false);
  });
}

for (const type of [undefined, "mouse", "touch"]) {
  test(`double-click and second pointer do not open a picker (${type ?? "legacy mouse"})`, (t) => {
    const s = setup(t, type);
    s.down(0);
    s.canvas.pointer_is_down = false;
    s.down(0); // LiteGraph's own timed double-click detector.
    s.down(0, type, false); // A second pointer while the first is down.
    assert.equal(s.searches(), 0);
  });
}

test("touch long press is blocked, but a mouse after touch can open search", (t) => {
  const s = setup(t, "touch");
  s.down(2);
  assert.equal(s.searches(), 0);
  s.canvas.pointer_is_down = false;
  s.down(2, "mouse");
  assert.equal(s.searches(), 1);
});

test("browser context menu is canceled after search covers the click target", (t) => {
  const s = setup(t, "mouse");
  const dialog = s.window.document.createElement("div");
  s.window.document.body.append(dialog);
  s.down();

  const unrelated = new s.window.MouseEvent("contextmenu", {
    button: 2, clientX: 200, clientY: 220, bubbles: true, cancelable: true,
  });
  dialog.dispatchEvent(unrelated);
  assert.equal(unrelated.defaultPrevented, false);

  const browserMenu = new s.window.MouseEvent("contextmenu", {
    button: 2, clientX: 100, clientY: 120, bubbles: true, cancelable: true,
  });
  dialog.dispatchEvent(browserMenu);
  assert.equal(browserMenu.defaultPrevented, true);
  assert.equal(s.searches(), 1);

  const laterClick = new s.window.MouseEvent("contextmenu", {
    button: 2, clientX: 100, clientY: 120, bubbles: true, cancelable: true,
  });
  dialog.dispatchEvent(laterClick);
  assert.equal(laterClick.defaultPrevented, false);
});

test("touch without a picker leaves other context menus alone", (t) => {
  const s = setup(t, "touch");
  s.down();
  const dialog = s.window.document.createElement("div");
  s.window.document.body.append(dialog);
  const event = new s.window.MouseEvent("contextmenu", {
    button: 2, clientX: 100, clientY: 120, bubbles: true, cancelable: true,
  });
  dialog.dispatchEvent(event);
  assert.equal(event.defaultPrevented, false);
});

for (const state of ["read_only", "allow_interaction", "graph", "node"]) {
  test(`picker stays closed for ${state}`, (t) => {
    const s = setup(t, "mouse");
    if (state === "read_only") s.canvas.read_only = true;
    if (state === "allow_interaction") s.canvas.allow_interaction = false;
    if (state === "graph") s.canvas.graph = null;
    if (state === "node") {
      // Includes port hits: LiteGraph passes their owning node to the menu.
      s.graph.getNodeOnPos = () => ({ id: 1 });
      s.canvas.selectNodes = () => {};
    }
    s.down();
    assert.equal(s.searches(), 0);
  });
}

test("right-click search filters classes and creates at the original graph position", async (t) => {
  const s = setup(t, "mouse");
  const app = await readFile(new URL("../public/build/app.js", import.meta.url), "utf8");
  const requests = [];
  Object.assign(s.window, {
    canvas: s.canvas,
    paletteClasses: () => [{ class: "almagest/HttpServer" }, { class: "almagest/HttpClient" }],
    paletteLabel: (cls) => cls.class.split("/").at(-1),
    escapeHTMLText: (text) => text,
    canvasPositionFromEvent: (event) => Array.from(s.canvas.convertEventToCanvasOffset(event)),
    addPastaNodeAt: (name, position) => requests.push({ name, position }),
    canCreateGraphNode: () => true,
    graphCreationSession: 1,
    fitGraphSearchDialog() {},
    localizedText: (_key, text) => text,
  });
  s.window.eval(app.slice(app.indexOf("function installPastaPalette()"), app.indexOf("function installLiteGraphTypeColors()")));
  s.canvas.showSearchBox = s.window.LGraphCanvas.prototype.showSearchBox;
  s.window.installPastaPalette();
  s.down();
  const input = s.window.document.querySelector(".litesearchbox input");
  assert.ok(input);
  input.value = "server";
  input.dispatchEvent(new s.window.KeyboardEvent("keydown", { key: "r", keyCode: 82 }));
  await new Promise((resolve) => setTimeout(resolve, 300));
  const entries = s.window.document.querySelectorAll(".litesearchbox .helper .litegraph");
  assert.equal(entries.length, 1);
  assert.equal(entries[0].innerText, "HttpServer");
  entries[0].dispatchEvent(new s.window.MouseEvent("click", { bubbles: true }));
  assert.deepEqual(requests, [{ name: "almagest/HttpServer", position: [40, 40] }]);
  assert.equal(s.window.document.querySelector(".litesearchbox"), null);
});
