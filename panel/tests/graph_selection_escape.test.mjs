import assert from "node:assert/strict";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { installGraphSelectionEscape } from "../public/build/graph_selection_escape.js";

function setup() {
  const dom = new JSDOM('<canvas id="graph"></canvas><button id="other"></button><input id="editor">');
  const { window } = dom;
  const { document } = window;
  const graph = document.querySelector("#graph");
  const calls = { liteGraph: 0, cleared: 0 };
  let selected = 2;
  let active = true;
  const liteCanvas = {
    _key_callback(event) {
      calls.liteGraph++;
      // LiteGraph 0.7 consumes Escape on the canvas even without an open panel.
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    },
    deselectAllNodes() { selected = 0; },
  };
  graph.addEventListener("keydown", liteCanvas._key_callback, true);
  installGraphSelectionEscape(
    window,
    graph,
    liteCanvas,
    () => active,
    () => selected > 0,
    () => { calls.cleared++; },
  );
  const key = (target, options = {}) => {
    const event = new window.KeyboardEvent("keydown", {
      key: "Escape", bubbles: true, cancelable: true, ...options,
    });
    target.dispatchEvent(event);
    return event;
  };
  return {
    window, document, graph, liteCanvas, calls, key,
    get selected() { return selected; },
    set selected(value) { selected = value; },
    set active(value) { active = value; },
    close() { window.close(); },
  };
}

test("Escape clears graph selection from canvas and from other page controls", async () => {
  const app = setup();
  app.key(app.graph);
  await Promise.resolve();
  assert.equal(app.selected, 0);
  assert.deepEqual(app.calls, { liteGraph: 0, cleared: 1 });

  app.selected = 1;
  app.key(app.document.querySelector("#other"));
  await Promise.resolve();
  assert.equal(app.selected, 0);
  assert.equal(app.calls.cleared, 2);

  app.key(app.graph);
  await Promise.resolve();
  assert.equal(app.calls.cleared, 2);
  app.close();
});

test("other Escape handlers and open dialogs keep the graph selection", async () => {
  const app = setup();
  const button = app.document.querySelector("#other");
  button.addEventListener("keydown", (event) => event.preventDefault(), { once: true });
  app.key(button);
  await Promise.resolve();
  assert.equal(app.selected, 2);

  // A later window listener can still claim Escape before the fallback runs.
  app.window.addEventListener("keydown", (event) => event.preventDefault(), { once: true });
  app.key(app.graph);
  await Promise.resolve();
  assert.equal(app.selected, 2);

  const dialog = app.document.createElement("dialog");
  dialog.setAttribute("open", "");
  app.document.body.append(dialog);
  app.key(button);
  await Promise.resolve();
  assert.equal(app.selected, 2);
  dialog.remove();

  const menu = app.document.createElement("div");
  menu.className = "litecontextmenu";
  app.document.body.append(menu);
  app.key(button);
  await Promise.resolve();
  assert.equal(app.selected, 2);
  menu.remove();

  const popup = app.document.createElement("div");
  popup.className = "graphdialog";
  app.document.body.append(popup);
  app.key(button);
  await Promise.resolve();
  assert.equal(app.selected, 2);
  popup.remove();

  const closingDialog = app.document.createElement("div");
  closingDialog.setAttribute("role", "dialog");
  const closeButton = app.document.createElement("button");
  closingDialog.append(closeButton);
  app.document.body.append(closingDialog);
  closeButton.addEventListener("keydown", () => closingDialog.remove(), { once: true });
  app.key(closeButton);
  await Promise.resolve();
  assert.equal(app.selected, 2);

  button.addEventListener("keydown", (event) => event.stopPropagation(), { once: true });
  app.key(button);
  await Promise.resolve();
  assert.equal(app.selected, 2);
  app.close();
});

test("LiteGraph keeps Escape for its own panels and other keys", async () => {
  const app = setup();
  app.liteCanvas.node_panel = {};
  app.key(app.graph);
  await Promise.resolve();
  assert.equal(app.calls.liteGraph, 1);
  assert.equal(app.selected, 2);

  delete app.liteCanvas.node_panel;
  app.graph.dispatchEvent(new app.window.KeyboardEvent("keydown", {
    key: "ArrowLeft", bubbles: true, cancelable: true,
  }));
  assert.equal(app.calls.liteGraph, 2);
  app.close();
});

test("Escape leaves editors, hidden graph tabs, and repeated keys alone", async () => {
  const app = setup();
  app.key(app.document.querySelector("#editor"));
  await Promise.resolve();
  assert.equal(app.selected, 2);

  app.key(app.graph, { repeat: true });
  await Promise.resolve();
  assert.equal(app.selected, 2);

  app.active = false;
  app.key(app.graph);
  await Promise.resolve();
  assert.equal(app.selected, 2);
  app.close();
});
