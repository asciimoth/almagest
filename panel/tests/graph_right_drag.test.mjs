import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { installGraphRightDrag } from "../public/build/graph_right_drag.js";
import { installGraphNodePicker } from "../public/build/graph_canvas_compat.js";

const source = await readFile(new URL("../vendor/litegraph/litegraph.js", import.meta.url), "utf8");
function setup(t, pointerEvents = true) {
  const dom = new JSDOM('<canvas tabindex="0"></canvas><div id="outside"></div>', { runScripts: "outside-only" });
  t.after(() => dom.window.close());
  const { window } = dom;
  window.eval(source);
  const { LiteGraph, LGraph, LGraphCanvas, LGraphNode } = window;
  LiteGraph.pointerevents_method = pointerEvents ? "pointer" : "mouse";
  if (pointerEvents && !window.PointerEvent) window.PointerEvent = window.MouseEvent;
  const graph = new LGraph();
  const canvas = new LGraphCanvas(null, graph, { skip_render: true, skip_events: true });
  canvas.canvas = window.document.querySelector("canvas");
  canvas.ds.scale = 2;
  canvas.ds.offset = [10, 20];
  const node = new LGraphNode("node");
  node.pos = [80, 100];
  graph.add(node);
  canvas.visible_nodes = [node];
  let opened = 0;
  let linkOpened = 0;
  let link = false;
  const showSearchBox = canvas.showSearchBox;
  canvas.onSearchBox = () => [];
  canvas.showSearchBox = (event) => {
    opened++;
    showSearchBox.call(canvas, event, { do_type_filter: false, hide_on_mouse_leave: false });
  };
  installGraphNodePicker(canvas, () => null, () => {
    if (link) linkOpened++;
    return link;
  });
  // Use the actual vendored bindings. In particular, down is a capture
  // listener registered before the panel adapter, not a bubble listener.
  const prefix = pointerEvents ? "pointer" : "mouse";
  canvas.options.skip_events = false;
  canvas.bindEvents();
  installGraphRightDrag(canvas, pointerEvents);
  function send(phase, x = 100, y = 120, options = {}, target = canvas.canvas) {
    const { pointerType = "mouse", pointerId = 1, isPrimary = true, ...init } = options;
    const e = new window.MouseEvent(phase === "contextmenu" ? phase : `${prefix}${phase}`, {
      button: 2, buttons: phase === "up" ? 0 : 2,
      clientX: x, clientY: y, bubbles: true, cancelable: true, ...init,
    });
    Object.defineProperty(e, "which", { value: (init.button ?? 2) + 1 });
    if (pointerEvents) Object.defineProperties(e, {
      pointerType: { value: pointerType }, pointerId: { value: pointerId }, isPrimary: { value: isPrimary },
    });
    target.dispatchEvent(e);
    return e;
  }
  return { window, canvas, node, send, outside: window.document.querySelector("#outside"),
    opened: () => opened, linkOpened: () => linkOpened, setLink: () => { link = true; } };
}

for (const pointerEvents of [true, false]) {
  test(`right click opens the picker only on release (pointer events=${pointerEvents})`, (t) => {
    const s = setup(t, pointerEvents);
    s.send("down");
    assert.equal(s.opened(), 0);
    assert.equal(s.send("contextmenu").defaultPrevented, true);
    s.send("move", 102, 121);
    s.send("up", 102, 121);
    assert.equal(s.opened(), 1);
    assert.deepEqual(Array.from(s.canvas.ds.offset), [10, 20]);
    assert.equal(s.canvas.pointer_is_down, false);
    assert.equal(s.send("contextmenu", 102, 121, {}, s.outside).defaultPrevented, true);
    assert.equal(s.send("contextmenu", 300, 300, {}, s.outside).defaultPrevented, false);
  });

  test(`right drag pans outside canvas without picker (pointer events=${pointerEvents})`, (t) => {
    const s = setup(t, pointerEvents);
    s.canvas.selectNodes([s.node]);
    s.send("down", 220, 260); // Start on a node: pan must not move or select it.
    s.send("move", 260, 300, {}, s.outside);
    assert.deepEqual(Array.from(s.canvas.ds.offset), [30, 40]);
    s.send("up", 260, 300, {}, s.outside);
    assert.equal(s.opened(), 0);
    assert.equal(s.canvas.selected_nodes[s.node.id], s.node);
    assert.deepEqual(Array.from(s.node.pos).slice(0, 2), [80, 100]);
    assert.equal(s.canvas.pointer_is_down, false);
    assert.equal(s.canvas.dragging_canvas, false);
    assert.equal(s.send("contextmenu", 260, 300, {}, s.outside).defaultPrevented, true);
  });
}

test("drag that returns to its start does not open a picker", (t) => {
  const s = setup(t);
  s.send("down");
  s.send("move", 150, 160);
  s.send("move", 100, 120);
  s.send("up");
  assert.equal(s.opened(), 0);
  assert.deepEqual(Array.from(s.canvas.ds.offset), [10, 20]);
});

test("right click on a link opens its menu; right drag does not", (t) => {
  const s = setup(t);
  s.setLink();
  s.send("down");
  s.send("up");
  assert.equal(s.linkOpened(), 1);
  s.send("down");
  s.send("move", 140, 160);
  s.send("up", 140, 160);
  assert.equal(s.linkOpened(), 1);
});

for (const cancel of ["cancel", "blur", "pagehide", "lost-button"]) {
  test(`${cancel} cancels right drag without a picker`, (t) => {
    const s = setup(t);
    s.send("down");
    s.send("move", 140, 160);
    if (cancel === "lost-button") s.send("move", 140, 160, { buttons: 0 });
    else if (cancel === "cancel") s.send("cancel");
    else s.window.dispatchEvent(new s.window.Event(cancel));
    assert.equal(s.canvas.pointer_is_down, false);
    assert.equal(s.canvas.dragging_canvas, false);
    s.send("up");
    assert.equal(s.opened(), 0);
    s.send("down");
    s.send("up");
    assert.equal(s.opened(), 1, "next click must work");
  });
}

test("other pointers cannot complete an active mouse pan", (t) => {
  const s = setup(t);
  s.send("down");
  s.send("move", 200, 220, { pointerId: 2 }, s.outside);
  s.send("up", 200, 220, { pointerId: 2 }, s.outside);
  assert.equal(s.canvas.pointer_is_down, true);
  assert.deepEqual(Array.from(s.canvas.ds.offset), [10, 20]);
  s.send("up");
  assert.equal(s.opened(), 1);
});

for (const field of ["read_only", "live_mode"]) {
  test(`right pan works with ${field}`, (t) => {
    const s = setup(t);
    s.canvas[field] = true;
    s.send("down");
    s.send("move", 140, 160);
    s.send("up", 140, 160);
    assert.deepEqual(Array.from(s.canvas.ds.offset), [30, 40]);
    assert.equal(s.opened(), 0);
  });
}

test("disabled canvas navigation leaves right-click behavior intact", (t) => {
  const s = setup(t);
  s.canvas.allow_dragcanvas = false;
  s.send("down");
  assert.equal(s.opened(), 1);
  s.send("move", 140, 160);
  assert.deepEqual(Array.from(s.canvas.ds.offset), [10, 20]);
});

test("touch and pen bypass mouse pan handling", (t) => {
  for (const pointerType of ["touch", "pen"]) {
    const s = setup(t);
    s.send("down", 100, 120, { pointerType });
    assert.equal(s.opened(), pointerType === "touch" ? 0 : 1);
    s.send("move", 140, 160, { pointerType });
    assert.deepEqual(Array.from(s.canvas.ds.offset), [10, 20]);
  }
});

test("release includes movement without a preceding move event", (t) => {
  const s = setup(t);
  s.send("down");
  s.send("up", 140, 160);
  assert.equal(s.opened(), 0);
  assert.deepEqual(Array.from(s.canvas.ds.offset), [30, 40]);
});

test("panel cancellation cannot revive a pending click", (t) => {
  const s = setup(t);
  s.send("down");
  s.canvas.pointer_is_down = false;
  s.send("up");
  assert.equal(s.opened(), 0);
});

for (const pointerEvents of [true, false]) {
  test(`outside left press closes the real picker and permits a drag (${pointerEvents})`, (t) => {
    const s = setup(t, pointerEvents);
    s.send("down");
    s.send("up");
    const picker = s.canvas.search_box;
    assert.ok(picker?.isConnected);
    s.send("down", 400, 400, { button: 0, buttons: 1 });
    assert.equal(s.canvas.search_box, null);
    assert.equal(picker.isConnected, false);
    assert.equal(s.canvas.pointer_is_down, true);
    s.send("move", 440, 440, { button: 0, buttons: 1 });
    s.send("up", 440, 440, { button: 0 });
    assert.equal(s.opened(), 1);
    assert.equal(s.canvas.pointer_is_down, false);
  });

  test(`outside right drag dismisses the picker without reopening it (${pointerEvents})`, (t) => {
    const s = setup(t, pointerEvents);
    s.send("down");
    s.send("up");
    const picker = s.canvas.search_box;
    s.send("down", 400, 400);
    assert.equal(picker.isConnected, false);
    s.send("move", 440, 440);
    s.send("up", 440, 440);
    assert.equal(s.canvas.search_box, null);
    assert.equal(s.opened(), 1);
    assert.deepEqual(Array.from(s.canvas.ds.offset), [30, 40]);
  });

  test(`picker input stays open; press on another panel control closes it (${pointerEvents})`, (t) => {
    const s = setup(t, pointerEvents);
    s.send("down");
    s.send("up");
    const picker = s.canvas.search_box;
    s.send("down", 100, 120, { button: 0, buttons: 1 }, picker.querySelector("input"));
    assert.equal(s.canvas.search_box, picker);
    s.send("up", 100, 120, { button: 0 }, picker.querySelector("input"));
    const press = s.send("down", 700, 700, { button: 0, buttons: 1 }, s.outside);
    assert.equal(s.canvas.search_box, null);
    assert.equal(press.defaultPrevented, false, "outside controls must receive their normal press");
  });
}
