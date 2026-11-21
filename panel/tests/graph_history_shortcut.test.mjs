import assert from "node:assert/strict";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { graphHistoryShortcut, setupDesktopTextHistory } from "../public/build/history_shortcuts.js";

test("graph undo and redo only consume shortcuts from the canvas", () => {
  const { window } = new JSDOM("<canvas></canvas><input><textarea></textarea><button></button>");
  const { document } = window;
  const canvas = document.querySelector("canvas");
  const actions = [];
  document.addEventListener("keydown", (event) => {
    const action = graphHistoryShortcut(event, canvas);
    if (action) {
      actions.push(action);
      event.preventDefault();
    }
  }, true);
  function key(target, options) {
    return target.dispatchEvent(new window.KeyboardEvent("keydown", {
      key: "z", ctrlKey: true, bubbles: true, cancelable: true, ...options,
    }));
  }
  for (const options of [{}, { shiftKey: true }, { key: "y" }, { ctrlKey: false, metaKey: true }]) {
    assert.equal(key(canvas, options), false);
    for (const target of document.querySelectorAll("input, textarea, button, body")) {
      assert.equal(key(target, options), true);
    }
  }
  for (const options of [{ altKey: true }, { isComposing: true }, { ctrlKey: false }, { metaKey: true }]) {
    assert.equal(key(canvas, options), true);
  }
  assert.deepEqual(actions, ["undo", "redo", "redo", "undo"]);
  window.close();
});

test("Linux desktop text fields use the native edit commands", () => {
  const { window } = new JSDOM("<input><textarea></textarea><input readonly><input type=checkbox><canvas></canvas>");
  const { document } = window;
  Object.defineProperty(window.navigator, "platform", { value: "Linux x86_64" });
  const commands = [];
  document.execCommand = (command) => { commands.push(command); return true; };
  setupDesktopTextHistory(document);

  function key(selector, options = {}) {
    return document.querySelector(selector).dispatchEvent(new window.KeyboardEvent("keydown", {
      key: "z", ctrlKey: true, bubbles: true, cancelable: true, ...options,
    }));
  }
  assert.equal(key("input"), false);
  assert.equal(key("textarea", { shiftKey: true }), false);
  assert.equal(key("input", { key: "y" }), false);
  for (const selector of ["canvas", "[readonly]", "[type=checkbox]"]) assert.equal(key(selector), true);
  assert.equal(key("input", { isComposing: true }), true);
  assert.deepEqual(commands, ["undo", "redo", "redo"]);
  window.close();
});
