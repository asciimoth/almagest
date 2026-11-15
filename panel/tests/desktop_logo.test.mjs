import assert from "node:assert/strict";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { setupDesktopLogo } from "../public/build/desktop_logo.js";
import { rememberDesktopSurface, rememberedDesktopSurface } from "../public/build/desktop_route_memory.js";

for (const origin of ["http://tauri.localhost", "tauri://localhost"]) {
  for (const surface of ["panel", "docs", "embedded docs"]) {
    test(`desktop logo reloads the main panel from ${surface} at ${origin}`, () => {
      const docs = surface !== "panel";
      const dom = new JSDOM('<a class="header-logo-link" href="/" target="_blank"><img></a>', {
        url: `${origin}/${docs ? "docs/index.html?embedded=1" : "index.html#logs"}`,
      });
      const values = new Map();
      const storage = { getItem: (key) => values.get(key), setItem: (key, value) => values.set(key, value) };
      const calls = [];
      const main = {
        localStorage: storage,
        history: { replaceState: (_state, _title, url) => calls.push(["navigate", url]) },
        location: { reload: () => calls.push(["reload", rememberedDesktopSurface(storage)]) },
      };
      main.top = main;
      const window = surface === "embedded docs" ? { top: main } : main;
      setupDesktopLogo(dom.window.document, window, docs ? "../index.html" : "./index.html");
      const logo = dom.window.document.querySelector("a");
      assert.equal(logo.hasAttribute("target"), false);
      for (const options of [{}, { ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { button: 1 }]) {
        rememberDesktopSurface(storage, docs ? "docs" : "panel");
        calls.length = 0;
        const event = new dom.window.MouseEvent(options.button === 1 ? "auxclick" : "click", {
          bubbles: true, cancelable: true, ...options,
        });
        logo.querySelector("img").dispatchEvent(event);
        assert.equal(event.defaultPrevented, true);
        assert.deepEqual(calls, [["navigate", `${origin}/index.html`], ["reload", "panel"]]);
      }
      dom.window.close();
    });
  }
}
