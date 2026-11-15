import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { JSDOM } from "jsdom";

for (const locale of ["en", "lorem"]) {
  test(`login reminder uses bundled ${locale} text without the API`, async () => {
    const dom = new JSDOM("<body></body>", { url: "http://tauri.localhost" });
    const catalog = JSON.parse(await readFile(new URL(`../../locales/${locale}/panel.json`, import.meta.url)));
    const { window } = dom;
    window.document.cookie = `almagest_locale=${locale}`;
    window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
    window.HTMLDialogElement.prototype.close = function () { this.dispatchEvent(new window.Event("close")); };
    const saved = new Map();
    for (const [key, value] of Object.entries({
      document: window.document, localStorage: window.localStorage,
      navigator: { languages: ["en"] },
      __ALMAGEST_RELOGIN_LOCALES__: [{ locale, name: locale, panel: catalog }],
      fetch: () => { throw new Error("The reminder must not use the network"); },
    })) {
      saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
      Object.defineProperty(globalThis, key, { configurable: true, value });
    }
    try {
      const { showReloginRequired } = await import(`../public/build/desktop_relogin.js?${locale}`);
      await Promise.all([showReloginRequired(), showReloginRequired()]);
      assert.equal(window.document.querySelectorAll("dialog").length, 1);
      assert.equal(window.document.querySelector("h2").textContent, catalog["desktop.relogin.title"]);
      assert.equal(window.document.querySelector("p").textContent, catalog["desktop.relogin.message"]);
      window.document.querySelector("button").click();
      await showReloginRequired();
      assert.equal(window.document.querySelector("dialog"), null);
    } finally {
      for (const [key, descriptor] of saved) {
        if (descriptor) Object.defineProperty(globalThis, key, descriptor);
        else delete globalThis[key];
      }
      window.close();
    }
  });
}
