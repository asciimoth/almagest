import assert from "node:assert/strict";
import { test } from "node:test";
import { readFile } from "node:fs/promises";
import { JSDOM } from "jsdom";
import { setupDesktopExternalLinks } from "../public/build/desktop_external_links.js";
import { renderNodeDescription } from "../public/build/safe_dom.js";

function docsFrame(context) {
  const dom = new JSDOM('<iframe id="desktop-docs-frame" src="./docs/index.html?embedded=1"></iframe>', {
    url: "http://tauri.localhost/index.html",
  });
  context.after(() => dom.window.close());
  const frame = dom.window.document.querySelector("iframe");
  const child = frame.contentWindow;
  child.document.open();
  child.document.write("<!doctype html><body><main></main></body>");
  child.document.close();
  return { main: dom.window, child };
}

test("MeshNames Yggdrasil link opens through the parent when the docs frame has no Tauri bridge", async (context) => {
  const { main, child } = docsFrame(context);
  const originalWindow = globalThis.window;
  const originalDocument = globalThis.document;
  context.after(() => {
    globalThis.window = originalWindow;
    globalThis.document = originalDocument;
  });
  globalThis.window = child;
  globalThis.document = child.document;
  const markdown = await readFile(new URL("../../locales/en/docs/pages/nodes/almagest/MeshNames.md", import.meta.url), "utf8");
  renderNodeDescription(child.document.querySelector("main"), markdown, "docs");
  const link = [...child.document.querySelectorAll("a")].find((anchor) => anchor.textContent === "Yggdrasil");
  assert.equal(link.href, "https://yggdrasil-network.github.io/");
  assert.equal(child.__TAURI_INTERNALS__, undefined);
  const opened = [];
  let childInvocations = 0;
  setupDesktopExternalLinks(main.document, (url) => opened.push(url));
  setupDesktopExternalLinks(child.document, () => { childInvocations++; });

  // JSDOM does not supply MessageEvent.source for postMessage. Model the
  // browser's origin and source values while keeping real iframe documents.
  main.postMessage = (data, targetOrigin) => {
    assert.equal(targetOrigin, main.location.origin);
    main.dispatchEvent(new main.MessageEvent("message", {
      data, origin: child.location.origin, source: child,
    }));
  };
  const event = new child.MouseEvent("click", { bubbles: true, cancelable: true });
  link.dispatchEvent(event);
  assert.equal(event.defaultPrevented, true);
  assert.equal(childInvocations, 0, "an iframe cannot invoke native commands");
  assert.deepEqual(opened, ["https://yggdrasil-network.github.io/"]);
});

test("parent accepts only external URLs from its current docs frame", (context) => {
  const { main, child } = docsFrame(context);
  const opened = [];
  setupDesktopExternalLinks(main.document, (url) => opened.push(url));
  const request = {
    source: "almagest-desktop", kind: "docs-open-external-link", url: "https://example.org/",
  };
  const dispatch = (data, origin = main.location.origin, source = child) => {
    main.dispatchEvent(new main.MessageEvent("message", { data, origin, source }));
  };
  dispatch(request, "https://other.example");
  dispatch(request, main.location.origin, main);
  for (const data of [
    null, {}, { ...request, source: "other" }, { ...request, kind: "docs-ready" },
    { ...request, url: 123 }, { ...request, url: "file:///etc/passwd" },
    { ...request, url: "javascript:alert(1)" }, { ...request, url: "/docs/index.html" },
  ]) dispatch(data);
  assert.deepEqual(opened, []);
  dispatch(request);
  assert.deepEqual(opened, ["https://example.org/"]);
  main.document.querySelector("iframe").remove();
  dispatch(request);
  assert.equal(opened.length, 1, "a removed docs frame cannot open links");
});

for (const origin of ["http://tauri.localhost", "tauri://localhost"]) {
  test(`desktop opens external links through the host from ${origin}`, () => {
    const dom = new JSDOM(`<a href="https://example.org/docs" target="_blank"><span>Docs</span></a>
      <a href="mailto:team@example.org">Mail</a>
      <a href="./docs/index.html" target="_blank">Internal</a>
      <a href="javascript:alert(1)">Unsafe</a>`, { url: `${origin}/index.html` });
    const opened = [];
    setupDesktopExternalLinks(dom.window.document, (url) => opened.push(url));
    const [external, mail, internal, unsafe] = dom.window.document.querySelectorAll("a");

    for (const [link, type, options, prevented] of [
      [external, "click", {}, true],
      [external, "auxclick", { button: 1 }, true],
      [external, "click", { ctrlKey: true }, true],
      [mail, "click", {}, true],
      [internal, "click", {}, false],
      [unsafe, "click", {}, false],
    ]) {
      const event = new dom.window.MouseEvent(type, { bubbles: true, cancelable: true, ...options });
      link.querySelector("span")?.dispatchEvent(event) ?? link.dispatchEvent(event);
      assert.equal(event.defaultPrevented, prevented);
    }
    assert.deepEqual(opened, [
      "https://example.org/docs",
      "https://example.org/docs",
      "https://example.org/docs",
      "mailto:team@example.org",
    ]);
    dom.window.close();
  });
}
