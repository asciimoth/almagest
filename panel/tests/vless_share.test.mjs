import assert from "node:assert/strict";
import { test } from "node:test";
import { JSDOM } from "jsdom";
import { openVlessShare } from "../public/build/vless_share.js";

function mount(t) {
  const dom = new JSDOM();
  for (const key of ["document", "Option", "HTMLInputElement", "HTMLSelectElement"]) {
    const previous = globalThis[key];
    globalThis[key] = dom.window[key];
    t.after(() => { globalThis[key] = previous; });
  }
  dom.window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  dom.window.HTMLDialogElement.prototype.close = function () {
    this.open = false;
    this.dispatchEvent(new dom.window.Event("close"));
  };
  t.after(() => dom.window.close());
  return dom.window;
}

test("editing a preview requires another preview before import", async (t) => {
  const win = mount(t);
  const calls = [];
  openVlessShare(7, true, "", async (method, payload) => {
    calls.push({ method, payload });
    return "Endpoint: vpn.example";
  });
  const form = document.querySelector("form");
  const link = form.querySelector("input[type=password]");
  link.value = "first link";
  const submit = () => form.onsubmit(new win.Event("submit"));
  await submit();
  link.value = "second link";
  link.dispatchEvent(new win.Event("input", { bubbles: true }));
  await submit();
  await submit();
  assert.deepEqual(calls.map(({ method }) => method), ["vless_preview", "vless_preview", "vless_import"]);
  assert.equal(calls[2].payload.uri, "second link");
  assert.equal(document.querySelector("dialog"), null);
});

test("a changed forwarder must be previewed even without an input event", async (t) => {
  const win = mount(t);
  const calls = [];
  openVlessShare(7, true, "", async (method, payload) => {
    calls.push([method, payload.localEndpoint]);
    return "Preview";
  });
  const form = document.querySelector("form");
  const [link, local] = form.querySelectorAll("input");
  link.value = "link";
  const submit = () => form.onsubmit(new win.Event("submit"));
  await submit();
  local.value = "forwarder.example:443";
  await submit();
  await submit();
  assert.deepEqual(calls, [
    ["vless_preview", ""], ["vless_preview", "forwarder.example:443"], ["vless_import", "forwarder.example:443"],
  ]);
});

test("only explicit export reveals the link and closing removes it", async (t) => {
  const win = mount(t);
  const result = "vless://test-credential@vpn.example:443";
  let requests = 0;
  openVlessShare(9, false, "laptop", async (method, payload) => {
    assert.equal(method, "vless_export");
    assert.equal(payload.row, "laptop");
    requests++;
    return result;
  });
  assert.equal(requests, 0);
  const form = document.querySelector("form");
  await form.onsubmit(new win.Event("submit"));
  assert.equal(requests, 1);
  assert.equal(form.querySelector("pre").textContent, result);
  form.querySelector("button[type=button]").click();
  assert.equal(document.body.textContent.includes(result), false);
});

test("a failed request clears approval when the preview is no longer visible", async (t) => {
  const win = mount(t);
  const calls = [];
  openVlessShare(7, true, "", async (method) => {
    calls.push(method);
    if (method === "vless_import") throw new Error("Save failed");
    return "Preview";
  });
  const form = document.querySelector("form");
  form.querySelector("input[type=password]").value = "link";
  const submit = () => form.onsubmit(new win.Event("submit"));
  await submit();
  await submit();
  assert.equal(form.querySelector("pre").textContent, "Save failed");
  await submit();
  assert.deepEqual(calls, ["vless_preview", "vless_import", "vless_preview"]);
});

test("REALITY server export sends the selected name and an explicit empty short ID", async (t) => {
  const win = mount(t);
  let selection;
  openVlessShare(9, false, "phone", async (_, payload) => { selection = payload; return "link"; });
  const form = document.querySelector("form");
  const security = form.querySelector("select");
  security.value = "reality";
  security.dispatchEvent(new win.Event("change"));
  const field = [...form.querySelectorAll("label")].find(label => label.textContent === "REALITY server name");
  assert.equal(field.hidden, false);
  field.querySelector("input").value = "two.test";
  await form.onsubmit(new win.Event("submit"));
  assert.equal(selection.serverName, "two.test");
  assert.equal(selection.security, "reality");
  assert.equal(Object.hasOwn(selection, "shortId"), false);
  const id = [...form.querySelectorAll("label")].find(label => label.textContent.startsWith("REALITY short ID")).querySelector("input");
  id.value = '""';
  await form.onsubmit(new win.Event("submit"));
  assert.equal(selection.shortId, "");
  id.value = "ab";
  await form.onsubmit(new win.Event("submit"));
  assert.equal(selection.shortId, "ab");
  security.value = "";
  security.dispatchEvent(new win.Event("change"));
  await form.onsubmit(new win.Event("submit"));
  assert.equal(field.hidden, true);
  assert.equal(Object.hasOwn(selection, "shortId"), false);
  assert.equal(Object.hasOwn(selection, "serverName"), false);
});
