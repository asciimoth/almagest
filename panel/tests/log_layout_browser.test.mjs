import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { access, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { promisify } from "node:util";
import { test } from "node:test";

const execute = promisify(execFile);

// Check text geometry with real fonts; DOM emulators do not measure grid tracks.
test("log timestamps and worker ages fit across fonts and viewport sizes", { timeout: 40_000 }, async (t) => {
  const candidates = process.env.CHROMIUM_PATH ? [process.env.CHROMIUM_PATH] :
    (process.env.PATH ?? "").split(delimiter).flatMap((directory) =>
      ["chromium", "chromium-browser", "google-chrome"].map((name) => join(directory, name)));
  let chromium;
  for (const candidate of candidates) {
    try { await access(candidate); chromium = candidate; break; } catch { /* Try next executable. */ }
  }
  if (!chromium) return t.skip("Chromium is not installed");
  const profile = await mkdtemp(join(tmpdir(), "almagest-log-layout-"));
  const css = await readFile(new URL("../style.css", import.meta.url), "utf8");
  const page = `<!doctype html><style>${css}</style>
    <div class="logs-scroll"><ul id="logs-list"><li class="log-info">
      <strong>INFO</strong><i></i><time>11/15 17:40:27</time><i></i><b>daemon</b><i></i><span>Log message</span>
    </li></ul></div>
    <ul class="ps-worker-list"><li class="ps-worker ps-worker-failed ps-worker-sandbox">
      <strong>worker 123</strong><i></i><span>worker name</span><i></i><time>age 12345h59m59s</time><i></i><b>Worker error</b>
    </li></ul><pre id="result">pending</pre>
    <script>
    try {
      for (const family of ['monospace', 'Arial', 'serif']) {
        for (const size of [16, 20, 24]) {
          document.body.style.fontFamily = family;
          document.body.style.fontSize = size + 'px';
          for (const timer of document.querySelectorAll('time')) {
            const range = document.createRange();
            range.selectNodeContents(timer);
            const text = range.getBoundingClientRect();
            const box = timer.getBoundingClientRect();
            if (text.right > box.right + 1) throw new Error(timer.textContent + ' exceeds its column: ' + family + ' ' + size);
            if (text.right > timer.closest('li').getBoundingClientRect().right) throw new Error('time exceeds row');
          }
        }
      }
      for (const name of ['--peach', '--overlay1']) {
        if (!getComputedStyle(document.documentElement).getPropertyValue(name).trim()) throw new Error('missing color: ' + name);
      }
      document.querySelector('#result').textContent = 'PASS';
    } catch (error) { document.querySelector('#result').textContent = error.message; }
    </script>`;
  const server = createServer((_request, response) => {
    response.setHeader("Content-Type", "text/html; charset=utf-8");
    response.end(page);
  });
  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    for (const width of [1440, 800, 400]) {
      const { stdout } = await execute(chromium, [
        "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--password-store=basic",
        `--user-data-dir=${profile}`, `--window-size=${width},900`, "--dump-dom",
        `http://127.0.0.1:${server.address().port}/`,
      ], { timeout: 10_000, maxBuffer: 1024 * 1024 });
      assert.equal(stdout.match(/<pre id="result">(.*?)<\/pre>/)?.[1], "PASS", `viewport ${width}`);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(profile, { recursive: true, force: true });
  }
});
