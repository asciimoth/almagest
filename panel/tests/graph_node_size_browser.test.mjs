import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { access, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { promisify } from "node:util";
import { test } from "node:test";

const execute = promisify(execFile);

// Exercise the actual canvas renderer. Character-count stubs cannot establish
// that title glyphs fit with fonts installed on the host.
test("real canvas titles and preview bounds include long names", { timeout: 40_000 }, async (t) => {
  const candidates = process.env.CHROMIUM_PATH ? [process.env.CHROMIUM_PATH] :
    (process.env.PATH ?? "").split(delimiter).flatMap((directory) =>
      ["chromium", "chromium-browser", "google-chrome"].map((name) => join(directory, name)));
  let chromium;
  for (const candidate of candidates) {
    try { await access(candidate); chromium = candidate; break; } catch { /* Try next executable. */ }
  }
  if (!chromium) return t.skip("Chromium is not installed");
  const profile = await mkdtemp(join(tmpdir(), "almagest-node-size-"));
  const page = `<!doctype html><main></main><pre id="result">pending</pre>
    <script src="/litegraph.js"></script><script type="module">
    import { computeGraphNodeSize } from '/graph_node_size.js';
    import { drawGraphNodeLabel } from '/graph_node_label.js';
    import { renderGraphPreviewCanvas } from '/graph_preview.js';
    try {
      const check = (condition, message) => { if (!condition) throw new Error(message); };
      const element = document.createElement('canvas');
      const graph = new LGraph();
      const canvas = new LGraphCanvas(element, graph, {skip_render:true, skip_events:true});
      const node = new LGraphNode('Title');
      node.pos = [100, 100];
      graph.add(node);
      let titles = 0;
      let labels = 0;
      node.onDrawForeground = function(ctx) {
        drawGraphNodeLabel(ctx, node, 'Long label 界 🌐 '.repeat(100));
      };
      const fillText = canvas.ctx.fillText;
      canvas.ctx.fillText = function(text, x, y, ...args) {
        if (text === node.title) {
          const metrics = this.measureText(text);
          check(x + Math.max(metrics.width, metrics.actualBoundingBoxRight) <= node.size[0] - 9,
            'drawn title exceeds node border: ' + text);
          titles++;
        }
        if (y === node.size[1] - 7) {
          check(args.length === 0, 'label text is compressed');
          check(text.endsWith('...'), 'label lacks ellipsis');
          check(this.measureText(text).width <= node.size[0] - 18, 'label exceeds node width');
          labels++;
        }
        return fillText.call(this, text, x, y, ...args);
      };
      for (const font of ['14px Arial', '20px serif', '16px monospace']) {
        canvas.title_text_font = font;
        for (const title of ['W'.repeat(80), 'i'.repeat(100), '界'.repeat(60), 'Широкое имя узла', '🌐'.repeat(30)]) {
          node.title = title;
          node.size = computeGraphNodeSize(node, canvas, LiteGraph.NODE_TITLE_HEIGHT);
          const size = [...node.size];
          for (const scale of [0.5, 1, 2]) {
            canvas.ds.scale = scale;
            check(JSON.stringify(computeGraphNodeSize(node, canvas, LiteGraph.NODE_TITLE_HEIGHT)) === JSON.stringify(size),
              'zoom changes graph size');
            canvas.drawNode(node, canvas.ctx);
          }
        }
      }
      check(titles === 45, 'actual title renderer did not run');
      check(labels === 45, 'actual label renderer did not run');
      canvas.setGraph(null, true);
      let previewNodes = 0;
      const draw = LGraphCanvas.prototype.draw;
      LGraphCanvas.prototype.draw = function(...args) {
        for (const node of this.graph._nodes) {
          this.ctx.font = this.title_text_font;
          check(node.size[0] >= 30 + this.ctx.measureText(node.title).width + 9, 'preview title exceeds border');
          const right = (node.pos[0] + node.size[0] + this.ds.offset[0]) * this.ds.scale;
          check(right <= this.canvas.width, 'preview fitting omits title width');
          previewNodes++;
        }
        return draw.apply(this, args);
      };
      await renderGraphPreviewCanvas(document.querySelector('main'), JSON.stringify({
        ['W'.repeat(100)]: {Class:'test/Node', Label:'A label'}
      }), async () => null, {width:640, height:320});
      check(previewNodes === 1, 'preview was not drawn');
      document.querySelector('#result').textContent = 'PASS: 45 titles and fitted preview';
    } catch (error) {
      document.querySelector('#result').textContent = 'FAIL: ' + error.stack;
    }
    </script>`;
  const server = createServer(async (request, response) => {
    try {
      const path = new URL(request.url, "http://localhost").pathname;
      if (path === "/") {
        response.setHeader("Content-Type", "text/html; charset=utf-8");
        response.end(page);
      } else {
        const file = path === "/litegraph.js" ? "../vendor/litegraph/litegraph.js" :
          /^\/[a-z_]+\.js$/.test(path) ? `../public/build${path}` : null;
        if (!file) { response.writeHead(404).end(); return; }
        response.setHeader("Content-Type", "text/javascript; charset=utf-8");
        response.end(await readFile(new URL(file, import.meta.url)));
      }
    } catch { response.writeHead(404).end(); }
  });
  try {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { stdout } = await execute(chromium, [
      "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--password-store=basic",
      `--user-data-dir=${profile}`, "--dump-dom", "--virtual-time-budget=5000",
      `http://127.0.0.1:${server.address().port}/`,
    ], { timeout: 30_000, maxBuffer: 1024 * 1024 });
    assert.match(stdout, /<pre id="result">PASS: 45 titles and fitted preview<\/pre>/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await rm(profile, { recursive: true, force: true });
  }
});
