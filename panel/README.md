# Admin panel

The panel is a TypeScript application that uses browser APIs without a UI
framework. `src/app.ts` owns navigation and API coordination. The smaller model
files own data transforms and DOM builders. `npm run build` writes compiled
modules to `public/build` and publishes the complete panel to the daemon static
directory. The publication step minifies HTML, CSS, and JavaScript. It also
excludes TypeScript declaration files because the daemon does not use them. The
embedded tree contains only gzip-compressed assets; the daemon serves them with
their original URLs and content types.

The same build publishes an uncompressed desktop tree to `app/frontend` for
Tauri. Its `desktop` mode uses fixed Tauri commands to pass admin API JSON and
fixed diagnostic events. Native code owns the endpoint and retries. The desktop
uses Tauri's brownfield IPC pattern because the isolation pattern makes all IPC
depend on a hidden iframe that has failed intermittently in Windows WebView2. Do
not restore that dependency. Tauri capabilities permit only the fixed commands,
Rust validates each admin request, and the response Content Security Policy
permits only Tauri IPC and same-origin documentation. Do not add a CSP meta
element to the desktop output because it will intersect with the response policy
and block the documentation frame. Do not add a general native API or a network
transport for the desktop panel.

Use `src/notification_center.ts` for transient action feedback. Do not add
tab-specific copied, saved, or deleted message renderers.

## Data trust boundary

Treat all daemon, node, plugin, config, storage, and clipboard data as
untrusted. This rule applies even when the daemon listens only on localhost.

- Parse JSON as `unknown`.
- Validate WebSocket envelopes and known event payloads before use.
- Validate nested engine snapshots before graph data reaches LiteGraph. Use the
  decoders in `src/pasta_model.ts` for direct snapshots and notifications.
- Use `textContent`, `createTextNode`, form properties, and DOM construction for
  untrusted text. Do not use HTML parser APIs.
- Escape text before you pass it to LiteGraph menu APIs. LiteGraph parses some
  menu labels as HTML.
- Allow only `http:`, `https:`, and `mailto:` destinations for regular links in
  rendered documentation. Internal documentation links use `@docs/<page-id>`
  destinations and are resolved by the renderer for its current panel or
  documentation context. Panel links use `@panel/<tab>` destinations and open
  that tab in the current admin panel, desktop app, or web demo. Node-port
  references use `@port/<left|right>/<port-name>` and render as bold text. Their
  hover state can highlight the matching port in a node preview.
- Validate API-provided CSS with `safeCSSColor` before assignment.
- Use blob URLs for generated downloads. Sanitize API-provided file-name parts.
- Keep the Content Security Policy in `index.html` restrictive.
- Keep `LiteGraph.allow_scripts` set to `false`. LiteGraph contains optional
  script-node code that the panel does not use. The Content Security Policy must
  also continue to omit `unsafe-eval`.
- Vendor the LiteGraph core build. The full build registers optional built-in
  nodes with `Function()` during startup and is not compatible with the panel's
  Content Security Policy.

The source-level XSS contract test scans every TypeScript source file. New
source files are included automatically. Add a DOM test when a new renderer
accepts untrusted text or URLs.

## Types

The compiler uses strict mode, exact optional properties, unchecked-index
checks, unreachable-code checks, and unused-label checks. Keep transport data as
`unknown` until a runtime decoder validates it. Put reusable decoders in
`src/event_model.ts` or the related domain model. Types alone do not validate
WebSocket data.

The LiteGraph browser global is the main exception. Its vendored declarations do
not include all private fields that the panel must patch. Keep uses of this
boundary local to graph integration code. Decode daemon data before it enters
this boundary. Do not let `any` values enter storage, API, or DOM model code.

## Graph controls

Graph mouse controls are the same in the daemon web panel, webdemo, and desktop
app. Drag with the left button from empty space to select nodes in a box. The
new area replaces the previous selection, even if the area is empty. Hold Shift
on release to add to the selection. Existing Ctrl selection remains available.

Drag with the right or middle button, or hold Space and drag, to pan. A right
click opens the picker or link menu on release. Movement of more than four
screen pixels starts a right-button pan and prevents the menu from opening.
Press outside the picker to close it; the same press can start a canvas
selection or pan. A left drag from a node, port, group, or link center keeps its
existing action. Touch and pen input keep their existing controls, including
touch pan and pinch zoom. Plain drag selection is disabled when graph
interaction is disabled, read-only, or in live mode.

## Tests

Run the panel checks with:

```sh
npm test
```

The command vendors browser dependencies, compiles with TypeScript, publishes
static files, and runs the Node test suite. The tests include runtime decoder
tests, hostile-text DOM tests, source scans for dangerous DOM and script sinks,
and Content Security Policy checks. From the repository root, use the required
whole-project checks:

```sh
just lint
just test-check
```

Do not edit `public/build` or `bin/almagestd/static` by hand. They are generated
by the build.

## Render a graph image

The graph image development tool uses the same parser, node metadata, drawing,
and centering logic as documentation graph previews. It starts a temporary
loopback server and an ephemeral headless Chromium process. It does not run any
graph nodes.

From `panel/`, render a graph file to the default `640x320` PNG:

```sh
npm run graph:image -- --output graph.png ../example.hjson
```

From the repository root, use the equivalent `just` command. Input and output
paths are relative to the repository root:

```sh
just render-graph-image --output graph.png example.hjson
```

The input can also come from stdin or `--graph-json`. Use `--size 1200x630` to
set the image size. Use `--zoom` to replace automatic zoom. `--padding` sets all
four padding values. The `--padding-top`, `--padding-right`, `--padding-bottom`,
and `--padding-left` options override individual values. Use `--node-classes` to
select another static node class cache. Use `--chromium`, `CHROMIUM_PATH`,
`CHROME_PATH`, or `CHROME_BIN` when Chromium is not on `PATH`.

The tool only needs the normal panel build inputs and a Chromium-compatible
executable. Thus, a web demo artifact job can run it after `npm ci`, without a
daemon or display server.
