import type { PortSnapshot, WorkspaceSnapshotUpdate } from "./pasta_model.js";
import { linkDropPosition, portsCanLink } from "./graph_link_picker.js";
import type { LinkDropCanvas } from "./graph_link_picker.js";

/** Graph direction (right to left), not the direction of resource publication.
 * Only adapters that work with their default config belong here. Do not infer
 * adapters from arbitrary classes or search for chains through this table.
 * TODO: Obtain adapter rules from the daemon API when it supports them.
 */
export const LINK_ADAPTERS = [
  { from: "almagest/network", to: "almagest/tun", className: "almagest/VTun", input: "Network", output: "Tun" },
  { from: "almagest/tun", to: "almagest/network", className: "almagest/Spoofer", input: "Tun", output: "Network" },
  { from: "almagest/tun", to: "almagest/dns", className: "almagest/Tun2Dns", input: "Tun", output: "DNS" },
  { from: "almagest/dns", to: "almagest/network", className: "almagest/Dns2Network", input: "DNS", output: "Network" },
] as const;

type Adapter = typeof LINK_ADAPTERS[number];
export type AdapterConnection = { from: number; to: number; adapter: Adapter };

function endpoint(snapshot: WorkspaceSnapshotUpdate, id: number): PortSnapshot | undefined {
  const port = snapshot.ports[String(id)];
  const node = port && snapshot.nodes[String(port.node)];
  if (!port || !node || node.placeholder) return undefined;
  return (port.direction === "left" ? node.left_ports : node.right_ports).includes(id) ? port : undefined;
}

/** Direct links always win. Ambiguous and wildcard ports do not select an
 * adapter. Check the live class list, since each host can expose different
 * classes. The static documentation catalog is not a capability list.
 */
export function adapterConnection(
  snapshot: WorkspaceSnapshotUpdate, a: number, b: number, pendingClasses: string[] = [],
): AdapterConnection | null {
  const first = endpoint(snapshot, a);
  const second = endpoint(snapshot, b);
  if (!first || !second || first.node === second.node || first.direction === second.direction
    || portsCanLink(first, second)) return null;
  const from = first.direction === "right" ? a : b;
  const to = from === a ? b : a;
  const source = snapshot.ports[String(from)]!;
  const target = snapshot.ports[String(to)]!;
  const types = (port: PortSnapshot): string[] => port.types.filter((type) => type !== "pasta/loop");
  const sourceTypes = types(source);
  const targetTypes = types(target);
  if (sourceTypes.length !== 1 || targetTypes.length !== 1) return null;
  const adapter = LINK_ADAPTERS.find((rule) => rule.from === sourceTypes[0] && rule.to === targetTypes[0]);
  if (!adapter) return null;
  const cls = snapshot.classes.find((item) => item.class === adapter.className);
  if (!cls || (cls.unique && (pendingClasses.includes(cls.class)
    || Object.values(snapshot.nodes).some((node) => node.class === cls.class)))) return null;
  if (!cls.initial_ports.some((port) => port.direction === "left" && port.name === adapter.input
    && portsCanLink(source, { direction: "left", types: port.types }))
    || !cls.initial_ports.some((port) => port.direction === "right" && port.name === adapter.output
      && portsCanLink({ direction: "right", types: port.types }, target))) return null;
  return { from, to, adapter };
}

interface DropNode {
  inputs?: Array<{ pastaPortId?: number }>;
  outputs?: Array<{ pastaPortId?: number }>;
  getConnectionPos(input: boolean, slot: number): ArrayLike<number>;
}

interface AdapterDropCanvas extends LinkDropCanvas {
  connecting_pos?: ArrayLike<number> | null;
  isOverNodeInput(node: DropNode, x: number, y: number): number;
  isOverNodeOutput(node: DropNode, x: number, y: number): number;
}

/** Capture only an explicit opposite-side port hit before LiteGraph rejects
 * the mismatched types. Node bodies and empty canvas retain their normal UI.
 * Expanded multi-link slots carry the same stable Pasta port ID.
 */
export function droppedLinkAdapter(
  canvas: AdapterDropCanvas, event: MouseEvent,
  snapshot: WorkspaceSnapshotUpdate, pendingClasses: string[],
): { connection: AdapterConnection; position: [number, number] } | null {
  const position = linkDropPosition(canvas, event);
  if (!position) return null;
  const node = canvas.graph!.getNodeOnPos(position[0]!, position[1]!, canvas.visible_nodes, 5) as DropNode | null;
  if (!node) return null;
  // Use the same hit area as LiteGraph's release handler, including the port
  // label. getSlotInPosition has a smaller hit area and misses valid drops.
  const input = Boolean(canvas.connecting_output);
  const slot = input ? canvas.isOverNodeInput(node, position[0]!, position[1]!)
    : canvas.isOverNodeOutput(node, position[0]!, position[1]!);
  const source = (canvas.connecting_output || canvas.connecting_input)?.pastaPortId;
  const target = (input ? node.inputs : node.outputs)?.[slot]?.pastaPortId;
  if (source === undefined || target === undefined || !canvas.connecting_pos) return null;
  const connection = adapterConnection(snapshot, source, target, pendingClasses);
  if (!connection) return null;
  const targetPosition = node.getConnectionPos(input, slot);
  return { connection, position: [
    (canvas.connecting_pos[0]! + targetPosition[0]!) / 2,
    (canvas.connecting_pos[1]! + targetPosition[1]!) / 2,
  ] };
}

interface AdapterAPI {
  snapshot(): Promise<WorkspaceSnapshotUpdate>;
  addNode(className: string): Promise<number>;
  setPosition(id: number): Promise<unknown>;
  /** Must reject occupied ports without replacing existing links. */
  addLink(from: number, to: number): Promise<unknown>;
  removeNode(id: number): Promise<unknown>;
  /** False after disconnect or a change of backend session. */
  active(): boolean;
  canEdit(): boolean;
}

/** The shared API has no transaction for node creation plus two links. Read
 * runtime ports after creation: notification order differs in WebSocket, Wasm,
 * and Tauri. On failure remove only our node and its links. Never send cleanup
 * to a new session, where the same ID could belong to a different node.
 * Each API mutation remains a separate undo step. A lost session can leave a
 * partial adapter; the next snapshot makes it visible for manual removal.
 */
export async function createLinkAdapter(api: AdapterAPI, connection: AdapterConnection): Promise<void> {
  let id: number | undefined;
  const checkEditable = (): void => {
    if (!api.canEdit()) throw new Error("The graph is no longer editable. Adapter creation was canceled.");
  };
  try {
    if (!api.active()) return;
    checkEditable();
    const before = await api.snapshot();
    if (!api.active()) return;
    checkEditable();
    if (adapterConnection(before, connection.from, connection.to)?.adapter.className !== connection.adapter.className) {
      throw new Error("The ports or adapter class changed. Adapter creation was canceled.");
    }
    id = await api.addNode(connection.adapter.className);
    if (!api.active()) return;
    checkEditable();
    await api.setPosition(id);
    if (!api.active()) return;
    checkEditable();
    const created = await api.snapshot();
    if (!api.active()) return;
    checkEditable();
    const node = created.nodes[String(id)];
    const findPort = (ids: number[], direction: "left" | "right", name: string, peerID: number): number | undefined => ids.find((portID) => {
      const port = endpoint(created, portID);
      const peer = endpoint(created, peerID);
      return port && port.node === id && port.direction === direction && port.name === name && peer && portsCanLink(port, peer);
    });
    const input = node && findPort(node.left_ports, "left", connection.adapter.input, connection.from);
    const output = node && findPort(node.right_ports, "right", connection.adapter.output, connection.to);
    if (!node || node.placeholder || node.class !== connection.adapter.className || input === undefined || output === undefined) {
      throw new Error("The ports changed. Adapter creation was canceled.");
    }
    await api.addLink(connection.from, input);
    if (!api.active()) return;
    checkEditable();
    await api.addLink(output, connection.to);
  } catch (error) {
    if (!api.active()) return;
    if (id !== undefined) {
      try {
        await api.removeNode(id);
      } catch (cleanupError) {
        throw new AggregateError([error, cleanupError], `Adapter creation failed: ${String(error)}. Could not remove adapter ${id}: ${String(cleanupError)}`);
      }
    }
    throw error;
  }
}
