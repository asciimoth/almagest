import type { LinkSnapshot, WorkspaceSnapshotUpdate } from "./pasta_model.js";
import { firstLinkTarget } from "./graph_link_picker.js";

export type LinkInsertion = { id: number; from: number; to: number };

/** Capture stable Pasta IDs, never LiteGraph IDs. Placeholders cannot be wired. */
export function linkInsertion(snapshot: WorkspaceSnapshotUpdate, id: number): LinkInsertion | null {
  const link = snapshot.links[String(id)];
  if (!link || link.placeholder) return null;
  const from = snapshot.ports[String(link.right_port)];
  const to = snapshot.ports[String(link.left_port)];
  if (!from || !to || from.direction !== "right" || to.direction !== "left"
    || from.node !== link.right_port_node || to.node !== link.left_port_node
    || !snapshot.nodes[String(from.node)] || !snapshot.nodes[String(to.node)]
    || snapshot.nodes[String(from.node)]!.placeholder || snapshot.nodes[String(to.node)]!.placeholder) return null;
  return { id, from: link.right_port, to: link.left_port };
}

export function sameInsertionLink(snapshot: WorkspaceSnapshotUpdate, insertion: LinkInsertion): boolean {
  const current = linkInsertion(snapshot, insertion.id);
  return current?.from === insertion.from && current.to === insertion.to;
}

interface InsertionAPI {
  snapshot(): Promise<WorkspaceSnapshotUpdate>;
  removeLink(id: number): Promise<unknown>;
  /** Must reject occupied ports, without replacing any other link. */
  addLink(from: number, to: number): Promise<number>;
  removeNode(id: number): Promise<unknown>;
  active(): boolean;
}

/** The shared engine API has no atomic insertion operation. Validate runtime
 * ports before removing the original. On failure, remove our new node (and its
 * links) and restore the original only if its ports still exist. Never replace
 * a concurrent edit, or send cleanup to a different connection/session.
 * Each API mutation remains a separate undo step.
 */
export async function insertCreatedNode(api: InsertionAPI, insertion: LinkInsertion, nodeID: number): Promise<void> {
  let removed = false;
  try {
    const created = await api.snapshot();
    if (!api.active()) return;
    const input = firstLinkTarget(created, insertion.from, nodeID);
    const output = firstLinkTarget(created, insertion.to, nodeID);
    if (!sameInsertionLink(created, insertion) || input === null || output === null) {
      throw new Error("The link or the new node ports changed. Insertion was canceled.");
    }
    await api.removeLink(insertion.id);
    removed = true;
    if (!api.active()) return;
    await api.addLink(insertion.from, input);
    if (!api.active()) return;
    await api.addLink(output, insertion.to);
  } catch (error) {
    if (!api.active()) return;
    await api.removeNode(nodeID);
    if (!api.active()) return;
    if (removed) {
      const current = await api.snapshot();
      if (!api.active()) return;
      const alreadyRestored = Object.values(current.links).some((link: LinkSnapshot) => (
        link.right_port === insertion.from && link.left_port === insertion.to
      ));
      if (!alreadyRestored && current.ports[String(insertion.from)] && current.ports[String(insertion.to)]) {
        await api.addLink(insertion.from, insertion.to);
      }
    }
    throw error;
  }
}
