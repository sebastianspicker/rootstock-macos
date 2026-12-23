/** Narrows the nodes a result row could be about, using only what the row itself says. */
import type { GraphModel, ViewerNode } from "./types";

export const HOST_COLUMNS = ["hostname", "host", "source_host", "target_host"];

function onHost(
  graph: GraphModel,
  nodes: ViewerNode[],
  row: Record<string, unknown>,
): ViewerNode[] {
  const scans =
    typeof row.scan_id === "string"
      ? [row.scan_id]
      : graph.nodes
          .filter(
            (node) =>
              /^(rs_)?Computer$/.test(node.kind) &&
              HOST_COLUMNS.some((column) => row[column] === node.properties.hostname),
          )
          .map((node) => node.properties.scan_id);
  // A node of one Mac has that Mac's name itself and may come from an earlier scan.
  return nodes.filter(
    (node) =>
      scans.includes(node.properties.scan_id as string) ||
      HOST_COLUMNS.some(
        (column) => typeof row[column] === "string" && row[column] === node.properties.hostname,
      ),
  );
}

/** Whether the node has this column's value, as a property of that name or as its name. */
function carries(node: ViewerNode, column: string, value: unknown): boolean {
  if (typeof value === "object" || value === undefined) return false;
  return [node.properties[column], node.label, node.properties.name, node.properties.bundle_id]
    .filter((own) => own !== undefined)
    .includes(value as string);
}

/**
 * The single node left after narrowing by host or scan and then by each column. A column that
 * matches none of the remaining nodes is about something else and is ignored.
 */
export function narrowToOne(
  graph: GraphModel,
  nodes: ViewerNode[],
  row: Record<string, unknown>,
): ViewerNode | undefined {
  let found = nodes;
  const narrow = (next: ViewerNode[]): void => {
    if (found.length > 1 && next.length) found = next;
  };
  narrow(onHost(graph, found, row));
  for (const [column, value] of Object.entries(row))
    narrow(found.filter((node) => carries(node, column, value)));
  return found.length === 1 ? found[0] : undefined;
}
