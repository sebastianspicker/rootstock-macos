/** Finds the chain a live query 02 row names, along relationships of the loaded snapshot. */
import { relationship } from "./folio-data";
import type { GraphEdge, GraphModel, ViewerNode } from "./types";

export interface Chain {
  ids: string[];
  edges: GraphEdge[];
}

/** The query prints a node's name, else its display name, else "?". */
function printedAs(node: ViewerNode | undefined, name: unknown): boolean {
  if (!node) return false;
  const printed = node.properties.name ?? node.properties.display_name;
  if (name === "?") return printed === undefined;
  return (printed ?? node.label) === name;
}

function follows(edge: GraphEdge, type: unknown): boolean {
  if (edge.properties?.allowed === false) return false;
  if (typeof type !== "string") return true;
  // The one query relationship whose exported kind is spelled differently.
  return relationship(edge, type === "HAS_TRANSITIVE_FDA" ? "TRANSITIVE_FDA" : type);
}

/** One step further; a single chain per end node keeps repeated names from multiplying. */
function extend(graph: GraphModel, chains: Chain[], name: unknown, type: unknown): Chain[] {
  const next = new Map<string, Chain>();
  for (const chain of chains)
    for (const { edge, target } of graph.outgoing.get(chain.ids.at(-1) ?? "") ?? [])
      if (follows(edge, type) && printedAs(graph.nodeById.get(target), name))
        next.set(target, { ids: [...chain.ids, target], edges: [...chain.edges, edge] });
  return [...next.values()];
}

export function returnedChain(graph: GraphModel, row: Record<string, unknown>): Chain | undefined {
  const { node_names: names, rel_types: types } = row;
  if (!Array.isArray(names) || names.length < 2) return undefined;
  let chains: Chain[] = graph.nodes
    .filter((node) => printedAs(node, names[0]))
    .map((node) => ({ ids: [node.id], edges: [] }));
  for (let step = 1; step < names.length; step++)
    chains = extend(graph, chains, names[step], Array.isArray(types) ? types[step - 1] : undefined);
  return chains[0];
}
