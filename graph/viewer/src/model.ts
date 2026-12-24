/** Builds deterministic graph indexes and computes filtering, focus, and directed attack-path state. */

import type {
  GraphEdge,
  GraphModel,
  IncomingEdge,
  EdgeMeta,
  KindMeta,
  GraphPayload,
  NodeId,
  PathResult,
  OutgoingEdge,
  ParallelSlot,
  ViewerNode,
  ViewerState,
} from "./types";
import { linkKey } from "./filtering";
export { computeVisibility, linkKey } from "./filtering";

const SEVERITIES = ["critical", "high", "medium", "low", "informational"];

/** The recorded level, or "" for a node without one: a missing score is not a low one. */
export function nodeSeverity(node: ViewerNode): string {
  const value = node.properties.risk_level ?? node.properties.severity;
  const level = typeof value === "string" ? value.toLowerCase() : "";
  return SEVERITIES.includes(level) ? level : "";
}

/** Splits a PascalCase kind into words and keeps acronyms whole: HasTCCGrant → Has TCC Grant. */
export function displayKind(kind: string): string {
  return kind
    .replace(/^rs_/, "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .trim();
}

function numericProperty(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function searchableNodeText(node: ViewerNode): string {
  const values = [
    node.id,
    node.kind,
    node.label,
    node.properties.bundle_id,
    node.properties.name,
    node.properties.service,
    node.properties.path,
    node.properties.source,
    node.properties.finding_id,
    node.properties.severity,
    node.properties.category,
  ];
  return values
    .filter((value): value is string => typeof value === "string")
    .join("\n")
    .toLowerCase();
}

export function deterministicClusterOffset(id: NodeId): number {
  let hash = 2166136261;
  for (const character of id) {
    hash ^= character.charCodeAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return ((hash >>> 0) % 101) - 50;
}

function normalizeNode(node: GraphPayload["graph"]["nodes"][number], index: number): ViewerNode {
  const columns = Math.max(1, Math.ceil(Math.sqrt(1 + index)));
  return {
    ...node,
    x: numericProperty(node.x) ?? 120 + (index % columns) * 90,
    y: numericProperty(node.y) ?? 120 + Math.floor(index / columns) * 90,
    properties: { ...(node.properties ?? {}) },
  };
}

function normalizeEdges(payload: GraphPayload): GraphEdge[] {
  return payload.graph.edges.map((edge) => ({
    ...edge,
    properties: { ...(edge.properties ?? {}) },
  }));
}

function buildNodeIndexes(
  nodes: ViewerNode[],
): Pick<GraphModel, "nodeById" | "searchTextById" | "kindMeta"> {
  const nodeById = new Map<NodeId, ViewerNode>(nodes.map((node) => [node.id, node]));
  const searchTextById = new Map<NodeId, string>();
  const kindMeta = new Map<string, KindMeta>();
  for (const node of nodes) {
    searchTextById.set(node.id, searchableNodeText(node));
    updateKindMeta(kindMeta, node);
  }
  return { nodeById, searchTextById, kindMeta };
}

function updateKindMeta(kindMeta: Map<string, KindMeta>, node: ViewerNode): void {
  const existing = kindMeta.get(node.kind);
  if (existing) existing.count += 1;
  else kindMeta.set(node.kind, { count: 1, label: displayKind(node.kind) });
}

function buildEdgeIndexes(
  links: GraphEdge[],
): Pick<GraphModel, "degreeById" | "edgeMeta" | "outgoing" | "incoming" | "parallel"> {
  const degreeById = new Map<NodeId, number>();
  const edgeMeta = new Map<string, EdgeMeta>();
  const outgoing = new Map<NodeId, OutgoingEdge[]>();
  const incoming = new Map<NodeId, IncomingEdge[]>();
  links.forEach((edge, linkIndex) => {
    updateDegree(degreeById, edge);
    updateEdgeMeta(edgeMeta, edge);
    appendDirectedEdge(outgoing, edge.source, { target: edge.target, edge, linkIndex });
    appendDirectedEdge(incoming, edge.target, { source: edge.source, edge, linkIndex });
  });
  return { degreeById, edgeMeta, outgoing, incoming, parallel: parallelSlots(links) };
}

/** Groups links by unordered endpoint pair so reverse and repeated relationships get distinct slots. */
function parallelSlots(links: GraphEdge[]): ParallelSlot[] {
  const groups = new Map<string, number[]>();
  links.forEach((edge, linkIndex) => {
    const key = [edge.source, edge.target].sort().join("\u0000");
    const members = groups.get(key) ?? [];
    members.push(linkIndex);
    groups.set(key, members);
  });
  const slots: ParallelSlot[] = links.map(() => ({ index: 0, count: 1 }));
  for (const members of groups.values())
    members.forEach((linkIndex, index) => {
      slots[linkIndex] = { index, count: members.length };
    });
  return slots;
}

function updateDegree(degreeById: Map<NodeId, number>, edge: GraphEdge): void {
  degreeById.set(edge.source, (degreeById.get(edge.source) ?? 0) + 1);
  degreeById.set(edge.target, (degreeById.get(edge.target) ?? 0) + 1);
}

function updateEdgeMeta(edgeMeta: Map<string, EdgeMeta>, edge: GraphEdge): void {
  const traversable = edge.properties?._traversable !== false;
  const existing = edgeMeta.get(edge.kind);
  if (existing) {
    existing.count += 1;
    existing.traversable ||= traversable;
    return;
  }
  edgeMeta.set(edge.kind, { count: 1, label: displayKind(edge.kind), traversable });
}

function appendDirectedEdge<T>(index: Map<NodeId, T[]>, nodeId: NodeId, entry: T): void {
  const edges = index.get(nodeId) ?? [];
  edges.push(entry);
  index.set(nodeId, edges);
}

/** Normalizes payload data and builds the indexes shared by rendering, filters, and traversal. */
function buildGraphModel(payload: GraphPayload): GraphModel {
  const nodes = payload.graph.nodes.map(normalizeNode);
  const edges = normalizeEdges(payload);
  const nodeIndexes = buildNodeIndexes(nodes);
  const links = edges.filter(
    (edge) => nodeIndexes.nodeById.has(edge.source) && nodeIndexes.nodeById.has(edge.target),
  );
  const edgeIndexes = buildEdgeIndexes(links);

  return {
    payload: {
      metadata: { ...(payload.metadata ?? {}) },
      graph: { nodes, edges },
    },
    nodes,
    edges,
    links,
    ...nodeIndexes,
    ...edgeIndexes,
  };
}

export function createViewerState(
  payload: GraphPayload,
  live: boolean,
  apiBaseUrl: string,
): ViewerState {
  const graph = buildGraphModel(payload);
  return {
    workspace: "overview",
    graph,
    filters: {
      activeNodeKinds: new Set(graph.kindMeta.keys()),
      activeEdgeKinds: new Set(graph.edgeMeta.keys()),
      searchTerm: "",
      attackPathsOnly: false,
      vulnerabilitiesOnly: false,
    },
    selection: {
      selectedId: null,
      hoveredId: null,
      pinnedId: null,
      focusedId: null,
      path: { active: false, sourceId: null, targetId: null, result: null },
      clustered: false,
      showLabels: true,
    },
    viewport: {
      transform: { x: 0, y: 0, k: 1 },
      width: 1,
      height: 1,
      devicePixelRatio: 1,
    },
    pointer: {
      draggedId: null,
      dragOffset: { x: 0, y: 0 },
      panning: false,
      panStart: { x: 0, y: 0 },
      mouseDown: { x: 0, y: 0 },
      didDrag: false,
      suppressClick: false,
    },
    render: {
      dirty: true,
      frameRequested: false,
      visibleNodeIds: new Set(),
      visibleLinkIndexes: new Set(),
    },
    live: { enabled: live, apiBaseUrl, refreshGeneration: 0 },
  };
}

export function replaceGraphModel(state: ViewerState, payload: GraphPayload): void {
  state.graph = buildGraphModel(payload);
  resetFilters(state);
  resetSelection(state);
  state.pointer.draggedId = null;
  state.pointer.panning = false;
  state.pointer.didDrag = false;
}

export function resetFilters(state: ViewerState): void {
  state.filters.activeNodeKinds = new Set(state.graph.kindMeta.keys());
  state.filters.activeEdgeKinds = new Set(state.graph.edgeMeta.keys());
  state.filters.searchTerm = "";
  state.filters.attackPathsOnly = false;
  state.filters.vulnerabilitiesOnly = false;
}

function resetSelection(state: ViewerState): void {
  state.selection.selectedId = null;
  state.selection.hoveredId = null;
  state.selection.pinnedId = null;
  state.selection.focusedId = null;
  state.selection.path = { active: false, sourceId: null, targetId: null, result: null };
  state.selection.clustered = false;
}

/** World radius; a zoomed-out view enlarges nodes a little so their shape and code stay readable. */
export function nodeRadius(model: GraphModel, nodeId: NodeId, zoom = 1): number {
  const radius = Math.min(12 + Math.sqrt(model.degreeById.get(nodeId) ?? 0) * 2.5, 20);
  return radius * Math.max(1, Math.min(2.6, 0.8 / zoom));
}

/** Finds the shortest directed path using edges unless they explicitly opt out of traversal. */
export function shortestPath(
  model: GraphModel,
  sourceId: NodeId,
  targetId: NodeId,
): PathResult | null {
  if (!model.nodeById.has(sourceId) || !model.nodeById.has(targetId)) return null;
  if (sourceId === targetId) {
    return { nodeIds: new Set([sourceId]), linkKeys: new Set(), orderedNodeIds: [sourceId] };
  }
  const previous = breadthFirstPrevious(model, sourceId, targetId);
  return previous ? reconstructPath(previous, sourceId, targetId) : null;
}

type PreviousStep = { nodeId: NodeId; edge: GraphEdge };

/** Performs FIFO directed traversal and records the first predecessor for deterministic path reconstruction. */
function breadthFirstPrevious(
  model: GraphModel,
  sourceId: NodeId,
  targetId: NodeId,
): Map<NodeId, PreviousStep> | null {
  const queue: NodeId[] = [sourceId];
  const previous = new Map<NodeId, PreviousStep>();
  const visited = new Set<NodeId>([sourceId]);
  for (let index = 0; index < queue.length; index += 1) {
    const current = queue[index];
    if (!current) continue;
    if (visitCandidates(model, current, targetId, visited, previous, queue)) return previous;
  }
  return null;
}

function visitCandidates(
  model: GraphModel,
  current: NodeId,
  targetId: NodeId,
  visited: Set<NodeId>,
  previous: Map<NodeId, PreviousStep>,
  queue: NodeId[],
): boolean {
  for (const candidate of model.outgoing.get(current) ?? []) {
    if (!canVisit(candidate.target, candidate.edge, visited)) continue;
    visited.add(candidate.target);
    previous.set(candidate.target, { nodeId: current, edge: candidate.edge });
    if (candidate.target === targetId) return true;
    queue.push(candidate.target);
  }
  return false;
}

function canVisit(targetId: NodeId, edge: GraphEdge, visited: Set<NodeId>): boolean {
  return edge.properties?._traversable !== false && !visited.has(targetId);
}

function reconstructPath(
  previous: Map<NodeId, PreviousStep>,
  sourceId: NodeId,
  targetId: NodeId,
): PathResult | null {
  const orderedNodeIds: NodeId[] = [targetId];
  const linkKeys = new Set<string>();
  for (let cursor = targetId; cursor !== sourceId; ) {
    const step = previous.get(cursor);
    if (!step) return null;
    linkKeys.add(linkKey(step.edge));
    cursor = step.nodeId;
    orderedNodeIds.push(cursor);
  }
  orderedNodeIds.reverse();
  return { nodeIds: new Set(orderedNodeIds), linkKeys, orderedNodeIds };
}
