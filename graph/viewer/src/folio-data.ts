/** Assessment flow selectors operate on the loaded snapshot without inventing collection facts. */
import type { GraphModel, ViewerNode, GraphEdge, QueryResult } from "./types";
import { propertyValue } from "./runtime";
import { shortestPath } from "./model";
import { narrowToOne } from "./row-match";
import { hostAnswer } from "./folio-host-answers";
import { hostSummaryMarkdown, markdownText } from "./folio-host-summary";

/** Ids match the packaged query files: live mode runs the query, offline mode a snapshot selector. */
export const questions = [
  {
    id: "01",
    text: "Which apps with Full Disk Access allow modeled injection?",
    answers: "Apps holding an allowed Full Disk Access grant that local code could be loaded into.",
  },
  {
    id: "02",
    text: "What is the shortest modeled path to Full Disk Access?",
    answers: "One chain of preconditions from local code to Full Disk Access.",
  },
  {
    id: "100",
    text: "Which recommendations affect the most applications?",
    answers: "Recorded recommendations ranked by priority, then by affected applications.",
  },
  {
    id: "104",
    text: "Which installed apps have CVEs matched through NVD?",
    answers: "Apps whose exact installed version NVD lists as affected, with KEV and CVSS leaders.",
  },
  {
    id: "119",
    text: "Which CVE candidates still need verification?",
    answers:
      "Conditional, stale, incomplete or legacy NVD evidence, kept outside CVE risk scoring.",
  },
  {
    id: "120",
    text: "Where is CVE coverage missing or out of date?",
    answers:
      "Per-product catalogue and cache status; missing evidence does not mean no vulnerabilities.",
  },
  {
    id: "106",
    text: "Which sockets are bound to non-loopback addresses?",
    answers: "Recorded sockets and firewall context; remote reachability has not been tested.",
  },
  {
    id: "107",
    text: "Which custom root certificates does this Mac trust?",
    answers: "Certificates added to user or admin trust settings, which can sign for any website.",
  },
  {
    id: "108",
    text: "Which browser extensions can read every site or came from outside the store?",
    answers: "Extensions with access to all sites, or loaded unpacked or side-loaded.",
  },
  {
    id: "109",
    text: "Which launch items set DYLD_* environment variables?",
    answers:
      "Recorded loader environment settings; whether they are honored requires verification.",
  },
  {
    id: "110",
    text: "Which launch items point to a program that no longer exists?",
    answers:
      "Programs recorded as missing; review loaded state, permissions and uninstall history.",
  },
  {
    id: "111",
    text: "Which launch items run from user-writable or temporary locations?",
    answers: "Launch items whose program or plist an ordinary user could replace.",
  },
  {
    id: "117",
    text: "How are this Mac's account, remote-control and update settings configured?",
    answers: "One row per host setting, assessed as weak, ok or unknown (not collected).",
  },
] as const;
export function questionLead(id: string): string {
  const question = questions.find((candidate) => candidate.id === id);
  return question ? `${question.text} ${question.answers}` : "Review the analysis results.";
}
export const value = (input: unknown): string =>
  (typeof input === "string" ? input : propertyValue(input)) || "Unknown";
export const nodeName = (node: ViewerNode): string =>
  value(node.properties.name ?? node.label ?? node.id);
const normalizeKind = (kind: string): string =>
  kind.replace(/^rs_/, "").replaceAll("_", "").toLowerCase();
export const relationship = (edge: GraphEdge, name: string): boolean =>
  normalizeKind(edge.kind) === normalizeKind(name);
const FDA_SERVICE = "kTCCServiceSystemPolicyAllFiles";
function fdaGrants(graph: GraphModel, id: string, allowed: boolean): GraphEdge[] {
  return (graph.outgoing.get(id) ?? [])
    .map((item) => item.edge)
    .filter(
      (edge) =>
        relationship(edge, "HAS_TCC_GRANT") &&
        edge.properties?.allowed === allowed &&
        graph.nodeById.get(edge.target)?.properties.service === FDA_SERVICE,
    );
}
export function fdaEdges(graph: GraphModel, id: string): GraphEdge[] {
  return fdaGrants(graph, id, true);
}
/** A recorded grant with `allowed: false` is observed evidence, not a missing fact. */
export function deniedFdaEdges(graph: GraphModel, id: string): GraphEdge[] {
  return fdaGrants(graph, id, false);
}
export function edgeKindLabel(kind: string): string {
  return kind.replace(/^rs_/, "").replace(/([a-z])([A-Z])/g, "$1 $2");
}
/** Kinds that rules, name or hash matching, or catalogue data produce without an `inferred` flag. */
const DERIVED_KINDS = new Set(
  [
    "HAS_RECOMMENDATION",
    "MITIGATES",
    "AFFECTED_BY",
    "HAS_CVE_CANDIDATE",
    "HAS_CVE_CONTEXT",
    "MAPS_TO_TECHNIQUE",
    "USES_TECHNIQUE",
    "HAS_CWE",
    "CAN_HIJACK",
    "SAME_TEAM",
    "SAME_IDENTITY",
    "SAME_CERTIFICATE",
    "INSTALLED_BY",
    "COMMUNICATES_WITH",
    "CVE_AFFECTS",
    "CVE_MATCHED_BY",
  ].map(normalizeKind),
);
// The canvas asks for every visible edge in every frame, so each kind is looked up once.
const derivedByKind = new Map<string, boolean>();
function isDerivedKind(kind: string): boolean {
  let derived = derivedByKind.get(kind);
  if (derived === undefined) {
    derived = DERIVED_KINDS.has(normalizeKind(kind));
    derivedByKind.set(kind, derived);
  }
  return derived;
}
/** A persistence link guessed from the label or tied only by the developer team. */
function isGuessed(properties: Record<string, unknown>): boolean {
  return properties.confidence === "heuristic" || properties.match === "team_id";
}
export function edgeBasis(edge: GraphEdge): "inferred" | "observed" {
  const properties = edge.properties ?? {};
  return properties.inferred === true ||
    properties._inferred === true ||
    isGuessed(properties) ||
    isDerivedKind(edge.kind)
    ? "inferred"
    : "observed";
}
export function injectionEdges(graph: GraphModel, id: string): GraphEdge[] {
  return (graph.incoming.get(id) ?? [])
    .map((item) => item.edge)
    .filter(
      (edge) =>
        relationship(edge, "CAN_INJECT_INTO") &&
        graph.nodeById.get(edge.source)?.properties.bundle_id === "attacker.payload",
    );
}
export function injectableApps(graph: GraphModel): ViewerNode[] {
  return graph.nodes.filter(
    (node) => fdaEdges(graph, node.id).length > 0 && injectionEdges(graph, node.id).length > 0,
  );
}
export function recommendations(graph: GraphModel, id?: string): ViewerNode[] {
  const ids = new Set(
    graph.edges
      .filter((edge) => relationship(edge, "HAS_RECOMMENDATION") && (!id || edge.source === id))
      .map((edge) => edge.target),
  );
  const priorities = ["critical", "high", "medium", "low"];
  const rank = (node: ViewerNode): number => {
    const index = priorities.indexOf(value(node.properties.priority).toLowerCase());
    return index < 0 ? 4 : index;
  };
  return graph.nodes
    .filter((node) => ids.has(node.id))
    .sort((a, b) => rank(a) - rank(b) || affectedApps(graph, b.id) - affectedApps(graph, a.id));
}
function recommendationSubjects(graph: GraphModel, id: string): ViewerNode[] {
  const ids = new Set(
    (graph.incoming.get(id) ?? [])
      .map((item) => item.edge)
      .filter((edge) => relationship(edge, "HAS_RECOMMENDATION"))
      .map((edge) => edge.source),
  );
  return graph.nodes.filter((node) => ids.has(node.id));
}
export function affectedApps(graph: GraphModel, id: string): number {
  return recommendationSubjects(graph, id).filter((node) => /^(rs_)?Application$/.test(node.kind))
    .length;
}
/** A host setting applies to the Mac itself, so it is not reported as zero applications. */
export function affectedLabel(graph: GraphModel, id: string): string {
  const apps = affectedApps(graph, id);
  const host = recommendationSubjects(graph, id).some((node) => COMPUTER_KIND.test(node.kind));
  if (apps === 0 && host) return "host setting";
  return `${apps} affected application${apps === 1 ? "" : "s"}`;
}
/** Graph without denied grants, so path search cannot pass through a refused permission. */
function withoutDeniedGrants(graph: GraphModel): GraphModel {
  const allowed = (edge: GraphEdge): boolean =>
    !(relationship(edge, "HAS_TCC_GRANT") && edge.properties?.allowed === false);
  const outgoing = new Map(
    [...graph.outgoing.entries()].map(([id, entries]) => [
      id,
      entries.filter((entry) => allowed(entry.edge)),
    ]),
  );
  return { ...graph, outgoing };
}
/** Shortest traversable path (as the Paths workspace computes it) from the modeled payload to Full Disk Access. */
export function shortestFdaPath(graph: GraphModel): ViewerNode[] {
  const start = graph.nodes.find((node) => node.properties.bundle_id === "attacker.payload");
  if (!start) return [];
  const searchable = withoutDeniedGrants(graph);
  const best = graph.nodes
    .filter((target) => target.properties.service === FDA_SERVICE)
    .map((target) => shortestPath(searchable, start.id, target.id)?.orderedNodeIds ?? [])
    .filter((path) => path.length > 0)
    .reduce<string[]>(
      (shortest, path) => (shortest.length && shortest.length <= path.length ? shortest : path),
      [],
    );
  return best.flatMap((id) => {
    const node = graph.nodeById.get(id);
    return node ? [node] : [];
  });
}
export function sourceName(graph: GraphModel): string {
  const metadata = graph.payload.metadata ?? {};
  if (metadata.source || metadata.source_kind)
    return value(metadata.source ?? metadata.source_kind);
  return graph.nodes.some((node) => /^(rs_)?Computer$/.test(node.kind))
    ? "Collector scan"
    : "Unknown";
}
const COMPUTER_KIND = /^(rs_)?Computer$/;
const stringItems = (input: unknown): string[] =>
  Array.isArray(input)
    ? input.filter((item): item is string => typeof item === "string" && item !== "")
    : [];
/** Every recorded Computer node; each carries its own host-level posture. */
export function hostNodes(graph: GraphModel): ViewerNode[] {
  return graph.nodes.filter((node) => COMPUTER_KIND.test(node.kind));
}
/**
 * Host risk level (missing means informational), definite weaknesses, and settings not collected.
 * `findings` is absent when the host was never scored, which is not the same as none found.
 */
export function hostPosture(host: ViewerNode): {
  level: string;
  findings: string[] | undefined;
  unknown: string[];
} {
  const properties = host.properties;
  const level =
    typeof properties.risk_level === "string" ? properties.risk_level.toLowerCase() : "";
  return {
    level: ["critical", "high", "medium", "low", "informational"].includes(level)
      ? level
      : "informational",
    findings: Array.isArray(properties.posture_findings)
      ? stringItems(properties.posture_findings)
      : undefined,
    unknown: stringItems(properties.posture_unknown),
  };
}
/** Plain-language facts behind an application's risk score. */
export function riskReasons(node: ViewerNode): string[] {
  return stringItems(node.properties.risk_reasons);
}
export function scopeMetadata(graph: GraphModel): {
  host: string;
  collected: string;
  source: string;
  scope: string;
} {
  const metadata = graph.payload.metadata ?? {};
  const computers = graph.nodes.filter((node) => /^(rs_)?Computer$/.test(node.kind));
  const computer = computers[0]?.properties ?? {};
  const host =
    computers.length > 1
      ? `${computers.length} hosts in loaded graph`
      : value(metadata.hostname ?? computer.hostname);
  const collected =
    computers.length > 1
      ? "Multiple host scans · review Graph tools for timestamps"
      : value(metadata.collected_at ?? computer.scanned_at);
  return {
    host,
    collected,
    source: sourceName(graph),
    scope: `${graph.nodes.length} nodes · ${graph.edges.length} relationships · ${computers.length} recorded host(s)`,
  };
}
function hostCoverage(graph: GraphModel): string[] {
  return graph.nodes
    .filter((node) => /^(rs_)?Computer$/.test(node.kind))
    .flatMap((node) => {
      const p = node.properties;
      const messages: string[] = [];
      if (typeof p.collection_error_count === "number" && p.collection_error_count > 0)
        messages.push(
          `${p.collection_error_count} collection warnings · ${value(p.collection_error_sources)}`,
        );
      if (Number(p.tcc_grants_skipped) > 0)
        messages.push(`${value(p.tcc_grants_skipped)} TCC grants skipped`);
      if (p.import_status === "partial") messages.push("Partial import");
      if (p.import_status === "incomplete")
        messages.push("The import was interrupted, import this scan again");
      return messages;
    });
}
/** True when the scan recorded collection warnings or skipped evidence. */
export function isPartialCollection(graph: GraphModel): boolean {
  const metadata = graph.payload.metadata ?? {};
  const errors = metadata.collection_errors ?? metadata.errors;
  return (Array.isArray(errors) && errors.length > 0) || hostCoverage(graph).length > 0;
}
export function coverageText(graph: GraphModel): string {
  const metadata = graph.payload.metadata ?? {};
  const errors = metadata.collection_errors ?? metadata.errors;
  if (Array.isArray(errors) && errors.length > 0)
    return `${errors.length} collection warning${errors.length === 1 ? "" : "s"} · ${errors.map(value).join("; ")} · Partial coverage`;
  const hostWarnings = hostCoverage(graph);
  if (hostWarnings.length) return `${hostWarnings.join("; ")} · Partial coverage`;
  if (typeof metadata.coverage === "string") return `Collection coverage: ${metadata.coverage}`;
  return "Collection coverage unknown · Missing evidence is not a negative finding.";
}
export function matchApplication(
  graph: GraphModel,
  row: Record<string, unknown>,
): ViewerNode | undefined {
  // Identity includes the installation path: bundle IDs alone may identify multiple apps.
  if (typeof row.path !== "string" || typeof row.bundle_id !== "string") return undefined;
  // An offline row already knows its node, even when two Macs share the installation.
  if (typeof row._node_id === "string") return graph.nodeById.get(row._node_id);
  const found = graph.nodes.filter(
    (node) => node.properties.path === row.path && node.properties.bundle_id === row.bundle_id,
  );
  return narrowToOne(graph, found, row);
}
export function snapshotSummary(graph: GraphModel): string {
  return [
    "# Rootstock local snapshot summary",
    "",
    "This is a summary of the loaded viewer snapshot, not a full Neo4j assessment report.",
    "Modeled exposure is not confirmation of compromise. Host settings are unchanged.",
    "",
    `Source: ${markdownText(sourceName(graph))}`,
    `Host: ${markdownText(scopeMetadata(graph).host)}`,
    `Collected: ${markdownText(scopeMetadata(graph).collected)}`,
    markdownText(coverageText(graph)),
    "",
    `Nodes: ${graph.nodes.length}; relationships: ${graph.edges.length}`,
    "",
    "## Applications with modeled injection and an observed allowed Full Disk Access grant",
    ...injectableApps(graph).map(
      (node) =>
        `- ${[nodeName(node), value(node.properties.bundle_id), value(node.properties.path)].map(markdownText).join(" | ")}`,
    ),
    "",
    "## Loaded recommendations",
    ...recommendations(graph).map(
      (node) =>
        `- ${markdownText(value(node.properties.priority))}: ${markdownText(value(node.properties.text ?? node.label))} (${affectedLabel(graph, node.id)})`,
    ),
    ...hostSummaryMarkdown(graph),
  ].join("\n");
}

export function localResult(graph: GraphModel, question: string): QueryResult {
  let rows: Record<string, unknown>[];
  if (question === "01")
    rows = injectableApps(graph).map((node) => ({
      app_name: nodeName(node),
      bundle_id: node.properties.bundle_id,
      path: node.properties.path,
      _node_id: node.id,
    }));
  else if (question === "100")
    rows = recommendations(graph).map((node) => ({
      recommendation: node.properties.text ?? node.label,
      priority: node.properties.priority,
      affected_apps: affectedApps(graph, node.id),
    }));
  else if (question !== "02") rows = hostAnswer(graph, question) ?? [];
  else {
    const path = shortestFdaPath(graph);
    rows = path.length
      ? [
          {
            node_names: path.map(nodeName),
            path_length: path.length - 1,
            scope: "One shortest traversable directed path in the loaded snapshot",
          },
        ]
      : [];
  }
  // `_node_id` links an offline row to its node; it is not a query column.
  const columns = Object.keys(rows[0] ?? {}).filter((key) => !key.startsWith("_"));
  return { rows, columns, count: rows.length, truncated: false };
}
