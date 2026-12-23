/** Renders saved-query result tables and the node-highlight action for live sessions. */

import { element, propertyValue } from "./runtime";
import { queryResultMeta } from "./protocol";
import { matchApplication } from "./folio-data";
import { namesOwnEntity, resultNode } from "./folio-host-answers";
import { HOST_COLUMNS, narrowToOne } from "./row-match";
import type { Controller } from "./runtime";
import type { GraphModel, NodeId, QueryResult } from "./types";

/** Columns only a row about the Mac itself has (queries 64, 66, 67, 105, 117 and 118). */
const HOST_ROW_COLUMNS = [
  "setting",
  "weakness_score",
  "remote_service",
  "posture_level",
  "macos_version",
  "dns_servers",
];

/** The host, when the row is about it: by its columns, or because it names nothing else. */
function hostRowNodeId(graph: GraphModel, row: Record<string, unknown>): NodeId | undefined {
  const host = row.hostname ?? row.host;
  if (typeof host !== "string") return undefined;
  const namesMore = Object.entries(row).some(
    ([column, value]) =>
      !HOST_COLUMNS.includes(column) && typeof value === "string" && value !== "",
  );
  if (namesMore && !HOST_ROW_COLUMNS.some((column) => column in row)) return undefined;
  const found = graph.nodes.filter(
    (node) => node.kind === "rs_Computer" && node.properties.hostname === host,
  );
  return found.length === 1 ? found[0]?.id : undefined;
}

/** The first column that names a node decides; later columns may only narrow its matches. */
function namedNodeId(graph: GraphModel, row: Record<string, unknown>): NodeId | null {
  for (const [column, value] of Object.entries(row)) {
    // A host column says where the row was found, not what it is about.
    if (typeof value !== "string" || HOST_COLUMNS.includes(column)) continue;
    if (graph.nodeById.has(value)) return value;
    const found = graph.nodes.filter((node) =>
      [node.label, node.properties.name, node.properties.bundle_id].includes(value),
    );
    if (found.length) return narrowToOne(graph, found, row)?.id ?? null;
  }
  return null;
}

/** The node a row is about, or null when no single node matches it. */
export function resultNodeId(graph: GraphModel, row: Record<string, unknown>): NodeId | null {
  const own = matchApplication(graph, row) ?? resultNode(graph, row);
  if (own) return own.id;
  if (namesOwnEntity(row)) return null;
  if (typeof row.path === "string") {
    const found = graph.nodes.filter((node) => node.properties.path === row.path);
    return narrowToOne(graph, found, row)?.id ?? null;
  }
  return hostRowNodeId(graph, row) ?? namedNodeId(graph, row);
}

export function renderQueryResult(
  controller: Controller,
  title: string,
  result: QueryResult,
): void {
  const { dom } = controller;
  dom.resultsTitle.textContent = title;
  dom.resultsMeta.textContent = queryResultMeta(result);
  dom.resultsBody.replaceChildren();
  dom.inspector.classList.remove("open");
  dom.detailEmpty.hidden = true;
  dom.resultsPanel.classList.add("open");
  if (result.rows.length === 0) {
    dom.resultsBody.appendChild(element("div", { class: "prop-row", text: "No results." }));
    return;
  }
  dom.resultsBody.appendChild(queryTable(controller, title, result));
}

function queryTable(controller: Controller, title: string, result: QueryResult): HTMLTableElement {
  const table = element("table");
  table.append(
    element("caption", { class: "sr-only", text: `${title} results` }),
    queryHead(result.columns),
    queryBody(controller, result),
  );
  return table;
}

function queryHead(columns: string[]): HTMLTableSectionElement {
  const row = element("tr");
  for (const header of columns) row.appendChild(element("th", { scope: "col", text: header }));
  row.appendChild(element("th", { scope: "col", text: "Action" }));
  return element("thead", {}, [row]);
}

function queryBody(controller: Controller, result: QueryResult): HTMLTableSectionElement {
  const body = element("tbody");
  for (const row of result.rows) body.appendChild(queryRow(controller, result.columns, row));
  return body;
}

function queryRow(
  controller: Controller,
  columns: string[],
  row: Record<string, unknown>,
): HTMLTableRowElement {
  const tableRow = element("tr");
  for (const header of columns) {
    const value = propertyValue(row[header]);
    tableRow.appendChild(element("td", { title: value, text: value }));
  }
  const nodeId = resultNodeId(controller.state.graph, row);
  const action = element("button", { type: "button", text: "Highlight node" });
  action.disabled = nodeId === null;
  action.addEventListener("click", () => highlightResult(controller, nodeId));
  tableRow.appendChild(element("td", {}, [action]));
  return tableRow;
}

function highlightResult(controller: Controller, nodeId: NodeId | null): void {
  if (!nodeId) return;
  controller.actions.transitionWorkspace(controller, "graph", true);
  controller.actions.inspectNode(controller, nodeId);
}
