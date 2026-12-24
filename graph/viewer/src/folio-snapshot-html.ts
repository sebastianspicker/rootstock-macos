/** Standalone offline summary: semantic HTML, local styling, and escaped snapshot text only. */
import type { GraphModel, ViewerNode } from "./types";
import { element as el } from "./runtime";
import { reportStyle } from "./report-style";
import {
  scopeMetadata,
  coverageText,
  isPartialCollection,
  injectableApps,
  recommendations,
  affectedLabel,
  nodeName,
  value,
} from "./folio-data";
import { hostSummaryTables } from "./folio-host-summary";
import type { SummaryTable } from "./folio-host-summary";

/** The wordmark is drawn once, in the viewer's own header. */
function wordmark(): Node[] {
  const source = document.querySelector("svg.brand");
  return source ? [source.cloneNode(true)] : [];
}
function metadata(graph: GraphModel): HTMLElement {
  const scope = scopeMetadata(graph);
  const rows = [
    ["Source", scope.source],
    ["Host", scope.host],
    ["Collected", scope.collected],
    ["Scope", scope.scope],
  ];
  return el(
    "dl",
    {},
    rows.flatMap(([label, text]) => [
      el("dt", { text: label ?? "" }),
      el("dd", { text: text ?? "Unknown" }),
    ]),
  );
}
function applications(graph: GraphModel): HTMLElement {
  const apps = injectableApps(graph);
  const section = el("section", {}, [
    el("h2", { text: "Applications with modeled injection and Full Disk Access" }),
  ]);
  if (!apps.length) {
    section.append(
      el("p", {
        text: "No matching applications are recorded in this snapshot. Missing evidence does not establish that the host is safe.",
      }),
    );
    return section;
  }
  const columns = ["Application", "Bundle ID", "Installation path"];
  const table = el("table", {}, [
    el("caption", {
      text: "An allowed Full Disk Access grant and modeled injection relationship are both present in the loaded snapshot.",
    }),
    el("thead", {}, [
      el(
        "tr",
        {},
        columns.map((text) => el("th", { scope: "col", text })),
      ),
    ]),
    el(
      "tbody",
      {},
      apps.map((node) =>
        el("tr", {}, [
          el("th", { scope: "row", text: nodeName(node) }),
          el("td", { text: value(node.properties.bundle_id) }),
          el("td", { text: value(node.properties.path) }),
        ]),
      ),
    ),
  ]);
  section.append(el("div", { class: "table-scroll" }, [table]));
  return section;
}
function priorityClass(node: ViewerNode): string {
  const priority = value(node.properties.priority).toLowerCase();
  return ["critical", "high", "medium", "low"].includes(priority)
    ? `severity ${priority}`
    : "severity";
}
function advice(graph: GraphModel): HTMLElement {
  const nodes = recommendations(graph);
  const section = el("section", {}, [el("h2", { text: "Loaded recommendations" })]);
  if (!nodes.length) {
    section.append(
      el("p", {
        text: "No recommendations are recorded in the loaded snapshot. This does not establish that no action is needed.",
      }),
    );
    return section;
  }
  section.append(
    el(
      "ol",
      {},
      nodes.map((node) =>
        el("li", {}, [
          el("span", {
            class: priorityClass(node),
            text: `${value(node.properties.priority)} priority`,
          }),
          el("p", { text: value(node.properties.text ?? node.label) }),
          el("span", {
            class: "muted",
            text: `${affectedLabel(graph, node.id)} in this snapshot`,
          }),
        ]),
      ),
    ),
  );
  return section;
}
function hostTable(summary: SummaryTable): HTMLElement {
  const section = el("section", {}, [
    el("h2", { text: summary.title }),
    el("p", { text: summary.note }),
  ]);
  if (!summary.rows.length) {
    section.append(el("p", { text: "No rows match in the loaded snapshot." }));
    return section;
  }
  const head = el(
    "tr",
    {},
    summary.columns.map((text) => el("th", { scope: "col", text })),
  );
  const body = summary.rows.map((row) =>
    el(
      "tr",
      {},
      row.map((text) => el("td", { text })),
    ),
  );
  section.append(
    el("div", { class: "table-scroll" }, [
      el("table", {}, [el("thead", {}, [head]), el("tbody", {}, body)]),
    ]),
  );
  if (summary.omitted)
    section.append(el("p", { text: `${summary.omitted} more row(s) in the loaded snapshot.` }));
  return section;
}
export function snapshotHtml(graph: GraphModel): string {
  const page = el("html", { lang: "en" }, [
    el("head", {}, [
      el("meta", { charset: "utf-8" }),
      el("meta", { name: "viewport", content: "width=device-width, initial-scale=1" }),
      el("title", { text: "Rootstock local snapshot summary" }),
      el("style", { text: reportStyle }),
    ]),
    el("body", {}, [
      el("main", {}, [
        el("header", {}, [
          el("div", { class: "report-bar" }, [
            ...wordmark(),
            el("span", { text: "Snapshot summary" }),
          ]),
          el("h1", { text: "Local snapshot summary" }),
          el("p", {
            text: "This document summarizes the loaded viewer snapshot. It is not a full Neo4j assessment report. Modeled exposure is not confirmation of compromise.",
          }),
        ]),
        metadata(graph),
        el(
          "p",
          isPartialCollection(graph)
            ? { class: "gap", text: coverageText(graph) }
            : { text: coverageText(graph) },
        ),
        applications(graph),
        advice(graph),
        ...hostSummaryTables(graph).map(hostTable),
        el("footer", {
          class: "report-footer",
          text: "Prepared from local snapshot evidence. Host settings are unchanged. Recommendations still require review and action.",
        }),
      ]),
    ]),
  ]);
  return `<!doctype html>\n${page.outerHTML}`;
}
