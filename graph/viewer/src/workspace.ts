/** Shows one workspace at a time and keeps the shared navigation in step with it. */

import type { Controller } from "./runtime";
import type { ViewerWorkspace } from "./types";

const TITLES: Record<ViewerWorkspace, string> = {
  overview: "Overview",
  triage: "Findings",
  graph: "Graph",
  paths: "Paths",
  queries: "Queries",
  report: "Report",
};

/** Overview and Report are scrolling pages; the other workspaces share the fixed workbench. */
export function isPage(workspace: ViewerWorkspace): workspace is "overview" | "report" {
  return workspace === "overview" || workspace === "report";
}

export function syncWorkspaceDom(controller: Controller, workspace: ViewerWorkspace): void {
  const { dom, state } = controller;
  dom.app.dataset.workspace = workspace;
  document.body.classList.toggle("page-view", isPage(workspace));
  for (const [name, panel] of [
    ["triage", dom.triageWorkspace],
    ["graph", dom.graphWorkspace],
    ["paths", dom.pathsWorkspace],
    ["queries", dom.queriesWorkspace],
  ] as const)
    panel.hidden = name !== workspace;
  for (const item of dom.navigation.querySelectorAll<HTMLButtonElement>("[data-workspace]")) {
    if (item.dataset.workspace === workspace) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  }
  dom.workspaceTitle.textContent = TITLES[workspace];
  // Paths shows its own status and steps; over the graph a retained path needs its Cancel in reach.
  dom.pathBanner.classList.toggle(
    "visible",
    workspace === "graph" && state.selection.path.result !== null,
  );
}
