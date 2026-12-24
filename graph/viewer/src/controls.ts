/** Connects the viewer's controls and keyboard shortcuts to controller actions. */

import { setPressed } from "./runtime";
import {
  liveRefresh,
  liveShowOwned,
  liveTierClassify,
  renderHistory,
  runCustomCypher,
  startLiveSession,
} from "./live";
import { HISTORY_STORAGE_NAME, removeLocal, setApiToken } from "./storage";
import { buildFilters } from "./view";
import { resetFilters } from "./model";
import { runPath, swapPathEndpoints } from "./paths";
import type { Controller } from "./runtime";
import type { ViewerDom } from "./dom";
import { isPage } from "./workspace";
import type { Theme, ViewerWorkspace } from "./types";

export function wireControls(controller: Controller): void {
  wireFilterControls(controller);
  wireWorkspaceControls(controller);
  wireGraphControls(controller);
  wirePathControls(controller);
  wireInspectorControls(controller);
  wireQueryControls(controller);
  wireLiveControls(controller);
  document.addEventListener("click", () => controller.actions.hideContextMenu(controller));
  wireKeyboardShortcuts(controller, controller.dom);
}

function wireFilterControls(controller: Controller): void {
  const { state, dom } = controller;
  dom.search.addEventListener("input", () => {
    state.filters.searchTerm = dom.search.value.trim().toLowerCase();
    controller.actions.updateVisibility(controller);
    dom.searchStatus.textContent = `${state.render.visibleNodeIds.size} matching node(s)`;
  });
  dom.clearSearch.addEventListener("click", () => {
    dom.search.value = "";
    state.filters.searchTerm = "";
    dom.searchStatus.textContent = "";
    controller.actions.updateVisibility(controller);
    dom.search.focus();
  });
  dom.clearFilters.addEventListener("click", () => {
    resetFilters(state);
    dom.search.value = "";
    dom.searchStatus.textContent = "";
    setPressed(dom.attack, false);
    setPressed(dom.vulnerable, false);
    buildFilters(controller);
    controller.actions.updateVisibility(controller);
  });
}

function wireWorkspaceControls(controller: Controller): void {
  const { dom } = controller;
  for (const item of dom.navigation.querySelectorAll<HTMLButtonElement>("[data-workspace]"))
    item.addEventListener("click", () => {
      const workspace = item.dataset.workspace as ViewerWorkspace;
      controller.actions.transitionWorkspace(controller, workspace, true);
      if (workspace === "graph") controller.actions.resetViewport(controller);
    });
}

function wireGraphControls(controller: Controller): void {
  const { state, dom } = controller;
  dom.reset.addEventListener("click", () => controller.actions.resetViewport(controller));
  dom.labels.addEventListener("click", () => {
    state.selection.showLabels = !state.selection.showLabels;
    setPressed(dom.labels, state.selection.showLabels);
    controller.actions.markDirty(controller);
  });
  dom.cluster.addEventListener("click", () => {
    controller.actions.setClusteredLayout(controller, !state.selection.clustered);
    setPressed(dom.cluster, state.selection.clustered);
  });
  dom.key.addEventListener("click", () => showKey(controller));
  dom.attack.addEventListener("click", () => {
    state.filters.attackPathsOnly = !state.filters.attackPathsOnly;
    setPressed(dom.attack, state.filters.attackPathsOnly);
    controller.actions.updateVisibility(controller);
  });
  dom.path.addEventListener("click", () =>
    controller.actions.transitionWorkspace(controller, "paths", true),
  );
  dom.vulnerable.addEventListener("click", () => {
    state.filters.vulnerabilitiesOnly = !state.filters.vulnerabilitiesOnly;
    setPressed(dom.vulnerable, state.filters.vulnerabilitiesOnly);
    controller.actions.updateVisibility(controller);
  });
  dom.exportPng.addEventListener("click", () => controller.actions.exportPng(controller));
  dom.zoomIn.addEventListener("click", () => controller.actions.zoomViewport(controller, 1.25));
  dom.zoomOut.addEventListener("click", () => controller.actions.zoomViewport(controller, 0.8));
  dom.focusExit.addEventListener("click", () => controller.actions.exitFocusMode(controller));
  dom.themeSelect.addEventListener("change", () =>
    controller.actions.applyTheme(controller, dom.themeSelect.value as Theme),
  );
}

/** The key shares the evidence panel, so showing it closes whatever is open there. */
function showKey(controller: Controller): void {
  const { graphKey } = controller.dom;
  controller.actions.closeInspector(controller);
  controller.actions.closeResults(controller);
  graphKey.open = true;
  graphKey.scrollIntoView({ block: "nearest" });
  graphKey.querySelector("summary")?.focus();
}

function wirePathControls(controller: Controller): void {
  const { dom } = controller;
  dom.pathExit.addEventListener("click", () => {
    controller.actions.resetPath(controller);
    controller.actions.updateVisibility(controller);
  });
  dom.pathRun.addEventListener("click", () => runPath(controller));
  dom.pathSwap.addEventListener("click", () => swapPathEndpoints(controller));
  dom.pathReset.addEventListener("click", () => {
    controller.actions.resetPath(controller);
    controller.actions.updateVisibility(controller);
  });
}

function wireInspectorControls(controller: Controller): void {
  const { dom } = controller;
  dom.inspectorClose.addEventListener("click", () => controller.actions.closeInspector(controller));
  dom.resultsClose.addEventListener("click", () => controller.actions.closeResults(controller));
}

function wireQueryControls(controller: Controller): void {
  const { dom } = controller;
  dom.runCypher.addEventListener("click", () => void runCustomCypher(controller));
  dom.cypherInput.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      event.preventDefault();
      void runCustomCypher(controller);
    }
  });
  dom.cypherHistory.addEventListener("change", () => {
    if (dom.cypherHistory.value) dom.cypherInput.value = dom.cypherHistory.value;
  });
  dom.clearHistory.addEventListener("click", () => {
    removeLocal(HISTORY_STORAGE_NAME);
    renderHistory(controller, []);
    controller.actions.setLiveStatus(controller, "Local Cypher history cleared.", "ok");
  });
}

function wireLiveControls(controller: Controller): void {
  const { dom } = controller;
  dom.liveRefresh.addEventListener("click", () => void liveRefresh(controller));
  dom.liveTier.addEventListener("click", () => void liveTierClassify(controller));
  dom.liveOwned.addEventListener("click", () => void liveShowOwned(controller));
  dom.connectionForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const token = dom.apiToken.value.trim();
    if (!token) return;
    setApiToken(token);
    dom.apiToken.value = "";
    startLiveSession(controller);
  });
}

/** Set with the workspace: Overview and Report have no graph shortcuts. */
function pageIsVisible(): boolean {
  return document.body.classList.contains("page-view");
}

function wireKeyboardShortcuts(controller: Controller, dom: ViewerDom): void {
  document.addEventListener("keydown", (event) => {
    // The token dialog makes everything behind it inert, so no key may act there either.
    if (!dom.connectionGate.hidden) return;
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      focusSearch(controller);
      return;
    }
    if (event.key === "Escape") {
      handleEscape(controller, dom, event);
      return;
    }
    if (shortcutIgnored(event)) return;
    shortcutAction(controller, dom, event.key)?.();
  });
}

/** Escape is not a character-key shortcut: it dismisses from any control (WCAG 2.1.4 exempts it). */
function handleEscape(controller: Controller, dom: ViewerDom, event: KeyboardEvent): void {
  if (dom.contextMenu.contains(event.target as Node)) {
    controller.actions.hideContextMenu(controller);
    return;
  }
  if (!pageIsVisible() && !inTextField(event.target)) dismissTransientUi(controller);
}

/** The node index is hidden on the pages and in Queries, so search opens the graph there. */
function focusSearch(controller: Controller): void {
  const { workspace } = controller.state;
  if (isPage(workspace) || workspace === "queries")
    controller.actions.transitionWorkspace(controller, "graph");
  controller.dom.search.focus();
  controller.dom.search.select();
}

/** Single-key shortcuts never fire with modifiers or while a control has focus (WCAG 2.1.4). */
export function shortcutIgnored(event: KeyboardEvent): boolean {
  return (
    pageIsVisible() ||
    event.metaKey ||
    event.ctrlKey ||
    event.altKey ||
    editableTarget(event.target)
  );
}

const INTERACTIVE_TARGET =
  'button, a, input, select, textarea, summary, [role="tab"], [role="menuitem"], [contenteditable]:not([contenteditable="false"])';

function inTextField(target: EventTarget | null): boolean {
  return target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement;
}

function editableTarget(target: EventTarget | null): boolean {
  return target instanceof Element && target.closest(INTERACTIVE_TARGET) !== null;
}

function shortcutAction(controller: Controller, dom: ViewerDom, key: string): (() => void) | null {
  if (key.toLowerCase() === "p")
    return () => controller.actions.transitionWorkspace(controller, "paths", true);
  // The other keys act on the canvas and its toolbar, which only Graph shows.
  if (controller.state.workspace !== "graph") return null;
  const actions: Record<string, () => void> = {
    l: () => dom.labels.click(),
    a: () => dom.attack.click(),
    r: () => controller.actions.resetViewport(controller),
  };
  return actions[key.toLowerCase()] ?? null;
}

export function dismissTransientUi(controller: Controller): void {
  // Findings and Queries do not show the path, so Escape must not drop it unseen.
  const { workspace } = controller.state;
  if (workspace === "graph" || workspace === "paths") controller.actions.resetPath(controller);
  controller.actions.exitFocusMode(controller);
  controller.actions.closeInspector(controller);
}
