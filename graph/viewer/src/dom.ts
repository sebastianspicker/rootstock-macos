/** Defines and collects the required DOM surface exposed by the viewer template. */

export interface ViewerDom {
  app: HTMLDivElement;
  metaInfo: HTMLElement;
  coverageChip: HTMLElement;
  connectionStatus: HTMLSpanElement;
  provenanceStatus: HTMLElement;
  connectionGate: HTMLElement;
  connectionForm: HTMLFormElement;
  apiToken: HTMLInputElement;
  connectionError: HTMLParagraphElement;
  themeSelect: HTMLSelectElement;
  navigation: HTMLElement;
  workspaceTitle: HTMLElement;
  triageWorkspace: HTMLElement;
  graphWorkspace: HTMLElement;
  pathsWorkspace: HTMLElement;
  queriesWorkspace: HTMLElement;
  triageList: HTMLUListElement;
  triageEmpty: HTMLElement;
  triageUnscored: HTMLButtonElement;
  pathSource: HTMLSelectElement;
  pathDestination: HTMLSelectElement;
  pathRun: HTMLButtonElement;
  pathReset: HTMLButtonElement;
  pathSwap: HTMLButtonElement;
  pathStatus: HTMLElement;
  pathResult: HTMLElement;
  pathSteps: HTMLOListElement;
  search: HTMLInputElement;
  clearSearch: HTMLButtonElement;
  searchStatus: HTMLParagraphElement;
  riskSummary: HTMLDivElement;
  nodeFilters: HTMLDivElement;
  edgeFilters: HTMLDivElement;
  clearFilters: HTMLButtonElement;
  nodeList: HTMLUListElement;
  nodeListCount: HTMLElement;
  nodeListEmpty: HTMLParagraphElement;
  queryList: HTMLDivElement;
  customQuerySection: HTMLElement;
  cypherInput: HTMLTextAreaElement;
  cypherHistory: HTMLSelectElement;
  runCypher: HTMLButtonElement;
  clearHistory: HTMLButtonElement;
  liveActions: HTMLDivElement;
  liveRefresh: HTMLButtonElement;
  liveTier: HTMLButtonElement;
  liveOwned: HTMLButtonElement;
  graphContainer: HTMLElement;
  canvas: HTMLCanvasElement;
  context: CanvasRenderingContext2D;
  tooltip: HTMLDivElement;
  graphKey: HTMLDetailsElement;
  graphKeyBody: HTMLDivElement;
  focusBanner: HTMLDivElement;
  focusText: HTMLSpanElement;
  focusExit: HTMLButtonElement;
  pathBanner: HTMLDivElement;
  pathText: HTMLSpanElement;
  pathExit: HTMLButtonElement;
  contextMenu: HTMLDivElement;
  reset: HTMLButtonElement;
  labels: HTMLButtonElement;
  cluster: HTMLButtonElement;
  key: HTMLButtonElement;
  attack: HTMLButtonElement;
  path: HTMLButtonElement;
  vulnerable: HTMLButtonElement;
  exportPng: HTMLButtonElement;
  zoomIn: HTMLButtonElement;
  zoomOut: HTMLButtonElement;
  stats: HTMLDivElement;
  resultsPanel: HTMLElement;
  resultsTitle: HTMLElement;
  resultsMeta: HTMLDivElement;
  resultsBody: HTMLDivElement;
  resultsClose: HTMLButtonElement;
  inspector: HTMLElement;
  inspectorBody: HTMLDivElement;
  inspectorClose: HTMLButtonElement;
  inspectorAnnouncer: HTMLElement;
  detailEmpty: HTMLElement;
  timelineCollected: HTMLElement;
  timelineImported: HTMLElement;
  timelineDerived: HTMLElement;
  timelineSnapshot: HTMLElement;
  provenanceSource: HTMLElement;
  liveStatus: HTMLDivElement;
}

export function required<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Viewer template is missing #${id}`);
  return element as T;
}

export function collectDom(): ViewerDom {
  const canvas = required<HTMLCanvasElement>("graph-canvas");
  const context = canvas.getContext("2d");
  if (!context) throw new Error("Canvas 2D rendering is unavailable");
  return {
    app: required("app"),
    metaInfo: required("meta-info"),
    coverageChip: required("coverage-chip"),
    connectionStatus: required("connection-status"),
    provenanceStatus: required("provenance-status"),
    connectionGate: required("connection-gate"),
    connectionForm: required("connection-form"),
    apiToken: required("api-token"),
    connectionError: required("connection-error"),
    themeSelect: required("theme-select"),
    navigation: required("global-nav"),
    workspaceTitle: required("workspace-title"),
    triageWorkspace: required("triage-workspace"),
    graphWorkspace: required("graph-workspace"),
    pathsWorkspace: required("paths-workspace"),
    queriesWorkspace: required("queries-workspace"),
    triageList: required("triage-list"),
    triageEmpty: required("triage-empty"),
    triageUnscored: required("triage-unscored"),
    pathSource: required("path-source"),
    pathDestination: required("path-destination"),
    pathRun: required("path-run"),
    pathReset: required("path-reset"),
    pathSwap: required("path-swap"),
    pathStatus: required("path-status"),
    pathResult: required("path-result"),
    pathSteps: required("path-steps"),
    search: required("search"),
    clearSearch: required("clear-search"),
    searchStatus: required("search-status"),
    riskSummary: required("risk-summary"),
    nodeFilters: required("node-filters"),
    edgeFilters: required("edge-filters"),
    clearFilters: required("clear-filters"),
    nodeList: required("node-list"),
    nodeListCount: required("node-list-count"),
    nodeListEmpty: required("node-list-empty"),
    queryList: required("query-list"),
    customQuerySection: required("custom-query-section"),
    cypherInput: required("cypher-input"),
    cypherHistory: required("cypher-history-select"),
    runCypher: required("run-cypher"),
    clearHistory: required("clear-history"),
    liveActions: required("live-actions"),
    liveRefresh: required("live-refresh"),
    liveTier: required("live-tier"),
    liveOwned: required("live-owned"),
    graphContainer: required("graph-container"),
    canvas,
    context,
    tooltip: required("tooltip"),
    graphKey: required("graph-key"),
    graphKeyBody: required("graph-key-body"),
    focusBanner: required("focus-banner"),
    focusText: required("focus-text"),
    focusExit: required("focus-exit"),
    pathBanner: required("path-banner"),
    pathText: required("path-text"),
    pathExit: required("path-exit"),
    contextMenu: required("context-menu"),
    reset: required("btn-reset"),
    labels: required("btn-labels"),
    cluster: required("btn-cluster"),
    key: required("btn-key"),
    attack: required("btn-attack"),
    path: required("btn-path"),
    vulnerable: required("btn-vuln"),
    exportPng: required("btn-export"),
    zoomIn: required("btn-zoom-in"),
    zoomOut: required("btn-zoom-out"),
    stats: required("stats"),
    resultsPanel: required("results-panel"),
    resultsTitle: required("results-title"),
    resultsMeta: required("results-meta"),
    resultsBody: required("results-body"),
    resultsClose: required("results-close"),
    inspector: required("inspector"),
    inspectorBody: required("inspector-body"),
    inspectorClose: required("inspector-close"),
    inspectorAnnouncer: required("inspector-announcer"),
    detailEmpty: required("detail-empty"),
    timelineCollected: required("timeline-collected"),
    timelineImported: required("timeline-imported"),
    timelineDerived: required("timeline-derived"),
    timelineSnapshot: required("timeline-snapshot"),
    provenanceSource: required("provenance-source"),
    liveStatus: required("live-status"),
  };
}
