import { renderScope, type LoadState } from "./folio-scope";
import { renderResults, shortestPathFigure } from "./folio-results";
import { renderEvidenceAside } from "./folio-aside";
import { renderReport, prepareReport, validFilename } from "./folio-report";
/** The Overview and Report pages: scope and question, evidence, report preparation, receipt. */
import type { Controller } from "./runtime";
import type { QueryResult, ViewerNode } from "./types";
import { apiFetch, errorMessage, liveRefresh } from "./live";
import { parseQueryResult } from "./protocol";
import {
  scopeMetadata,
  questionLead,
  value,
  nodeName,
  localResult,
  recommendations,
  matchApplication,
} from "./folio-data";
import {
  el,
  retainFolioFocus,
  para,
  heading,
  button,
  facts,
  warning,
  intro,
  evidenceTable,
  modeledPath,
  recommendationList,
  scanLine,
} from "./folio-ui";

type Stage = "scope" | "evidence" | "report" | "complete";
type Page = "overview" | "report";
type Task = "query" | "report";
const pageOf = (stage: Stage): Page =>
  stage === "report" || stage === "complete" ? "report" : "overview";
const instances = new WeakMap<Controller, EvidenceFolio>();
export function mountFolio(controller: Controller): void {
  const root = document.getElementById("evidence-folio");
  if (!root) return;
  const folio = new EvidenceFolio(controller, root);
  instances.set(controller, folio);
  folio.render();
}
export function refreshFolio(controller: Controller): void {
  instances.get(controller)?.reset();
}
export function showLoadFailure(controller: Controller, message: string): void {
  instances.get(controller)?.loadFailed(message);
}
/** Called by the workspace switch: Overview opens at the questions, Report at its form. */
export function showPage(controller: Controller, page: Page, focus: boolean): void {
  instances.get(controller)?.show(page, focus);
}

class EvidenceFolio {
  private stage: Stage = "scope";
  private question = "01";
  private selected: ViewerNode | undefined;
  private result: QueryResult | undefined;
  private advice: ViewerNode[] | undefined;
  private adviceError = "";
  /** Query and report are separate tasks: each reports on its own page. */
  private busy: Task | null = null;
  private failed: { task: Task; message: string } | null = null;
  /** A result that arrived while its page was closed; the next visit opens it. */
  private unseen: Stage | null = null;
  private scanOpen = false;
  private load: LoadState = { message: "", announce: false, retrying: false };
  private generation = 0;
  private format: "markdown" | "html" = "markdown";
  private filename: string;
  private downloadUrl = "";
  constructor(
    private controller: Controller,
    private root: HTMLElement,
  ) {
    this.filename = this.live ? "rootstock-assessment.md" : "rootstock-snapshot-summary.md";
  }
  private get graph() {
    return this.controller.state.graph;
  }
  private get live() {
    return this.controller.state.live.enabled;
  }
  reset(): void {
    this.generation++;
    this.stage = "scope";
    this.clearResult();
    this.busy = null;
    this.failed = null;
    this.unseen = null;
    this.load = { message: "", announce: false, retrying: false };
    this.render();
  }
  loadFailed(message: string): void {
    this.load = { message, announce: true, retrying: false };
    this.render();
    // Later renders show the same message without announcing it again.
    this.load.announce = false;
  }
  private retryLoad(): void {
    this.load.retrying = true;
    this.render();
    void liveRefresh(this.controller);
  }
  /** A result belongs to the question and run that produced it. */
  private clearResult(): void {
    this.result = undefined;
    this.selected = undefined;
    this.advice = undefined;
    this.adviceError = "";
  }
  /** Opens a page from the navigation; a repeated render keeps the stage the reader is on. */
  show(page: Page, focus: boolean): void {
    if (this.unseen && pageOf(this.unseen) === page) {
      this.stage = this.unseen;
      this.unseen = null;
    } else if (focus || pageOf(this.stage) !== page)
      this.stage = page === "report" ? "report" : "scope";
    this.render(focus);
  }
  private go(stage: Stage): void {
    this.stage = stage;
    this.render(true);
  }
  /** Moves between the two pages, so the navigation follows. */
  private open(page: Page, stage: Stage): void {
    this.controller.actions.transitionWorkspace(this.controller, page, true);
    if (this.stage !== stage) this.go(stage);
  }
  /** A result that arrives while another page or workspace is open must not take the focus. */
  private isOpen(page: Page): boolean {
    return this.controller.state.workspace === page && pageOf(this.stage) === page;
  }
  render(focus = false): void {
    const restoreFocus = retainFolioFocus(this.root);
    this.root.replaceChildren(
      scanLine(this.graph, this.scanOpen, (open) => {
        this.scanOpen = open;
      }),
    );
    const content = el("main", {
      class: `folio-content folio-${this.stage}`,
      id: "folio-main",
      "aria-busy": String(this.busy === this.task),
    });
    if (this.stage === "scope") this.scope(content);
    else if (this.stage === "evidence") this.evidence(content);
    else if (this.stage === "report") this.report(content);
    else this.complete(content);
    content.append(...this.failure());
    this.root.append(content, this.footer());
    if (focus && this.isOpen(pageOf(this.stage))) {
      this.root.querySelector<HTMLElement>("h1")?.focus({ preventScroll: true });
      window.scrollTo(0, 0);
    } else restoreFocus();
  }
  /** The task that belongs to the page on show. */
  private get task(): Task {
    return pageOf(this.stage) === "report" ? "report" : "query";
  }
  private failure(): HTMLElement[] {
    if (this.failed?.task !== this.task) return [];
    const retry = button("Retry", () => {
      if (this.task === "report") void this.exportReport();
      else void this.run();
    });
    retry.disabled = this.busy !== null;
    return [el("div", { role: "alert", class: "folio-error" }, [para(this.failed.message), retry])];
  }
  private scope(content: HTMLElement): void {
    renderScope(content, {
      graph: this.graph,
      live: this.live,
      busy: this.busy !== null,
      question: this.question,
      selectQuestion: (value) => this.selectQuestion(value),
      load: this.load,
      retryLoad: () => this.retryLoad(),
    });
  }
  private selectQuestion(id: string): void {
    if (id === this.question) return;
    this.question = id;
    this.clearResult();
    this.failed = null;
    this.render();
  }
  private async query(id: string, params: Record<string, string> = {}): Promise<QueryResult> {
    const response = await apiFetch(this.controller, `/api/queries/${id}/run`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ params }),
    });
    return parseQueryResult(await response.json());
  }
  private async run(): Promise<void> {
    if (this.busy) return;
    const generation = ++this.generation;
    this.busy = "query";
    this.failed = null;
    this.unseen = null;
    this.clearResult();
    this.render();
    try {
      const result = this.live
        ? await this.query(this.question)
        : localResult(this.graph, this.question);
      if (generation !== this.generation) return;
      this.result = result;
      this.arrive("overview", "evidence");
      this.selectSingleResult(result);
    } catch (error) {
      if (generation === this.generation)
        this.failed = {
          task: "query",
          message: `Analysis failed: ${errorMessage(error)}. Check the local connection and retry.`,
        };
    } finally {
      this.finishQuery(generation);
    }
  }
  /** Shows a new result at once where its page is open, and on the next visit otherwise. */
  private arrive(page: Page, stage: Stage): void {
    if (this.isOpen(page)) this.stage = stage;
    else this.unseen = stage;
  }
  private selectSingleResult(result: QueryResult): void {
    if (this.question === "01" && result.rows.length === 1)
      this.selected = matchApplication(this.graph, result.rows[0] ?? {});
  }
  private finishQuery(generation: number): void {
    if (generation !== this.generation) return;
    this.busy = null;
    this.render(this.isOpen("overview"));
    if (this.selected) void this.loadAdvice();
  }
  private evidence(content: HTMLElement): void {
    const selected = this.selected;
    const left = el("section", { class: "folio-main-column" }, [this.evidenceIntro()]);
    if (this.result?.truncated)
      left.append(
        el("p", {
          class: "folio-warning",
          role: "status",
          text: `Results truncated · ${this.result.rows.length} returned rows. This is not the complete result set.`,
        }),
      );
    if (selected) {
      left.append(
        modeledPath(this.graph, selected),
        evidenceTable(this.graph, selected),
        el("section", { class: "folio-slip", "aria-labelledby": "folio-slip-title" }, [
          el("h2", { id: "folio-slip-title", text: "Analysis notes" }),
          para(
            "Dashed relationships are modeled inference. Observed values are recorded collection evidence; an unknown value is not the same as false. The application is identified by its installation path as well as its bundle ID.",
          ),
        ]),
      );
      if ((this.result?.rows.length ?? 0) > 1)
        left.append(
          button("Back to results", () => {
            this.selected = undefined;
            this.render(true);
          }),
        );
    } else {
      shortestPathFigure(left, {
        graph: this.graph,
        live: this.live,
        question: this.question,
        result: this.result,
      });
      this.results(left);
    }
    left.append(warning(this.graph));
    content.append(left, this.evidenceAside());
  }
  private evidenceIntro(): HTMLElement {
    const selected = this.selected;
    const title = selected
      ? "Why can this app reach Full Disk Access?"
      : this.question === "100"
        ? "Which recommendations need attention?"
        : "What does the loaded evidence show?";
    return intro(
      title,
      selected
        ? `Inspect the recorded facts and modeled relationships for ${nodeName(selected)}. This explains an exposure, not confirmation of compromise.`
        : questionLead(this.question),
    );
  }
  private evidenceAside(): HTMLElement {
    return renderEvidenceAside({
      graph: this.graph,
      live: this.live,
      selected: this.selected,
      advice: this.advice,
      adviceError: this.adviceError,
      retryAdvice: () => void this.loadAdvice(),
    });
  }
  private results(parent: HTMLElement): void {
    renderResults(parent, {
      graph: this.graph,
      live: this.live,
      result: this.result,
      select: (node) => {
        this.selected = node;
        this.advice = undefined;
        this.adviceError = "";
        this.render(true);
        void this.loadAdvice();
      },
      inspect: (node) => {
        this.controller.actions.transitionWorkspace(this.controller, "graph", true);
        this.controller.actions.inspectNode(this.controller, node.id);
        this.controller.actions.revealNode(this.controller, node.id);
      },
    });
  }
  private currentAdvice(generation: number, selected: ViewerNode): boolean {
    return generation === this.generation && this.selected === selected;
  }
  private async loadAdvice(): Promise<void> {
    if (!this.live) return;
    if (!this.selected) return;
    const selected = this.selected;
    const generation = this.generation;
    this.adviceError = "";
    this.render();
    try {
      const result = await this.query("101", { bundle_id: value(selected.properties.bundle_id) });
      if (!this.currentAdvice(generation, selected)) return;
      this.advice = result.rows.map((row, index) => ({
        id: `advice-${index}`,
        kind: "Recommendation",
        x: 0,
        y: 0,
        properties: {
          key: row.recommendation_key,
          text: row.recommendation,
          priority: row.priority,
        },
      }));
      if (result.truncated)
        this.adviceError =
          "Recommendations were truncated. Use Queries to inspect the bounded query results.";
    } catch (error) {
      if (this.currentAdvice(generation, selected))
        this.adviceError = `Recommendations unavailable: ${errorMessage(error)}`;
    }
    this.renderAdvice(generation);
  }
  private renderAdvice(generation: number): void {
    if (generation === this.generation && this.stage === "evidence") this.render();
  }
  private report(content: HTMLElement): void {
    const self = this;
    renderReport(content, {
      live: this.live,
      graph: this.graph,
      selected: this.selected,
      busy: this.busy !== null,
      get format() {
        return self.format;
      },
      set format(value) {
        self.format = value;
      },
      get filename() {
        return self.filename;
      },
      set filename(value) {
        self.filename = value;
      },
      render: () => this.render(),
    });
  }
  private async exportReport(): Promise<void> {
    if (this.busy) return;
    if (!validFilename(this.filename)) {
      this.failed = {
        task: "report",
        message: "Enter a filename without directory separators or control characters.",
      };
      this.render();
      return;
    }
    this.busy = "report";
    this.failed = null;
    this.unseen = null;
    this.render();
    const generation = this.generation;
    try {
      const blob = await prepareReport(this.controller, this.format);
      if (generation !== this.generation) return;
      this.completeDownload(blob);
    } catch (error) {
      if (generation === this.generation)
        this.failed = {
          task: "report",
          message: `Report generation failed: ${errorMessage(error)}`,
        };
    } finally {
      if (generation === this.generation) {
        this.busy = null;
        this.render(this.isOpen("report"));
      }
    }
  }
  private completeDownload(blob: Blob): void {
    if (this.downloadUrl) URL.revokeObjectURL(this.downloadUrl);
    this.downloadUrl = URL.createObjectURL(blob);
    const extension = this.format === "html" ? ".html" : ".md";
    this.filename = this.filename.replace(/\.(md|html)$/i, "") + extension;
    this.download();
    this.arrive("report", "complete");
  }
  private download(): void {
    const link = el("a", { href: this.downloadUrl, download: this.filename });
    document.body.append(link);
    link.click();
    link.remove();
  }
  private complete(content: HTMLElement): void {
    content.append(
      intro(
        this.live ? "Assessment report download started" : "Snapshot summary download started",
        "Your browser chooses where the file goes and whether it finishes. The recommendations below still need someone to review and act on them.",
      ),
      facts([
        ["File", this.filename],
        ["Location", "Browser download destination · disk write not verified"],
        ["Format", this.format === "html" ? "HTML" : "Markdown"],
        ["Scope", this.live ? "Current loaded graph assessment" : "Local viewer snapshot summary"],
        ["Source scan", scopeMetadata(this.graph).collected],
      ]),
      warning(this.graph),
      heading("Recommendations still require review"),
      recommendationList(
        this.selected
          ? (this.advice ?? recommendations(this.graph, this.selected.id))
          : recommendations(this.graph),
      ),
      para("No host settings were changed", "folio-code"),
    );
  }
  /** The way back to a result that is still valid; nothing when no question has run. */
  private evidenceLink(): HTMLButtonElement[] {
    if (!this.result) return [];
    const back = button("Return to evidence", () => this.open("overview", "evidence"));
    back.disabled = this.busy !== null;
    return [back];
  }
  private footerActions(): HTMLButtonElement[] {
    if (this.stage === "evidence")
      return [
        button("Back to questions", () => this.go("scope")),
        button("Prepare report", () => this.open("report", "report"), true),
      ];
    if (this.stage === "report") {
      const generate = button(this.generateLabel(), () => void this.exportReport(), true);
      generate.disabled = this.busy !== null || !this.graph.nodes.length;
      return [...this.evidenceLink(), generate];
    }
    if (this.stage === "complete")
      return [...this.evidenceLink(), button("Download again", () => this.download(), true)];
    const run = button(this.runLabel(), () => void this.run(), true);
    run.disabled = this.busy !== null || (!this.live && !this.graph.nodes.length);
    return [...this.evidenceLink(), run];
  }
  private runLabel(): string {
    if (this.busy === "report") return "Report in progress…";
    if (this.busy) return this.live ? "Running read-only query…" : "Inspecting snapshot…";
    return this.live ? "Run selected query" : "Inspect snapshot";
  }
  private generateLabel(): string {
    if (this.busy === "query") return "Query in progress…";
    if (this.busy) return "Generating report…";
    return this.live ? "Generate report" : "Generate snapshot summary";
  }
  private footer(): HTMLElement {
    return el("footer", { class: "folio-footer" }, [
      para(
        this.live
          ? "Loopback session · 127.0.0.1"
          : "Offline snapshot · nothing leaves this browser",
      ),
      para("Modeled exposure, not a confirmed compromise"),
      ...this.footerActions(),
    ]);
  }
}
