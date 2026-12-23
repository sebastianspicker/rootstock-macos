import { renderScope, type LoadState } from "./folio-scope";
import { renderResults, shortestPathFigure } from "./folio-results";
import { renderEvidenceAside } from "./folio-aside";
import { renderReport, prepareReport, validFilename } from "./folio-report";
/** Primary scope → evidence → report flow; graph tools remain a separate complete workspace. */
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
  isPartialCollection,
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
  themeControl,
  openGraphTools,
} from "./folio-ui";

type Stage = "scope" | "evidence" | "report" | "complete";
const instances = new WeakMap<Controller, EvidenceFolio>();
export function mountFolio(controller: Controller): void {
  const root = document.getElementById("evidence-folio");
  if (!root) return;
  const folio = new EvidenceFolio(controller, root);
  instances.set(controller, folio);
  controller.dom.themeSelect.addEventListener("change", () => folio.render());
  folio.render();
}
export function refreshFolio(controller: Controller): void {
  instances.get(controller)?.reset();
}
export function showLoadFailure(controller: Controller, message: string): void {
  instances.get(controller)?.loadFailed(message);
}

class EvidenceFolio {
  private stage: Stage = "scope";
  private question = "01";
  private selected: ViewerNode | undefined;
  private result: QueryResult | undefined;
  private advice: ViewerNode[] | undefined;
  private adviceError = "";
  private busy = false;
  private error = "";
  private load: LoadState = { message: "", announce: false, retrying: false };
  private generation = 0;
  private format: "markdown" | "html" = "markdown";
  private filename = "rootstock-assessment.md";
  private downloadUrl = "";
  constructor(
    private controller: Controller,
    private root: HTMLElement,
  ) {}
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
    this.busy = false;
    this.error = "";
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
  private go(stage: Stage): void {
    this.stage = stage;
    this.error = "";
    this.render(true);
  }
  render(focus = false): void {
    const restoreFocus = retainFolioFocus(this.root);
    this.root.replaceChildren(this.header(), this.navigation());
    const content = el("main", {
      class: `folio-content folio-${this.stage}`,
      id: "folio-main",
      "aria-busy": String(this.busy),
    });
    if (this.stage === "scope") this.scope(content);
    else if (this.stage === "evidence") this.evidence(content);
    else if (this.stage === "report") this.report(content);
    else this.complete(content);
    if (this.error)
      content.append(
        el("div", { role: "alert", class: "folio-error" }, [
          para(this.error),
          button("Retry", () => {
            if (this.stage === "report") void this.exportReport();
            else void this.run();
          }),
        ]),
      );
    this.root.append(content, this.footer());
    if (focus) {
      this.root.querySelector<HTMLElement>("h1")?.focus({ preventScroll: true });
      window.scrollTo(0, 0);
    } else restoreFocus();
  }
  private header(): HTMLElement {
    const { host, collected, source } = scopeMetadata(this.graph);
    const controls = button("Graph tools", () => openGraphTools(this.controller));
    return el("header", { class: "folio-topbar" }, [
      el("div", { class: "folio-brand" }, [
        el("span", { class: "folio-mark-r", text: "R", "aria-hidden": "true" }),
        el("span", { text: "Rootstock" }),
      ]),
      para(`${host} · ${collected}`, "folio-top-meta"),
      para(
        /synthetic|public.?demo/i.test(source)
          ? "Synthetic example"
          : this.live
            ? "Local graph"
            : "Offline snapshot",
        "folio-source-label",
      ),
      ...(isPartialCollection(this.graph)
        ? [el("span", { class: "status-chip gap", text: "Partial collection" })]
        : []),
      themeControl(this.controller),
      controls,
    ]);
  }
  private navigation(): HTMLElement {
    const stages: [Stage, string][] = [
      ["scope", "Scope"],
      ["evidence", "Evidence"],
      ["report", "Report"],
    ];
    const nav = el("nav", { class: "folio-navigation", "aria-label": "Investigation stages" });
    stages.forEach(([stage, label], index) => {
      const control = el("button", { type: "button", class: "folio-stage" }, [
        el("span", { class: "folio-stage-number", text: String(index + 1), "aria-hidden": "true" }),
        el("span", { text: label }),
      ]);
      control.addEventListener("click", () => this.go(stage));
      control.disabled = this.busy || (stage !== "scope" && !this.result);
      if (this.stage === stage || (this.stage === "complete" && stage === "report"))
        control.setAttribute("aria-current", "step");
      nav.append(control);
    });
    nav.append(
      para("Coverage: TCC · Code signing · Hardening · Injection (modeled)", "folio-coverage"),
    );
    return nav;
  }
  private scope(content: HTMLElement): void {
    renderScope(content, {
      graph: this.graph,
      live: this.live,
      busy: this.busy,
      question: this.question,
      selectQuestion: (value) => this.selectQuestion(value),
      run: () => void this.run(),
      load: this.load,
      retryLoad: () => this.retryLoad(),
    });
  }
  private selectQuestion(id: string): void {
    if (id === this.question) return;
    this.question = id;
    this.clearResult();
    this.error = "";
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
    this.busy = true;
    this.error = "";
    this.clearResult();
    this.render();
    try {
      const result = this.live
        ? await this.query(this.question)
        : localResult(this.graph, this.question);
      if (generation !== this.generation) return;
      this.result = result;
      this.stage = "evidence";
      this.selectSingleResult(result);
    } catch (error) {
      if (generation === this.generation)
        this.error = `Analysis failed: ${errorMessage(error)}. Check the local connection and retry.`;
    } finally {
      this.finishQuery(generation);
    }
  }
  private selectSingleResult(result: QueryResult): void {
    if (this.question === "01" && result.rows.length === 1)
      this.selected = matchApplication(this.graph, result.rows[0] ?? {});
  }
  private finishQuery(generation: number): void {
    if (generation !== this.generation) return;
    this.busy = false;
    this.render(true);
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
      "Step 2 of 3 · Evidence",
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
        openGraphTools(this.controller);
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
          "Recommendations were truncated. Use Graph tools to inspect the bounded query results.";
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
      busy: this.busy,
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
      this.error = "Enter a filename without directory separators or control characters.";
      this.render();
      return;
    }
    this.busy = true;
    this.error = "";
    this.render();
    const generation = this.generation;
    try {
      const blob = await prepareReport(this.controller, this.format);
      if (generation !== this.generation) return;
      this.completeDownload(blob);
    } catch (error) {
      if (generation === this.generation)
        this.error = `Report generation failed: ${errorMessage(error)}`;
    } finally {
      if (generation === this.generation) {
        this.busy = false;
        this.render(true);
      }
    }
  }
  private completeDownload(blob: Blob): void {
    if (this.downloadUrl) URL.revokeObjectURL(this.downloadUrl);
    this.downloadUrl = URL.createObjectURL(blob);
    const extension = this.format === "html" ? ".html" : ".md";
    this.filename = this.filename.replace(/\.(md|html)$/i, "") + extension;
    this.download();
    this.stage = "complete";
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
        "Receipt",
      ),
      facts(
        [
          ["File", this.filename],
          ["Location", "Browser download destination · disk write not verified"],
          ["Format", this.format === "html" ? "HTML" : "Markdown"],
          [
            "Scope",
            this.live ? "Current loaded graph assessment" : "Local viewer snapshot summary",
          ],
          ["Source scan", scopeMetadata(this.graph).collected],
        ],
        true,
      ),
      warning(this.graph),
      heading("Recommendations still require review"),
      recommendationList(
        this.selected
          ? (this.advice ?? recommendations(this.graph, this.selected.id))
          : recommendations(this.graph),
      ),
      el("div", { class: "folio-actions" }, [
        button("Download again", () => this.download(), true),
        button("Return to evidence", () => this.go("evidence")),
        para("No host settings were changed", "folio-code"),
      ]),
    );
  }
  private footer(): HTMLElement {
    const footer = el("footer", { class: "folio-footer" }, [
      para(
        this.live
          ? "Loopback session · 127.0.0.1"
          : "Offline snapshot · nothing leaves this browser",
        "folio-code",
      ),
      para("Modeled exposure, not a confirmed compromise", "folio-code"),
    ]);
    if (this.stage === "evidence")
      footer.append(
        button(
          "Prepare report",
          () => {
            if (!this.live) this.filename = "rootstock-snapshot-summary.md";
            this.go("report");
          },
          true,
        ),
      );
    if (this.stage === "report") {
      const back = button("Back to evidence", () => this.go("evidence"));
      back.disabled = this.busy;
      const generate = button(
        this.busy
          ? "Generating report…"
          : this.live
            ? "Generate report"
            : "Generate snapshot summary",
        () => void this.exportReport(),
        true,
      );
      generate.disabled = this.busy;
      footer.append(back, generate);
    }
    return footer;
  }
}
