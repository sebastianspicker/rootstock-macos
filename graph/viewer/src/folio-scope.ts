/** Scope and question form, kept independent of asynchronous investigation state. */
import type { GraphModel } from "./types";
import { questions } from "./folio-data";
import { el, intro, warning, para, conventions, button, hostPostureBlock } from "./folio-ui";
/** A failed graph load: announced when it happens, Retry held while the next one runs. */
export interface LoadState {
  message: string;
  announce: boolean;
  retrying: boolean;
}
interface ScopeView {
  graph: GraphModel;
  live: boolean;
  busy: boolean;
  question: string;
  selectQuestion(value: string): void;
  load: LoadState;
  retryLoad(): void;
}
export function renderScope(content: HTMLElement, view: ScopeView): void {
  const left = el("section", { class: "folio-main-column" }, [
    intro(
      "Assessment scope",
      "Verify the scan source and collection coverage, then choose the question to run against this snapshot.",
    ),
  ]);
  left.append(...loadFailure(view));
  left.append(warning(view.graph));
  const choices = el("fieldset", { class: "folio-choices" }, [
    el("legend", { text: "Choose a security question" }),
    para(
      view.live ? "Runs a packaged read-only query" : "Reads the loaded snapshot; no query runs",
      "folio-note",
    ),
  ]);
  for (const question of questions) {
    const input = el("input", { type: "radio", name: "folio-question", value: question.id });
    input.checked = view.question === question.id;
    input.disabled = view.busy;
    input.addEventListener("change", () => {
      view.selectQuestion(question.id);
    });
    choices.append(
      el("label", {}, [
        input,
        el("code", { class: "folio-qid", text: `Q${question.id}`, "aria-hidden": "true" }),
        el("span", { class: "folio-qtext" }, [
          el("span", { text: question.text }),
          el("small", { class: "folio-qhelp", text: question.answers }),
        ]),
      ]),
    );
  }
  left.append(choices);
  if (!view.graph.nodes.length)
    left.append(
      para(
        view.live
          ? "Connect to the local session and load the prepared graph before investigating."
          : "No prepared graph. Collect, import, and infer a graph, then export a viewer snapshot. Empty evidence does not establish safety.",
        "folio-note",
      ),
    );
  content.append(
    left,
    el("aside", { class: "folio-aside" }, [...hostPostureBlock(view.graph), ...conventions()]),
  );
}
function loadFailure(view: ScopeView): HTMLElement[] {
  const { message, announce, retrying } = view.load;
  if (!message) return [];
  const retry = button("Retry", view.retryLoad);
  retry.disabled = retrying;
  const box = el("div", { class: "folio-error" }, [para(message), retry]);
  if (announce) box.setAttribute("role", "alert");
  return [box];
}
