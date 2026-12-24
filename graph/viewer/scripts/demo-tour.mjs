/** Screenshot captions shared by the Pages builder and capture command. */
export const tourSteps = [
  {
    file: "scope.png",
    title: "Choose a question",
    text: "Check the source and the collection warning, pick a security question, then select Inspect snapshot. The demo reads its bundled data in the browser.",
    alt: "Scope screen with synthetic source metadata, a collection warning, and the list of security questions",
  },
  {
    file: "evidence.png",
    title: "Read the evidence",
    text: "The modeled injection path leads to Fixture Notes and its recorded Full Disk Access grant. Recorded values and inferred relationships are marked separately, next to the recommendations.",
    alt: "Fixture Notes evidence showing a modeled injection path, Full Disk Access grant, and recommendations",
  },
  {
    file: "report.png",
    title: "Export a summary",
    text: "Prepare report downloads a Markdown or HTML summary of the loaded snapshot. The full assessment report needs the local Neo4j workflow.",
    alt: "Snapshot summary screen with Markdown and HTML options, filename, and included context",
  },
  {
    file: "graph.png",
    title: "Explore the graph",
    text: "Graph shows every node with its kind code and severity. Search or filter nodes, open the evidence, or trace a route between two endpoints in Paths. Saved Cypher queries need a live local session.",
    alt: "Interactive synthetic graph with node filters, search, and an evidence inspector",
  },
];

/** Layout for the tour only; everything else comes from the viewer's own stylesheet. */
const tourCss = `
.tour-content { grid-template-columns: minmax(0, 1fr); }
.tour-step { margin: var(--space-5) 0 0; padding: var(--space-6) 0; border-top: 1px solid var(--rule); }
.tour-step figcaption p { max-width: 75ch; margin-top: var(--space-1); color: var(--muted); }
.tour-step img {
  display: block;
  width: 100%;
  height: auto;
  margin-top: var(--space-4);
  border: 1px solid var(--rule-strong);
}
`;

function escapeHtml(text) {
  return text.replace(/[&<>"]/g, (character) => `&#${character.charCodeAt(0)};`);
}

function renderStep(step, index) {
  const id = step.file.replace(".png", "");
  return `<figure class="tour-step" id="${id}">
<figcaption><h2>${index + 1}. ${escapeHtml(step.title)}</h2><p>${escapeHtml(step.text)}</p></figcaption>
<a href="screenshots/${step.file}" aria-label="View full-size capture: ${escapeHtml(step.title)}"><img src="screenshots/${step.file}" alt="${step.alt}" width="1440" height="1050" loading="lazy"></a>
</figure>`;
}

/** Takes one tag out of the viewer template, so the brand is drawn in a single place. */
function templatePart(template, pattern) {
  const match = template.match(pattern);
  if (!match) throw new Error(`viewer template has no ${pattern}`);
  return match[0];
}

/** Renders tour.html with the viewer's stylesheet, icon and wordmark so it matches the product. */
export function renderTour(viewerCss, template) {
  return `<!doctype html>
<html lang="en">
<head>
${templatePart(template, /<link rel="icon"[^>]*>/)}
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Screenshots of the Rootstock evidence viewer using synthetic data.">
<title>Rootstock - Screenshot tour</title>
<style>
${viewerCss}
${tourCss}
</style>
</head>
<body class="page-view">
<div id="app">
<header id="status-bar">
${templatePart(template, /<svg class="brand".*?<\/svg>/s)}
<div class="status-group">
<span class="status-chip">Synthetic data</span>
<a href="./">Open the demo</a>
</div>
</header>
<div id="evidence-folio">
<main class="folio-content tour-content">
<section class="folio-main-column">
<header class="folio-intro">
<h1>Screenshot tour</h1>
<p class="folio-lead">Rootstock collects macOS security metadata, builds a graph in Neo4j, and shows the evidence in this viewer. These captures use a fictional dataset. The demo scans no host and connects to no database.</p>
</header>
${tourSteps.map(renderStep).join("\n")}
</section>
</main>
<footer class="folio-footer">
<p>Synthetic data · nothing leaves this browser</p>
<p>Modeled exposure, not a confirmed compromise</p>
</footer>
</div>
</div>
</body>
</html>
`;
}
