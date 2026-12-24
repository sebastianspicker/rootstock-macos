# Interface design

Rootstock is a security assessment instrument. Its interfaces are black, white and
neutral grey. Colour appears only where it carries evidence: a severity, a passed
check, or a relationship that was inferred. If something on screen has a hue, it says
something about the Mac.

This document applies to every rendered surface: the viewer, the snapshot summary
export, the PNG export, the graph, investigation and CVE HTML reports, the diagrams
and the Pages demo and screenshot tour. See
[Frontend and report interface](docs/frontend.md) for behaviour and
[Screenshot capture](docs/screenshots.md) for reproducible examples.

## Who it is for

1. **Assessors and macOS security researchers** work in the terminal and Neo4j. They
   need density, exact identifiers and keyboard access.
2. **Mac administrators and incident responders** go from a finding to its evidence to
   a fix, often through an HTML report.
3. **Report recipients** never open the tool. They read a light page or a printout.

## Principles

- **Evidence first.** Every screen shows the source, collection time and any
  collection gaps. Recorded facts, inferred relationships and missing evidence stay
  visually distinct. A modeled path shows preconditions. It does not establish
  compromise.
- **Colour only for evidence.** Actions, links, focus, selection, the brand and node
  kinds have no hue.
- **Never colour alone.** Severity always carries its word. Observed is a solid line,
  inferred a dashed line, not collected a dotted line, each with its word.
- **Rules instead of boxes.** Horizontal rules, size and weight set the hierarchy. A
  border around a group needs a reason, such as an input or a floating layer.
- **Plain technical language.** Name things the way a scanner does: scan, snapshot,
  finding, evidence, path, report. No metaphors and no slogans.

## Brand

The mark is a lowercase "r" made of two pieces that meet at a 45° cut: what was
observed, and what was joined to it. The wordmark is the same cut "r" followed by
"ootstock".

| File in `docs/assets/brand/` | Use |
| --- | --- |
| `wordmark.svg`, `wordmark-dark.svg` | README header; the path is repeated in the viewer and reports |
| `mark.svg` | Square contexts such as an avatar |
| `favicon.svg` | Browser tab; embedded as a data URI |
| `social-preview.png` | Repository preview image, 1280 × 640 |

- One colour only: ink on light, light ink on dark. No gradient, outline or tint.
- Smallest height is 16px for the wordmark and the mark. Keep clear space of one stem
  width around both.
- Write the name as "Rootstock" in text. Only the wordmark is lowercase.
- Red, Blue and cve-scan use the wordmark with their product name beside it, never in
  red or blue: red means critical.
- The letters after the "r" are outlined from Archivo Bold (SIL Open Font License).
  They are drawn paths, so no font is shipped or loaded.

## Tokens

All values are CSS custom properties in `graph/viewer/css/tokens.css`. The HTML
reports repeat the values they use, because each component builds on its own.
`scripts/check-design-copies.py` fails when a copy differs from the source or a pair
misses its contrast. Canvas code reads several tokens by name, so keep the names.

| Role | Token | Light | Dark |
| --- | --- | --- | --- |
| Page ground | `--ink` | `#ffffff` | `#111111` |
| Canvas, inputs | `--ink-deep` | `#ffffff` | `#0c0c0c` |
| Panel | `--pane` | `#ffffff` | `#111111` |
| Raised strip, code | `--pane-raised` | `#f4f4f4` | `#1c1c1c` |
| Selected row | `--pane-selected` | `#e8e8e8` | `#2b2b2b` |
| Hover wash | `--hover` | `rgba(0, 0, 0, 0.05)` | `rgba(255, 255, 255, 0.07)` |
| Text | `--text` | `#111111` | `#f2f2f2` |
| Secondary text | `--muted` | `#4a4a4a` | `#b8b8b8` |
| Labels, tertiary text | `--subtle` | `#666666` | `#999999` |
| Hairline | `--rule` | `#dcdcdc` | `#303030` |
| Control border (≥ 3:1) | `--rule-strong` | `#7a7a7a` | `#808080` |
| Action fill | `--action` | `#111111` | `#f2f2f2` |
| Action hover | `--action-strong` | `#3d3d3d` | `#cfcfcf` |
| Text on action | `--on-action` | `#ffffff` | `#111111` |
| Focus ring | `--focus-ring` | `#111111` | `#f2f2f2` |
| Inferred, modeled path | `--annotation`, `--path` | `#6d28d9` | `#b392f0` |
| Inferred wash | `--annotation-dim` | `rgba(109, 40, 217, 0.07)` | `rgba(179, 146, 240, 0.12)` |
| Critical | `--critical` | `#b4123a` | `#ff5c7c` |
| High | `--high` | `#c2410c` | `#ff8f4d` |
| Medium | `--medium` | `#8f6a00` | `#e8c547` |
| Low | `--low` | `#0e7490` | `#4fc3d9` |
| Informational | `--info` | `#666666` | `#999999` |
| Verified, passing | `--verified` | `#15803d` | `#5fcf80` |
| Text on severity fill | `--on-severity` | `#ffffff` | `#111111` |
| Graph edge | `--edge` | `#555555` | `#a6a6a6` |
| Edge that cannot be traversed | `--edge-faint` | `#858585` | `#7a7a7a` |

`--hatch` is a 45° line pattern in `--text`. It marks missing evidence.

Greys have equal red, green and blue parts. Theme follows the system by default. The
theme control sets `data-theme="light"` or `data-theme="dark"` on the root element.

### Type

- `--font-ui` is the system sans, `--font-mono` the system mono. Mono is for
  identifiers, paths, timestamps, hashes, CVE IDs, relationship kinds and query text.
- Scale: `--size-1` 12px, `--size-2` 13px, `--size-3` 14px, `--size-4` 15px,
  `--size-5` 18px, `--size-6` 26px. Nothing on screen is smaller than 12px or larger
  than 26px.
- Labels are 12px, weight 500, sentence case, in `--subtle`. Only severity badges are
  uppercase.
- Counts and scores use tabular numerals.
- No serif faces, small caps, letter-spaced labels or decorative italics.

### Space, shape, elevation

- 4px spacing base, `--space-1` 4px through `--space-7` 48px.
- `--radius` is 2px everywhere.
- Panels are flat and separated by 1px rules. Tables have a strong rule under the
  header and hairlines between rows, with no outer box and no filled header.
- Only floating layers (menus, tooltips, banners) use `--shadow-float`.
- No gradients apart from the hatch, no glows, blurs or glass.

## Shell

One header and one navigation serve the whole viewer: Overview, Findings, Graph,
Paths, Queries, Report. The header is 52px tall and holds the wordmark, the
navigation, the session chips and the theme control. The current workspace has a 2px
ink underline.

- **Overview** and **Report** are pages that scroll. A scan line under the header names
  the host, the collection time and the size of the snapshot, and opens the full scan
  metadata. A sticky bar at the bottom holds the main action of the page.
- **Findings**, **Graph**, **Paths** and **Queries** are a workbench of fixed height:
  node index on the left, workspace in the middle, evidence on the right, chain of
  custody at the bottom.

## Components

- **Buttons.** Primary: `--action` fill. Secondary: `--rule-strong` border. Text
  button: underlined. Height 32px, 36px for the main action of a page.
- **Links.** `--text` with an underline.
- **Selected row.** `--pane-selected` with a 3px ink edge on the left.
- **Severity badge.** Solid fill with the word in uppercase. Informational and unscored
  have an outline or plain text.
- **Severity counts.** A square in the severity colour, the count, the word.
- **Status chip.** Plain 12px text with a border. A connected session has a green dot.
- **Gap note.** A hatched strip on the left, the label in bold, then the message. A gap
  chip has a dotted border. Gaps have no hue, because nothing was measured. A note in a
  report that only explains a section has a plain rule on the left instead.
- **Negative values** such as "disabled" are bold ink. They are facts, not severities.
- **Errors** have a 3px ink edge and say what failed. They do not borrow the critical
  colour.
- **Evidence basis marks.** Observed is a solid line in `--text`, inferred a dashed line
  in `--annotation`, not collected a dotted line in `--subtle`.
- **Modeled path.** Nodes are bordered boxes with a monospace detail line. The joining
  relationship names its kind and basis. The modeled start uses `--annotation`.

## Graph

- **Kind** is shown by shape and a two-letter code on the node. The key lists every
  code with its name. Kind has no colour in the viewer; the colours in the OpenGraph
  export are data for other tools.
- **Severity** is the fill of the node. Informational and unscored nodes have a
  neutral fill; the label names an informational one. A missing score is never shown as
  a level.
- Observed relationships are solid, inferred ones dashed violet. A modeled path is
  thicker, with numbered steps.
- Nothing covers the canvas except the path and focus banners, the tooltip and the
  context menu. The toolbar sits above the canvas. The key is in the evidence panel
  while nothing is selected, and the Key button brings it back.
- Graphviz and Mermaid diagrams use the same line rules. Which relationship types count
  as inferred is listed once for them, in `report_diagram_common.py`.
- **Exception:** Neo4j Browser styles can set neither shape nor code. There, node
  colours show the kind. They avoid the severity hues and violet. Relationships are
  violet when inferred and grey when observed, but cannot be dashed.

## Controls and copy

Name actions by their result, such as Inspect snapshot, Prepare report and
Find modeled path. Distinguish loading, empty results, filtered results,
failed requests and partial collection. State which operations need a live
connection. Keep technical details beside the evidence they explain. Never
suggest that a finding is a confirmed exploit or that a recommendation has
been applied.

## Print

Reports print on white with the light tokens. Severity fills and the hatch are kept.
Search and filter controls are hidden, and a finding does not break across pages where
it fits on one.

## Accessibility

WCAG 2.2 AA is the design target. Text meets 4.5:1, control borders and graph marks
meet 3:1 in both themes. Use semantic headings, labels, buttons and tables. Graph
selection and path construction are available through DOM controls. Preserve keyboard
focus after updates and respect reduced-motion and forced-colour preferences.
Automated checks are not proof of conformance.

## Editing the interface

Edit TypeScript in `graph/viewer/src/` and CSS in `graph/viewer/css/`, then run
from `graph/viewer`:

```sh
npm ci --ignore-scripts
npm run bundle
cd ../..
sh scripts/verify web
python3 scripts/check-design-copies.py
```

The bundle command updates the packaged assets under
`graph/src/rootstock_graph/resources/viewer/`. Do not edit generated CSS or
JavaScript directly. After a visible change, inspect the rendered flow at
desktop and 390px widths and refresh the synthetic screenshots.
