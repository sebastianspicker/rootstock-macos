"""Look of the HTML reports: tokens, base styles and wordmark from DESIGN.md.

The graph and investigation reports share this module. cve-scan and the viewer export carry
their own copy of the base styles, because each component builds on its own.
``scripts/check-design-copies.py`` fails when the copies differ.
"""

from __future__ import annotations

REPORT_CSS = """/* report base: start */
:root {
  color-scheme: light;
  --ink: #ffffff;
  --pane-raised: #f4f4f4;
  --hover: rgba(0, 0, 0, 0.05);
  --text: #111111;
  --muted: #4a4a4a;
  --subtle: #666666;
  --rule: #dcdcdc;
  --rule-strong: #7a7a7a;
  --focus-ring: #111111;
  --critical: #b4123a;
  --high: #c2410c;
  --medium: #8f6a00;
  --low: #0e7490;
  --on-severity: #ffffff;
  --hatch: repeating-linear-gradient(135deg, var(--text) 0 1.5px, transparent 1.5px 5px);
  --font-ui:
    -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: "SF Mono", ui-monospace, Menlo, Consolas, "Liberation Mono", monospace;
}
@media screen and (prefers-color-scheme: dark) {
  :root {
    color-scheme: dark;
    --ink: #111111;
    --pane-raised: #1c1c1c;
    --hover: rgba(255, 255, 255, 0.07);
    --text: #f2f2f2;
    --muted: #b8b8b8;
    --subtle: #999999;
    --rule: #303030;
    --rule-strong: #808080;
    --focus-ring: #f2f2f2;
    --critical: #ff5c7c;
    --high: #ff8f4d;
    --medium: #e8c547;
    --low: #4fc3d9;
    --on-severity: #111111;
  }
}
* { box-sizing: border-box; }
body {
  max-width: 1120px;
  margin: 0 auto;
  padding: 0 24px 48px;
  background: var(--ink);
  color: var(--text);
  font: 14px/1.55 var(--font-ui);
  -webkit-font-smoothing: antialiased;
  overflow-wrap: anywhere;
}
.report-bar {
  display: flex;
  align-items: center;
  gap: 16px;
  min-height: 52px;
  border-bottom: 1px solid var(--rule);
}
.report-bar svg { flex: none; width: 113px; height: 18px; fill: currentColor; }
.report-bar span { color: var(--subtle); font-size: 13px; }
h1 {
  margin: 32px 0 12px;
  font-size: 26px;
  font-weight: 600;
  line-height: 1.2;
  letter-spacing: -0.01em;
}
h2 { margin: 40px 0 12px; font-size: 18px; font-weight: 600; line-height: 1.3; }
h3 { margin: 24px 0 6px; font-size: 14px; font-weight: 600; line-height: 1.4; }
h4 { margin: 16px 0 4px; color: var(--subtle); font-size: 12px; font-weight: 500; }
p { max-width: 80ch; margin: 8px 0; }
a { color: var(--text); text-decoration-thickness: 1px; text-underline-offset: 3px; }
:focus-visible { outline: 2px solid var(--focus-ring); outline-offset: 2px; }
ul, ol { margin: 8px 0; padding-left: 22px; }
ul { list-style: square; }
li { margin: 4px 0; }
code, pre { font: 12px/1.5 var(--font-mono); }
code { padding: 1px 4px; background: var(--pane-raised); }
pre { padding: 12px; overflow-x: auto; background: var(--pane-raised); white-space: pre-wrap; }
pre code, td code { padding: 0; background: none; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); margin: 12px 0; }
dt, dd { margin: 0; padding: 7px 0; border-bottom: 1px solid var(--rule); }
dt { padding-right: 32px; color: var(--subtle); font: 500 12px/20px var(--font-ui); }
dd { font: 13px/20px var(--font-mono); }
dl > :is(dt, dd):first-of-type { border-top: 1px solid var(--text); }
.table-scroll { margin: 12px 0; overflow-x: auto; }
figure { margin: 0; }
caption, figcaption { padding-bottom: 6px; color: var(--muted); font-size: 13px; text-align: left; }
table {
  width: 100%;
  min-width: 560px;
  border-collapse: collapse;
  font-size: 13px;
  font-variant-numeric: tabular-nums;
}
th, td {
  padding: 8px 16px 8px 0;
  border-bottom: 1px solid var(--rule);
  text-align: left;
  vertical-align: top;
}
thead th {
  border-bottom-color: var(--text);
  color: var(--subtle);
  font-size: 12px;
  font-weight: 500;
}
tbody th { font-weight: 600; }
.muted { color: var(--muted); }
.severity {
  display: inline-block;
  padding: 0 6px;
  border: 1px solid var(--rule-strong);
  border-radius: 2px;
  color: var(--muted);
  font: 700 12px/18px var(--font-ui);
  text-transform: uppercase;
}
.severity:is(.critical, .high, .medium, .low) {
  border-color: transparent;
  color: var(--on-severity);
}
.severity.critical { background: var(--critical); }
.severity.high { background: var(--high); }
.severity.medium { background: var(--medium); }
.severity.low { background: var(--low); }
blockquote {
  margin: 16px 0;
  padding: 2px 0 2px 16px;
  border-left: 1px solid var(--rule-strong);
  color: var(--muted);
}
.gap {
  position: relative;
  margin: 16px 0;
  padding: 2px 0 2px 24px;
  border: 0;
  color: var(--text);
}
.gap::before {
  content: "";
  position: absolute;
  inset: 0 auto 0 0;
  width: 8px;
  background: var(--hatch);
}
.report-footer {
  margin-top: 48px;
  padding-top: 12px;
  border-top: 1px solid var(--rule);
  color: var(--subtle);
  font-size: 12px;
}
@media (max-width: 640px) {
  body { padding-inline: 16px; }
  dl { grid-template-columns: minmax(0, 1fr); }
  dt { padding-bottom: 0; border-bottom: 0; }
  dd { padding-top: 0; }
  dl > dd:first-of-type { border-top: 0; }
}
@media print {
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { max-width: none; padding: 0; }
  .table-scroll { overflow: visible; }
  h2, h3 { break-after: avoid; }
  tr, li, dt, dd { break-inside: avoid; }
}
/* report base: end */"""

_WORDMARK = (
    '<svg viewBox="0 0 1024 163" role="img" aria-label="Rootstock"><path d="'
    "M0 160V44L31 74V160ZM22 44H98V73H50ZM170 163Q151 163 138 156Q125 150 118 136Q111 122"
    " 111 102Q111 81 118 68Q125 54 138 48Q151 41 170 41Q190 41 203 48Q216 54 223 68Q230 8"
    "1 230 102Q230 122 223 136Q216 150 203 156Q190 163 170 163ZM170 139Q180 139 187 135Q1"
    "93 131 195 124Q198 116 198 105V99Q198 88 195 80Q193 72 187 69Q180 65 170 65Q160 65 1"
    "54 69Q148 72 145 80Q142 88 142 99V105Q142 116 145 124Q148 131 154 135Q160 139 170 13"
    "9ZM304 163Q285 163 272 156Q259 150 252 136Q245 122 245 102Q245 81 252 68Q259 54 272 "
    "48Q285 41 304 41Q324 41 337 48Q350 54 357 68Q364 81 364 102Q364 122 357 136Q350 150 "
    "337 156Q324 163 304 163ZM304 139Q315 139 321 135Q327 131 330 124Q332 116 332 105V99Q"
    "332 88 330 80Q327 72 321 69Q315 65 304 65Q294 65 288 69Q282 72 279 80Q277 88 277 99V"
    "105Q277 116 279 124Q282 131 288 135Q294 139 304 139ZM420 163Q409 163 402 159Q395 155"
    " 392 148Q389 141 389 133V67H374V44H390L396 11H420V44H441V67H420V128Q420 133 422 136Q"
    "424 139 430 139H441V159Q438 160 435 161Q431 162 427 162Q423 163 420 163ZM506 163Q494"
    " 163 485 160Q475 157 468 153Q461 148 457 141Q454 135 454 126Q454 125 454 124Q454 124"
    " 454 123H484Q484 124 484 124Q484 124 484 125Q484 130 487 134Q491 137 496 139Q501 140"
    " 507 140Q513 140 518 139Q523 138 526 136Q529 133 529 129Q529 124 525 121Q521 118 514"
    " 116Q507 114 499 112Q491 110 484 108Q476 106 470 102Q464 98 460 92Q456 86 456 77Q456"
    " 68 460 61Q464 54 471 50Q478 45 488 43Q497 41 508 41Q518 41 527 43Q536 45 542 49Q549"
    " 53 553 60Q557 66 557 73Q557 75 557 76Q557 77 556 78H527V76Q527 72 525 69Q522 67 518"
    " 65Q513 63 507 63Q502 63 499 64Q495 65 492 66Q490 67 488 69Q487 71 487 74Q487 78 490"
    " 80Q493 82 498 84Q504 85 510 87Q518 89 527 91Q536 93 543 97Q551 101 555 107Q560 114 "
    "560 125Q560 135 556 143Q552 150 544 154Q537 159 527 161Q518 163 506 163ZM616 163Q605"
    " 163 598 159Q591 155 588 148Q585 141 585 133V67H570V44H586L591 11H615V44H637V67H615V"
    "128Q615 133 618 136Q620 139 626 139H637V159Q634 160 630 161Q627 162 623 162Q619 163 "
    "616 163ZM709 163Q690 163 676 156Q663 150 656 136Q649 122 649 102Q649 81 656 68Q663 5"
    "4 676 48Q690 41 709 41Q728 41 741 48Q754 54 761 68Q768 81 768 102Q768 122 761 136Q75"
    "4 150 741 156Q728 163 709 163ZM709 139Q719 139 725 135Q731 131 734 124Q737 116 737 1"
    "05V99Q737 88 734 80Q731 72 725 69Q719 65 709 65Q699 65 693 69Q687 72 684 80Q681 88 6"
    "81 99V105Q681 116 684 124Q687 131 693 135Q699 139 709 139ZM840 163Q822 163 809 156Q7"
    "97 150 790 136Q784 122 784 102Q784 81 790 68Q797 54 809 48Q822 41 840 41Q852 41 862 "
    "44Q871 47 879 53Q886 59 889 67Q893 76 893 88H862Q862 80 860 75Q857 70 852 67Q847 65 "
    "840 65Q831 65 826 69Q820 72 817 80Q815 88 815 99V105Q815 116 817 124Q820 131 826 135"
    "Q832 139 841 139Q849 139 853 136Q858 134 861 128Q864 123 864 116H893Q893 127 889 136"
    "Q886 145 879 150Q872 156 862 160Q852 163 840 163ZM915 160V0H945V92L986 44H1022L982 8"
    "9L1024 160H989L962 111L945 127V160Z"
    '"/></svg>'
)


def report_bar(kind: str) -> str:
    """The wordmark with the report kind; ``kind`` is fixed text, never evidence."""
    return f'<div class="report-bar">{_WORDMARK}<span>{kind}</span></div>'
