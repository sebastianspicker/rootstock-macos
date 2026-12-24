/** Look of the snapshot summary: the report styles of DESIGN.md, copied from the graph package. */

export const reportStyle = `/* report base: start */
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
/* report base: end */`;
