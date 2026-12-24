#!/usr/bin/env python3
"""Compare the copies of design tokens and wordmark with their source, and check contrast.

Each component builds on its own, so the reports, the Neo4j Browser guide and the diagrams
repeat values from ``graph/viewer/css/tokens.css`` and paths from ``docs/assets/brand``.
"""

from __future__ import annotations

import ast
import re
import runpy
import sys
from pathlib import Path
from urllib.parse import quote


ROOT = Path(__file__).resolve().parent.parent
BRAND = ROOT / "docs/assets/brand"
VIEWER = ROOT / "graph/viewer"
GRAPH = ROOT / "graph/src/rootstock_graph"
GRAPH_STYLE = GRAPH / "report_style.py"
CVE_STYLE = ROOT / "modules/cve-scan/src/cve_scan/report_style.py"
TEMPLATE = GRAPH / "resources/viewer/viewer_template.html"

DARK_MEDIA = "(prefers-color-scheme: dark)"
HEX_COLOR = re.compile(r"#[0-9a-fA-F]{3,8}\b")
Tokens = dict[str, str]

TEXT_GROUNDS = ("ink", "pane-raised", "pane-selected")
# Foreground, grounds and the least contrast: 4.5 for text, 3 for controls and graph marks.
CONTRAST = (
    (("text", "muted"), TEXT_GROUNDS, 4.5),
    (("subtle",), ("ink", "pane-raised"), 4.5),
    (("critical", "high", "medium", "low", "verified", "annotation"), ("ink", "ink-deep"), 4.5),
    (("on-severity",), ("critical", "high", "medium", "low", "info", "annotation"), 4.5),
    (("on-action",), ("action", "action-strong"), 4.5),
    (("rule-strong", "focus-ring"), ("ink", "pane-raised"), 3.0),
    (("edge", "edge-faint"), ("ink-deep",), 3.0),
)


def declarations(block: str, prefix: str = "") -> Tokens:
    """Custom properties of one rule, with whitespace folded."""
    pairs = re.findall(rf"--{prefix}([\w-]+):\s*([^;]+);", block)
    return {name: " ".join(value.split()) for name, value in pairs}


def rules(css: str, selector: str) -> list[str]:
    """The bodies of all rules that have exactly this selector."""
    return re.findall(rf"(?:^|[{{}}\n;/])\s*{re.escape(selector)}\s*\{{([^}}]*)\}}", css)


def themes(css: str, selector: str, prefix: str = "") -> tuple[Tokens, Tokens]:
    """Light tokens, and the ones that the dark media query replaces."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    head, _, tail = css.partition(DARK_MEDIA)
    light, dark = rules(head, selector), re.search(r"\{[^{]*\{([^}]*)\}", tail)
    if not light or not dark:
        raise ValueError(f"no light and dark rule for {selector}")
    return declarations(light[0], prefix), declarations(dark.group(1), prefix)


def uncovered(name: str, css: str, tokens: tuple[Tokens, Tokens], source: tuple[Tokens, Tokens]):
    """Tokens a copy forgets: used but not declared, without their dark value, or set twice."""
    (light, dark), (source_light, source_dark) = tokens, source
    used = set(re.findall(r"var\(--(?:rs-)?([\w-]+)", css))
    problems = [
        f"{name}: --{token} is used but not declared" for token in sorted(used - set(light))
    ]
    problems += [
        f"{name}: --{token} has no dark value"
        for token in light
        if token not in dark and source_dark.get(token, source_light.get(token)) != light[token]
    ]
    if len(re.findall(r"--[\w-]+:\s", css)) != len(light) + len(dark):
        problems.append(f"{name}: tokens are declared outside the light and the dark rule")
    return problems


def differences(name: str, copy: Tokens, source: Tokens) -> list[str]:
    return [
        f"{name}: --{token} is {value}, tokens.css has {source.get(token, 'no such token')}"
        for token, value in copy.items()
        if source.get(token) != value
    ]


def luminance(color: str) -> float:
    channels = (int(color[i : i + 2], 16) / 255 for i in (1, 3, 5))
    linear = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(first: str, second: str) -> float:
    high, low = sorted((luminance(first), luminance(second)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def check_contrast(theme: str, tokens: Tokens) -> list[str]:
    pairs = (
        (front, ground, least)
        for fronts, grounds, least in CONTRAST
        for front in fronts
        for ground in grounds
    )
    named = {token for fronts, grounds, _ in CONTRAST for token in (*fronts, *grounds)}
    unusable = [t for t in sorted(named) if not re.fullmatch(r"#[0-9a-fA-F]{6}", tokens.get(t, ""))]
    if unusable:
        return [f"{theme}: --{token} must be a six-digit hex colour" for token in unusable]
    return [
        f"{theme}: --{front} on --{ground} has contrast {ratio:.2f}, needs {least}"
        for front, ground, least in pairs
        if (ratio := contrast(tokens[front], tokens[ground])) < least
    ]


def check_reports(light: Tokens, dark: Tokens) -> list[str]:
    """The three report styles are one text, and its tokens come from the viewer."""
    css = runpy.run_path(str(GRAPH_STYLE))["REPORT_CSS"]
    typescript = (VIEWER / "src/report-style.ts").read_text(encoding="utf-8")
    copies = {
        "cve_scan/report_style.py": runpy.run_path(str(CVE_STYLE))["REPORT_CSS"],
        "viewer/src/report-style.ts": typescript.partition("`")[2].rpartition("`")[0],
    }
    problems = [
        f"{name}: the base styles differ from rootstock_graph/report_style.py"
        for name, copy in copies.items()
        if copy != css
    ]
    report_light, report_dark = themes(css, ":root")
    problems += uncovered("report styles", css, (report_light, report_dark), (light, dark))
    loose = HEX_COLOR.findall(re.sub(r"--[\w-]+:[^;]+;", "", css))
    problems += [f"report styles: {color} is set without a token" for color in loose]
    problems += differences("report styles (light)", report_light, light)
    return problems + differences("report styles (dark)", report_dark, {**light, **dark})


def check_guide(light: Tokens, dark: Tokens) -> list[str]:
    guide = (ROOT / "graph/browser/rootstock-guide.html").read_text(encoding="utf-8")
    guide_light, guide_dark = themes(guide, ".guide", "rs-")
    name = "rootstock-guide.html"
    problems = uncovered(name, guide, (guide_light, guide_dark), (light, dark))
    problems += differences(f"{name} (light)", guide_light, light)
    return problems + differences(f"{name} (dark)", guide_dark, dark)


def check_neo4j_style(light: Tokens) -> list[str]:
    """Violet marks exactly the inferred relationships, and no kind borrows an evidence colour."""
    grass = (ROOT / "graph/browser/rootstock-style.grass").read_text(encoding="utf-8")
    rules_by_name = re.findall(r"^([\w.]+) \{([^}]*)\}", grass, re.MULTILINE)
    found = {name: re.search(r"^\s*color: (#\w+);", body, re.M) for name, body in rules_by_name}
    colors = {name: match.group(1) for name, match in found.items() if match}
    module = ast.parse((GRAPH / "reporting/report_diagram_common.py").read_text(encoding="utf-8"))
    inferred = next(
        ast.literal_eval(node.value)
        for node in module.body
        if isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "INFERRED_RELS"
    )
    violet = {
        name.partition(".")[2] for name, color in colors.items() if color == light["annotation"]
    }
    evidence = {light[t] for t in ("critical", "high", "medium", "low", "verified", "annotation")}
    problems = [
        f"rootstock-style.grass: {name} is not marked as inferred like in INFERRED_RELS"
        for name in sorted(violet ^ inferred)
    ]
    return problems + [
        f"rootstock-style.grass: {name} uses the evidence colour {color}"
        for name, color in colors.items()
        if name.startswith("node") and color in evidence
    ]


def check_colors_in_code(light: Tokens) -> list[str]:
    """Diagrams use token values only, and canvas fallbacks repeat the light theme."""
    problems = []
    for name in ("report_graphviz.py", "report_diagrams.py"):
        source = (GRAPH / "reporting" / name).read_text(encoding="utf-8")
        unknown = set(HEX_COLOR.findall(source)) - set(light.values())
        problems += [f"{name}: {color} is not a light token" for color in sorted(unknown)]
    for path in sorted((VIEWER / "src").glob("*.ts")):
        source = path.read_text(encoding="utf-8")
        for token, color in re.findall(r'"--([\w-]+)",\s*"(#[0-9a-fA-F]+)"', source):
            problems += differences(
                path.name, {token: color}, {**light, "path": light["annotation"]}
            )
    return problems


def svg_path(svg: str) -> str:
    found = re.search(r'<path[^>]*\sd="([^"]+)"', svg)
    return found.group(1) if found else ""


def check_brand() -> list[str]:
    wordmark = svg_path((BRAND / "wordmark.svg").read_text(encoding="utf-8"))
    template = TEMPLATE.read_text(encoding="utf-8")
    header = template[template.index('<svg class="brand"') :]
    copies = {
        "wordmark-dark.svg": (BRAND / "wordmark-dark.svg").read_text(encoding="utf-8"),
        "viewer_template.html": header,
        "rootstock_graph/report_style.py": runpy.run_path(str(GRAPH_STYLE))["_WORDMARK"],
        "cve_scan/report_style.py": runpy.run_path(str(CVE_STYLE))["_WORDMARK"],
    }
    problems = [
        f"{name}: the wordmark differs from docs/assets/brand/wordmark.svg"
        for name, svg in copies.items()
        if not wordmark or svg_path(svg) != wordmark
    ]
    favicon = (BRAND / "favicon.svg").read_text(encoding="utf-8").strip()
    # quote() then leaves the same characters alone as encodeURIComponent.
    icon = quote(favicon, safe="!*'()~")
    if f'href="data:image/svg+xml,{icon}"' not in template:
        problems.append("viewer_template.html: the icon differs from docs/assets/brand/favicon.svg")
    return problems


def main() -> int:
    css = (VIEWER / "css/tokens.css").read_text(encoding="utf-8")
    light, dark = themes(css, ":root")
    chosen = declarations(rules(css, ':root[data-theme="dark"]')[0])
    problems = [] if chosen == dark else ["tokens.css: the two dark blocks differ"]
    problems += check_contrast("light", light)
    problems += check_contrast("dark", {**light, **dark})
    problems += check_reports(light, dark)
    problems += check_guide(light, dark)
    problems += check_neo4j_style(light)
    problems += check_colors_in_code(light)
    problems += check_brand()
    for problem in problems:
        print(f"ERROR: {problem}", file=sys.stderr)
    if not problems:
        print("Design copies match their source and every checked pair has enough contrast.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
