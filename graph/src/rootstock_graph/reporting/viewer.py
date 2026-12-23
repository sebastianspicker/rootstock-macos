#!/usr/bin/env python3
"""
rootstock-graph-viewer - Generate an interactive HTML graph viewer from Rootstock OpenGraph JSON.

Reads the JSON output of opengraph_export.py and produces a self-contained HTML
file with a Canvas-based graph visualization. Pre-computes force-directed layout
positions in Python so the browser has zero physics delay.

Usage:
    rootstock-graph-viewer --input rootstock-opengraph.json --output viewer.html
    rootstock-graph-viewer --input rootstock-opengraph.json  # writes <input-stem>-viewer.html

Pipe from opengraph_export.py:
    rootstock-graph-opengraph-export --output graph.json && rootstock-graph-viewer --input graph.json

Exit code 0 on success, 1 on failure.
"""

from __future__ import annotations

import argparse
import html as html_mod
import json
import stat
import re
import sys
import time
from pathlib import Path
from typing import Literal

try:
    from importlib.resources.abc import Traversable
except ImportError:  # Python 3.10
    from importlib.abc import Traversable

from ..constants import INTERACTIVE_GRAPH_MAX_EDGES, INTERACTIVE_GRAPH_MAX_NODES
from ..ingestion.output_files import check_destination, refuse_input_overwrite, write_atomic
from ..paths import package_resource_dir
from .viewer_layout import compute_layout, graph_identifier_error

MAX_STATIC_VIEWER_BYTES = 64 * 1024 * 1024


def viewer_script_source(asset_dir: Traversable | Path | None = None) -> str:
    """Return the deterministic, self-contained TypeScript viewer bundle."""
    assets = asset_dir or package_resource_dir("viewer")
    return assets.joinpath("viewer.bundle.js").read_text(encoding="utf-8")


def _script_safe_json(value: object) -> str:
    """Serialise JSON so no string can open an HTML comment or close the inline script."""
    return (
        json.dumps(value, ensure_ascii=True)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
    )


# A large graph gets fewer iterations instead of minutes of silence.
LAYOUT_TIME_BUDGET_SECONDS = 60.0


def render_viewer_html(
    data: dict,
    *,
    title: str,
    mode: Literal["static", "live"],
    api_base_url: str = "",
) -> str:
    """Render either static or authenticated-live viewer bootstrap from one template."""
    asset_dir = package_resource_dir("viewer")
    template = asset_dir.joinpath("viewer_template.html").read_text(encoding="utf-8")
    safe_json = _script_safe_json(data)
    safe_options = _script_safe_json({"mode": mode, "apiBaseUrl": api_base_url})
    bootstrap = "RootstockViewer.mount(" + safe_json + ", " + safe_options + ");"
    replacements = {
        "VIEWER_TITLE": html_mod.escape(title),
        "VIEWER_CSS": asset_dir.joinpath("viewer.css").read_text(encoding="utf-8"),
        "VIEWER_JS": viewer_script_source(asset_dir),
        "VIEWER_BOOTSTRAP": bootstrap,
    }
    return re.sub(
        r"\{\{(VIEWER_TITLE|VIEWER_CSS|VIEWER_JS|VIEWER_BOOTSTRAP)\}\}",
        lambda match: replacements[match.group(1)],
        template,
    )


# ── CLI ─────────────────────────────────────────────────────────────────────


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate an interactive HTML viewer from Rootstock OpenGraph JSON"
    )
    parser.add_argument(
        "--input", "-i", required=True, help="OpenGraph JSON file (output of opengraph_export.py)"
    )
    parser.add_argument(
        "--output", "-o", default=None, help="Output HTML file (default: <input-stem>-viewer.html)"
    )
    return parser.parse_args()


def _load_opengraph_json(input_path: Path) -> object | None:
    """Read an untrusted regular JSON file only when it fits the static size budget."""
    if not input_path.exists():
        print(f"ERROR: File not found: {input_path}", file=sys.stderr)
        return None
    try:
        file_status = input_path.stat()
        if not stat.S_ISREG(file_status.st_mode):
            print(
                f"ERROR: Input must be a regular file: {input_path}",
                file=sys.stderr,
            )
            return None
        if file_status.st_size > MAX_STATIC_VIEWER_BYTES:
            print(
                f"ERROR: Input exceeds the static viewer limit of {MAX_STATIC_VIEWER_BYTES} bytes",
                file=sys.stderr,
            )
            return None
        return json.loads(input_path.read_text())
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as e:
        print(f"ERROR: Invalid JSON in {input_path}: {e}", file=sys.stderr)
        return None


def _graph_members(data: object) -> tuple[dict, list, list] | None:
    if not isinstance(data, dict) or not isinstance(data.get("graph"), dict):
        print("ERROR: Input does not contain an OpenGraph graph object", file=sys.stderr)
        return None
    graph = data["graph"]
    nodes, edges = graph.get("nodes"), graph.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        print(
            "ERROR: Input does not look like OpenGraph JSON "
            "(graph.nodes and graph.edges must be arrays)",
            file=sys.stderr,
        )
        return None
    return graph, nodes, edges


def _graph_fits_static_viewer(nodes: list, edges: list) -> bool:
    return len(nodes) <= INTERACTIVE_GRAPH_MAX_NODES and len(edges) <= INTERACTIVE_GRAPH_MAX_EDGES


def _validated_graph(data: object) -> dict | None:
    """Validate the bounded OpenGraph container before layout or HTML generation."""
    members = _graph_members(data)
    if members is None:
        return None
    graph, nodes, edges = members
    if not _graph_fits_static_viewer(nodes, edges):
        print(
            "ERROR: Graph exceeds the static viewer limit of "
            f"{INTERACTIVE_GRAPH_MAX_NODES} nodes and "
            f"{INTERACTIVE_GRAPH_MAX_EDGES} edges",
            file=sys.stderr,
        )
        return None
    if not all(isinstance(member, dict) for member in [*nodes, *edges]):
        print("ERROR: Graph nodes and edges must be objects", file=sys.stderr)
        return None
    identifier_error = graph_identifier_error(nodes, edges)
    if identifier_error:
        print(f"ERROR: {identifier_error}", file=sys.stderr)
        return None
    return graph


def _progress_dots(interval: float = 2.0):
    """Print a dot at most every ``interval`` seconds while the layout runs."""
    last = time.monotonic()

    def tick() -> None:
        nonlocal last
        if time.monotonic() - last >= interval:
            last = time.monotonic()
            print(".", end="", flush=True)

    return tick


def _compute_viewer_layout(graph: dict) -> tuple[int, int]:
    node_list = graph["nodes"]
    edge_list = graph["edges"]
    n_nodes = len(node_list)
    n_edges = len(edge_list)

    print(f"Computing layout for {n_nodes} nodes, {n_edges} edges...", end=" ", flush=True)
    iters = min(300, max(100, 500 - n_nodes // 10))
    compute_layout(
        node_list,
        edge_list,
        iterations=iters,
        time_budget=LAYOUT_TIME_BUDGET_SECONDS,
        on_iteration=_progress_dots(),
    )
    print("done.")
    return n_nodes, n_edges


def _viewer_output_path(input_path: Path, output: str | None) -> Path:
    if output:
        return Path(output)
    return input_path.with_name(input_path.stem + "-viewer.html")


def _viewer_html(data: dict) -> str:
    hostname = data.get("metadata", {}).get("hostname", "Graph")
    title = f"{hostname} Attack Graph"
    return render_viewer_html(data, title=title, mode="static")


def _check_viewer_output(path: Path) -> None:
    """A regular file or nothing: a link or a device is not where the graph belongs."""
    check_destination(path)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise OSError(f"Refusing to write viewer to non-regular file: {path}")


def _write_private_viewer(path: Path, content: str) -> None:
    """Write confidential graph HTML to a regular file with owner-only access."""
    _check_viewer_output(path)
    write_atomic(path, content, private=True)


def main() -> int:
    args = _parse_args()
    input_path = Path(args.input)
    data = _load_opengraph_json(input_path)
    if not isinstance(data, dict):
        return 1
    graph = _validated_graph(data)
    if graph is None:
        return 1
    output_path = _viewer_output_path(input_path, args.output)
    try:
        refuse_input_overwrite(output_path, (input_path,))
        _check_viewer_output(output_path)
        n_nodes, n_edges = _compute_viewer_layout(graph)
        _write_private_viewer(output_path, _viewer_html(data))
    except (ValueError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"Generated {output_path} ({n_nodes} nodes, {n_edges} edges)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
