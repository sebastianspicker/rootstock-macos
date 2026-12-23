"""opengraph_bloodhound.py - Rewrite an OpenGraph export into BloodHound's ingest format.

See https://bloodhound.specterops.io/opengraph/developer/nodes and /edges.
"""

from __future__ import annotations

import math

# BloodHound sets these itself.
_RESERVED = frozenset({"objectid", "lastseen"})


def to_bloodhound(data: dict) -> dict:
    """Convert ``build_opengraph`` output; the viewer keeps reading the original."""
    return {
        "metadata": {"source_kind": data["metadata"]["source_kind"]},
        "graph": {
            "nodes": [_node(node) for node in data["graph"]["nodes"]],
            # BloodHound has no denied edge: a denied grant would read as a usable right.
            "edges": [
                _edge(edge)
                for edge in data["graph"]["edges"]
                if edge["properties"].get("allowed") is not False
                or edge["kind"] != "rs_HasTCCGrant"
            ],
        },
    }


def _node(node: dict) -> dict:
    properties = _properties(node["properties"])
    properties.setdefault("name", node["label"])
    return {"id": node["id"], "kinds": [node["kind"]], "properties": properties}


def _edge(edge: dict) -> dict:
    return {
        "kind": edge["kind"],
        "start": {"value": edge["source"]},
        "end": {"value": edge["target"]},
        "properties": _properties(edge["properties"]),
    }


def _properties(values: dict) -> dict:
    """Lower-case names and primitive values; missing values are left out."""
    return {
        key.lower(): value
        for key, value in values.items()
        if not key.startswith("_")
        and key.lower() not in _RESERVED
        and value is not None
        and not (isinstance(value, float) and not math.isfinite(value))
    }
