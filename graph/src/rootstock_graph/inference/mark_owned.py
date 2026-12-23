#!/usr/bin/env python3
"""
rootstock-graph-mark-owned - Mark graph nodes as "owned" (compromised) for attack path analysis.

Sets `owned: true` and `owned_at: <ISO timestamp>` on matched nodes.
Supports targeting by bundle_id, username, or label+key.

Usage:
    # Mark an app as owned
    rootstock-graph-mark-owned --bundle-id com.googlecode.iterm2

    # Mark a user as owned
    rootstock-graph-mark-owned --username admin

    # The same name on several Macs: say which one
    rootstock-graph-mark-owned --username admin --host mac-a.local

    # Mark any node by label and its key: XPC_Service by plist path, LaunchItem by
    # "<type>:<path>:<label>"; per-Mac nodes are also accepted by their node_key
    rootstock-graph-mark-owned --label XPC_Service --key /Library/LaunchDaemons/com.example.helper.plist
    rootstock-graph-mark-owned --label LaunchItem --key daemon:/Library/LaunchDaemons/com.example.daemon.plist:com.example.daemon

    # Mark multiple apps at once
    rootstock-graph-mark-owned --bundle-id com.googlecode.iterm2 com.tinyspeck.slackmacgap

Exit code 0 on success, 1 on failure.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from ..neo4j import add_neo4j_args, connect_from_args
from ..constants import terminal_safe, OWNED_PROPERTY, OWNED_AT_PROPERTY, NODE_KEY_PROPERTY
from ..host_identity import HOST_LOCAL_LABELS
from .owned_targets import (
    APP_ON_MACS,
    AmbiguousHostError,
    UnknownHostError,
    resolve_node_keys,
    resolve_one_mac,
)


# ── Marking functions ────────────────────────────────────────────────────────


def mark_by_bundle_id(
    session, bundle_ids: list[str], timestamp: str, host: str | None = None
) -> int:
    """Mark Applications by bundle_id, on every Mac or on ``host``. Returns count marked."""
    macs = resolve_one_mac(session, host)
    result = session.run(
        f"""
        UNWIND $ids AS bid
        MATCH (a:Application {{bundle_id: bid}})
        WHERE {APP_ON_MACS}
        SET a.{OWNED_PROPERTY} = true, a.{OWNED_AT_PROPERTY} = $ts
        RETURN count(a) AS n
        """,
        ids=bundle_ids,
        ts=timestamp,
        macs=macs,
    )
    return result.single()["n"]


def macs_with_apps(session, bundle_ids: list[str]) -> int:
    """On how many Macs an application with one of these bundle ids was found."""
    result = session.run(
        """
        MATCH (a:Application)-[:INSTALLED_ON]->(c:Computer)
        WHERE a.bundle_id IN $ids
        RETURN count(DISTINCT coalesce(c.host_key, c.hostname)) AS n
        """,
        ids=bundle_ids,
    )
    return result.single()["n"]


def mark_by_username(session, usernames: list[str], timestamp: str, host: str | None = None) -> int:
    """Mark User nodes as owned by username or node key. Returns count marked."""
    return _mark_host_local(session, "User", usernames, timestamp, host)


def _mark_host_local(session, label: str, keys: list[str], timestamp: str, host: str | None) -> int:
    node_keys = resolve_node_keys(session, label, keys, host)
    if not node_keys:
        return 0
    identity = "computer_key" if label == "Computer" else "node_key"
    result = session.run(
        f"""
        MATCH (n:{label})
        WHERE n.{identity} IN $node_keys
        SET n.{OWNED_PROPERTY} = true, n.{OWNED_AT_PROPERTY} = $ts
        RETURN count(n) AS n
        """,
        node_keys=node_keys,
        ts=timestamp,
    )
    return result.single()["n"]


def mark_by_label_key(
    session, label: str, keys: list[str], timestamp: str, host: str | None = None
) -> int:
    """Mark nodes by Neo4j label and their unique key property. Returns count marked."""
    key_prop = NODE_KEY_PROPERTY.get(label)
    if not key_prop:
        raise ValueError(
            f"Unknown label '{label}'. Valid labels: {', '.join(sorted(NODE_KEY_PROPERTY))}"
        )

    if label in HOST_LOCAL_LABELS or label == "Computer":
        return _mark_host_local(session, label, keys, timestamp, host)

    # SAFETY: `label` is safe to interpolate - NODE_KEY_PROPERTY.get(label) above
    # rejects any label not in the hardcoded allowlist (constants.NODE_KEY_PROPERTY).
    # All allowlist keys are clean identifier strings (e.g. "Application", "User").
    result = session.run(
        f"""
        UNWIND $keys AS k
        MATCH (n:{label} {{{key_prop}: k}})
        SET n.{OWNED_PROPERTY} = true, n.{OWNED_AT_PROPERTY} = $ts
        RETURN count(n) AS n
        """,
        keys=keys,
        ts=timestamp,
    )
    return result.single()["n"]


def list_owned(session) -> list[dict]:
    """List all currently owned nodes."""
    result = session.run(
        f"""
        MATCH (n)
        WHERE n.{OWNED_PROPERTY} = true
        RETURN labels(n) AS labels, properties(n) AS props
        ORDER BY n.{OWNED_AT_PROPERTY}
        """
    )
    return [dict(r) for r in result]


# ── CLI ──────────────────────────────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Mark graph nodes as owned (compromised) for attack path analysis"
    )
    add_neo4j_args(parser)

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--bundle-id", nargs="+", help="Application bundle_id(s) to mark as owned")
    group.add_argument("--username", nargs="+", help="Username(s) to mark as owned")
    group.add_argument("--label", help="Neo4j label for generic node marking (use with --key)")
    group.add_argument("--list", action="store_true", help="List all currently owned nodes")

    parser.add_argument(
        "--key",
        nargs="+",
        help=(
            "Unique key value(s) for --label mode: XPC_Service by plist path, "
            "LaunchItem by '<type>:<path>:<label>', Process by '<scan_id>:<pid>'"
        ),
    )
    parser.add_argument(
        "--host",
        help="Mac (hostname or host ID) of the --username, --bundle-id or per-Mac --label node",
    )
    parser.add_argument(
        "--allow-zero",
        action="store_true",
        help="Return success when a mark operation matches zero nodes",
    )
    return parser


def _print_owned_nodes(owned: list[dict]) -> None:
    if not owned:
        print("No owned nodes found.")
        return
    print(f"Owned nodes ({len(owned)}):")
    for item in owned:
        labels = ", ".join(item["labels"])
        props = item["props"]
        name = props.get("name", props.get("bundle_id", props.get("label", "?")))
        if props.get("hostname") and "Computer" not in item["labels"]:
            name = f"{name} on {props['hostname']}"
        ts = props.get(OWNED_AT_PROPERTY, "?")
        print(terminal_safe(f"  [{labels}] {name}  (owned_at: {ts})"))


def _mark_from_args(session, args, timestamp: str) -> tuple[int, str]:
    if args.bundle_id:
        count = mark_by_bundle_id(session, args.bundle_id, timestamp, args.host)
        where = (
            f"on {args.host}"
            if args.host
            else f"on {macs_with_apps(session, args.bundle_id)} Mac(s)"
        )
        return count, f"Marked {count} Application node(s) {where} as owned."
    if args.username:
        count = mark_by_username(session, args.username, timestamp, args.host)
        return count, f"Marked {count} User node(s) as owned."
    if args.label:
        count = mark_by_label_key(session, args.label, args.key, timestamp, args.host)
        return count, f"Marked {count} {args.label} node(s) as owned."
    return 0, "Marked 0 node(s) as owned."


def _mark_exit_code(count: int, allow_zero: bool) -> int:
    if count != 0:
        return 0
    if allow_zero:
        print("WARNING: No matching nodes found in graph.", file=sys.stderr)
        return 0
    print(
        "ERROR: No matching nodes found in graph. Use --allow-zero to accept a no-op mark operation.",
        file=sys.stderr,
    )
    return 1


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    if args.label and not args.key:
        parser.error("--label requires --key")
    if args.key and not args.label:
        parser.error("--key requires --label")
    per_mac = args.label in HOST_LOCAL_LABELS or args.label == "Computer"
    if args.host and not (args.username or args.bundle_id or per_mac):
        parser.error("--host applies to --username, --bundle-id and per-Mac --label nodes only")
    if args.label and args.label not in NODE_KEY_PROPERTY:
        print(
            f"ERROR: Unknown label '{args.label}'. Valid labels: {', '.join(sorted(NODE_KEY_PROPERTY))}",
            file=sys.stderr,
        )
        return 1

    driver = connect_from_args(args)
    timestamp = datetime.now(timezone.utc).isoformat()

    with driver.session() as session:
        if args.list:
            _print_owned_nodes(list_owned(session))
            driver.close()
            return 0

        try:
            count, message = _mark_from_args(session, args, timestamp)
        except (AmbiguousHostError, UnknownHostError) as error:
            print(f"ERROR: {error}", file=sys.stderr)
            driver.close()
            return 1
        print(message)
        exit_code = _mark_exit_code(count, args.allow_zero)

    driver.close()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
