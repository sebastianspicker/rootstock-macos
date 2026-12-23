#!/usr/bin/env python3
"""
rootstock-graph-clear-owned - Reset ownership markers from graph nodes.

Removes `owned` and `owned_at` properties. Can target specific nodes or clear all.

Usage:
    # Clear all owned markers
    rootstock-graph-clear-owned --all

    # Clear specific app(s)
    rootstock-graph-clear-owned --bundle-id com.googlecode.iterm2

    # Clear specific user(s); add --host when the name exists on several Macs
    rootstock-graph-clear-owned --username admin --host mac-a.local

Exit code 0 on success, 1 on failure.
"""

from __future__ import annotations

import argparse
import sys

from ..neo4j import add_neo4j_args, connect_from_args
from ..constants import OWNED_PROPERTY, OWNED_AT_PROPERTY, TIER_PROPERTY
from .owned_targets import (
    APP_ON_MACS,
    AmbiguousHostError,
    UnknownHostError,
    resolve_node_keys,
    resolve_one_mac,
)


def clear_all(session) -> int:
    """Remove owned markers from all nodes. Returns count cleared."""
    result = session.run(
        f"""
        MATCH (n)
        WHERE n.{OWNED_PROPERTY} = true
        REMOVE n.{OWNED_PROPERTY}, n.{OWNED_AT_PROPERTY}
        RETURN count(n) AS n
        """
    )
    return result.single()["n"]


def clear_by_bundle_id(session, bundle_ids: list[str], host: str | None = None) -> int:
    """Remove owned markers from Application nodes by bundle_id, on every Mac or on ``host``."""
    macs = resolve_one_mac(session, host)
    result = session.run(
        f"""
        UNWIND $ids AS bid
        MATCH (a:Application {{bundle_id: bid}})
        WHERE a.{OWNED_PROPERTY} = true AND {APP_ON_MACS}
        REMOVE a.{OWNED_PROPERTY}, a.{OWNED_AT_PROPERTY}
        RETURN count(a) AS n
        """,
        ids=bundle_ids,
        macs=macs,
    )
    return result.single()["n"]


def clear_by_username(session, usernames: list[str], host: str | None = None) -> int:
    """Remove owned markers from User nodes by username or node key."""
    node_keys = resolve_node_keys(session, "User", usernames, host)
    if not node_keys:
        return 0
    result = session.run(
        f"""
        MATCH (u:User)
        WHERE u.node_key IN $node_keys AND u.{OWNED_PROPERTY} = true
        REMOVE u.{OWNED_PROPERTY}, u.{OWNED_AT_PROPERTY}
        RETURN count(u) AS n
        """,
        node_keys=node_keys,
    )
    return result.single()["n"]


def clear_tiers(session) -> int:
    """Remove tier classification from all Application nodes."""
    result = session.run(
        f"""
        MATCH (a:Application)
        WHERE a.{TIER_PROPERTY} IS NOT NULL
        REMOVE a.{TIER_PROPERTY}
        RETURN count(a) AS n
        """
    )
    return result.single()["n"]


# ── CLI ──────────────────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(description="Clear ownership markers from graph nodes")
    add_neo4j_args(parser)

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--all", action="store_true", help="Clear all owned markers")
    group.add_argument("--bundle-id", nargs="+", help="Clear specific Application(s)")
    group.add_argument("--username", nargs="+", help="Clear specific User(s)")
    group.add_argument(
        "--tiers", action="store_true", help="Clear tier classification from all apps"
    )

    parser.add_argument("--host", help="Mac (hostname or host ID) of the --username or --bundle-id")

    args = parser.parse_args()
    if args.host and not (args.username or args.bundle_id):
        parser.error("--host applies to --username and --bundle-id only")
    driver = connect_from_args(args)

    try:
        with driver.session() as session:
            print(_clear_from_args(session, args))
    except (AmbiguousHostError, UnknownHostError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    finally:
        driver.close()
    return 0


def _clear_from_args(session, args: argparse.Namespace) -> str:
    if args.all:
        return f"Cleared ownership from {clear_all(session)} node(s)."
    if args.bundle_id:
        count = clear_by_bundle_id(session, args.bundle_id, args.host)
        return f"Cleared ownership from {count} Application node(s)."
    if args.username:
        count = clear_by_username(session, args.username, args.host)
        return f"Cleared ownership from {count} User node(s)."
    return f"Cleared tier classification from {clear_tiers(session)} Application node(s)."


if __name__ == "__main__":
    sys.exit(main())
