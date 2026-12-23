"""import_sudoers.py - Sudoers rules and the accounts they grant root to."""

from __future__ import annotations

import re
from collections.abc import Iterable

from neo4j import Session

from ..host_identity import Host
from ..models import ScanResult, SudoersRuleData

_SUDOERS_ALIAS_RE = re.compile(r"[A-Z][A-Z0-9_]*")


def _sudoers_group(principal: str) -> str | None:
    """The local group of a ``%group`` principal (not ``%#gid`` or ``%:nonunix``)."""
    if not principal.startswith("%") or principal.startswith(("%#", "%:")):
        return None
    return principal[1:]


def _is_sudoers_user(principal: str, accounts: frozenset[str]) -> bool:
    """True when ``principal`` names an account that the rule grants something.

    ``ALL``, groups, ``#uid``, ``+netgroup`` and negations never do. Quoted or escaped
    text and alias-like capitals do only when the scan lists an account of that name.
    """
    if principal == "ALL" or principal.startswith(("!", "%", "#", "+")):
        return False
    if principal in accounts:
        return True
    return not principal.startswith(('"', "\\")) and not _SUDOERS_ALIAS_RE.fullmatch(principal)


def runs_as_root(rule: SudoersRuleData) -> bool:
    """Whether the rule lets its command run as root; an unclear entry counts as root.

    sudo takes the last match, so a later ``!root`` undoes an earlier ``ALL``.
    """
    if rule.run_as is None:
        return True
    root = False
    for entry in rule.run_as:
        name = entry.lstrip("!")
        allowed = (len(entry) - len(name)) % 2 == 0
        if name in {"root", "ALL", "#0"}:
            root = allowed
        elif allowed and (name.startswith(("%", "+")) or _SUDOERS_ALIAS_RE.fullmatch(name)):
            root = True
    return root


def scan_accounts(scan: ScanResult) -> list[str]:
    """Account names the scan lists as users or group members."""
    members = (name for group in scan.local_groups for name in group.members)
    return [*(user.name for user in scan.user_details), *members]


def import_sudoers_rules(
    session: Session,
    rules: list[SudoersRuleData],
    scan_id: str,
    accounts: Iterable[str] = (),
    *,
    host: Host,
) -> tuple[int, int]:
    """
    MERGE SudoersRule nodes and SUDO_NOPASSWD edges from User → SudoersRule.

    Principals are resolved without creating ghost users: a ``%group`` principal links
    the existing members of that LocalGroup (import local groups first; membership
    is matched on this scan's ``MEMBER_OF`` edges when ``scan_id`` is given), ``ALL``,
    ``#uid``, ``%#gid``, ``%:group`` and ``+netgroup`` stay text on the rule, and any
    other name is a user (see ``_is_sudoers_user``; ``accounts`` is the scan's user list).
    Returns (rule_nodes, sudo_nopasswd_edges).
    """
    if not rules:
        return 0, 0

    known = frozenset(accounts)
    records = [
        {
            "user": r.user,
            "user_node_key": host.node_key(r.user),
            "host": r.host,
            "command": r.command,
            "nopasswd": r.nopasswd,
            "run_as": r.run_as,
            "as_root": runs_as_root(r),
            "key": f"{scan_id}:{r.user}:{r.host}:{r.command}",
            "group": _sudoers_group(r.user),
            "is_user": _is_sudoers_user(r.user, known),
            "is_all": r.user == "ALL",
        }
        for r in rules
    ]
    records = [
        {
            **host.stamp(record, str(record["key"])),
            "group_node_key": host.node_key(str(record["group"])),
        }
        for record in records
    ]

    session.run(
        """
        UNWIND $records AS r
        MERGE (sr:SudoersRule {node_key: r.node_key})
        SET sr.host_key = r.host_key,
            sr.hostname = r.hostname,
            sr.key      = r.key,
            sr.user     = r.user,
            sr.host     = r.host,
            sr.command  = r.command,
            sr.nopasswd = r.nopasswd,
            sr.run_as   = r.run_as,
            sr.runs_as_root = r.as_root,
            sr.scan_id  = $scan_id
        """,
        records=records,
        scan_id=scan_id,
    )

    # SUDO_NOPASSWD: User → SudoersRule (only for NOPASSWD rules that reach root)
    user_edges = session.run(
        """
        UNWIND $records AS r
        WITH r WHERE r.nopasswd = true AND r.as_root
          AND r.group IS NULL AND NOT r.is_all AND r.is_user
        MATCH (sr:SudoersRule {node_key: r.node_key})
        MERGE (u:User {node_key: r.user_node_key})
        SET u.name = r.user, u.host_key = r.host_key, u.hostname = r.hostname
        MERGE (u)-[rel:SUDO_NOPASSWD {scan_id: $scan_id}]->(sr)
        RETURN count(rel) AS n
        """,
        records=records,
        scan_id=scan_id,
    ).single()["n"]

    # %group principals: existing members of the LocalGroup, no User node is created
    group_edges = session.run(
        """
        UNWIND $records AS r
        WITH r WHERE r.nopasswd = true AND r.as_root AND r.group IS NOT NULL
        MATCH (sr:SudoersRule {node_key: r.node_key})
        MATCH (u:User)-[m:MEMBER_OF]->(g:LocalGroup {node_key: r.group_node_key})
        WHERE m.scan_id = $scan_id
        MERGE (u)-[rel:SUDO_NOPASSWD {scan_id: $scan_id}]->(sr)
        RETURN count(rel) AS n
        """,
        records=records,
        scan_id=scan_id,
    ).single()["n"]

    return len(rules), user_edges + group_edges
