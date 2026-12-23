"""Find the per-Mac nodes that mark-owned and clear-owned were asked for."""

from __future__ import annotations

from collections.abc import Iterable

from ..constants import terminal_safe
from ..host_identity import NATURAL_KEY_PROPERTY

__all__ = [
    "APP_ON_MACS",
    "AmbiguousHostError",
    "UnknownHostError",
    "resolve_host",
    "resolve_node_keys",
    "resolve_one_mac",
]

# Condition on an application ``a``; ``$macs`` comes from resolve_one_mac.
APP_ON_MACS = """($macs IS NULL OR EXISTS {
    MATCH (a)-[:INSTALLED_ON]->(c:Computer) WHERE coalesce(c.host_key, c.hostname) IN $macs
})"""


class AmbiguousHostError(ValueError):
    """A name or path that exists on several Macs, given without saying which."""


class UnknownHostError(ValueError):
    """A host that names none of the imported Macs."""


def resolve_host(session, host: str | None) -> list[str] | None:
    """Host keys of the Macs that ``host`` (hostname or host key) names, without case."""
    if host is None:
        return None
    rows = session.run(
        "MATCH (c:Computer) RETURN coalesce(c.host_key, c.hostname) AS host_key, "
        "c.hostname AS hostname"
    )
    macs = [(row["host_key"], row["hostname"]) for row in rows]
    named = host.casefold()
    # A renamed Mac whose earlier scans are kept has several names.
    found = sorted(
        {key for key, name in macs if named in (str(key).casefold(), str(name).casefold())}
    )
    if not found:
        known = _listing(macs) or "none"
        raise UnknownHostError(
            terminal_safe(
                f"No imported Mac is called '{host}'. Nothing was changed. Known: {known}"
            )
        )
    return found


def resolve_one_mac(session, host: str | None) -> list[str] | None:
    """Like ``resolve_host``, but a name that several Macs share is an error."""
    found = resolve_host(session, host)
    if found and len(found) > 1:
        raise AmbiguousHostError(
            terminal_safe(
                f"'{host}' names several Macs: {', '.join(found)}. Nothing was changed. "
                'Name one by its ID (--host, or "host" in the API).'
            )
        )
    return found


def resolve_node_keys(session, label: str, keys: list[str], host: str | None) -> list[str]:
    """Node keys for natural keys or node keys; ``host`` is a hostname or host key.

    For Computer the keys are hostnames and the result holds computer keys. Raises before
    anything is written when one key names nodes on several Macs.
    """
    macs_named = resolve_host(session, host)
    natural, identity = (
        ("hostname", "computer_key")
        if label == "Computer"
        else (NATURAL_KEY_PROPERTY[label], "node_key")
    )
    # label comes from the fixed table of per-Mac labels or is Computer, never free text.
    result = session.run(
        f"""
        UNWIND $keys AS key
        MATCH (n:{label})
        WHERE (n.{natural} = key OR n.{identity} = key)
          AND ($macs IS NULL OR coalesce(n.host_key, n.hostname) IN $macs)
        RETURN key, n.{identity} AS node_key,
               coalesce(n.host_key, n.hostname) AS host_key, n.hostname AS hostname
        """,
        keys=keys,
        macs=macs_named,
    )
    node_keys: set[str] = set()
    macs: dict[str, dict[str, str]] = {}
    for row in result:
        node_keys.add(row["node_key"])
        macs.setdefault(row["key"], {})[row["host_key"]] = row["hostname"]
    ambiguous = {key: found for key, found in macs.items() if len(found) > 1}
    if ambiguous:
        described = "; ".join(_describe(key, found) for key, found in ambiguous.items())
        raise AmbiguousHostError(
            f"{described}. Nothing was changed. Name the Mac by its hostname or by the "
            'ID in brackets (--host, or "host" in the API), or give one of these instead of the '
            f"name: {terminal_safe(', '.join(sorted(node_keys)))}"
        )
    return sorted(node_keys)


def _describe(key: str, macs: dict[str, str]) -> str:
    return terminal_safe(f"'{key}' exists on several Macs: {_listing(macs.items())}")


def _listing(macs: Iterable[tuple[str, str]]) -> str:
    return ", ".join(sorted({f"{hostname} [{host_key}]" for host_key, hostname in macs}))
