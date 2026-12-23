"""Principals that an ``ls -le`` extended ACL lets change a file."""

from __future__ import annotations

import re

_ENTRY = re.compile(r"^(user|group):(.+?)(?: inherited)? (allow|deny) (\S+)$")
# Permissions that change the content, or let the holder grant itself that right.
_WRITE_PERMISSIONS = frozenset(
    {"write", "append", "add_file", "add_subdirectory", "delete_child", "writesecurity", "chown"}
)


def acl_writers(entries: list[str]) -> tuple[list[str], list[str]]:
    """Return the sorted user and group names that the ACL entries allow to write.

    Entries apply in order, so a permission denied earlier stays denied. Entries
    marked ``only_inherit`` apply to children, not to this file.
    """
    writers: dict[str, set[str]] = {"user": set(), "group": set()}
    denied: dict[tuple[str, str], set[str]] = {}
    for entry in entries:
        match = _ENTRY.match(entry.strip())
        if match is None:
            continue
        kind, name, action, listed = match.groups()
        permissions = set(listed.split(","))
        if "only_inherit" in permissions:
            continue
        if action == "deny":
            denied.setdefault((kind, name), set()).update(permissions & _WRITE_PERMISSIONS)
            continue
        blocked = denied.get((kind, name), set()) | denied.get(("group", "everyone"), set())
        if permissions & _WRITE_PERMISSIONS - blocked:
            writers[kind].add(name)
    return sorted(writers["user"]), sorted(writers["group"])
