"""Local-only and read-only validation for the Rootstock HTTP boundary."""

from __future__ import annotations

import hmac
import ipaddress
import re
from urllib.parse import SplitResult, urlsplit

from .cypher import (
    cypher_code_only,
    has_multiple_cypher_statements,
    validate_read_only_cypher,
)

MIN_API_TOKEN_BYTES = 32
# A keyword may follow a number without a space (``0CALL``), where \b finds no break.
_CALL_RE = re.compile(r"(?<![^\W\d])CALL\b", re.IGNORECASE)
# Write-capable or administrative function namespaces reachable without CALL.
_FORBIDDEN_FUNCTION_RE = re.compile(
    r"(?<![^\W\d])(apoc\s*\.\s*(cypher|periodic|refactor)|dbms)\s*\.", re.IGNORECASE
)
# Neo4j decodes \uXXXX before it reads the statement, comments and strings
# included, so an escape can hide any keyword from the checks below. U+180E is not
# whitespace to Python's ``\s``.
_HIDDEN_TEXT_RE = re.compile(r"\\u|\u180e", re.IGNORECASE)
_ALLOWED_FIRST_KEYWORD_RE = re.compile(
    r"\s*(MATCH|OPTIONAL|WITH|UNWIND|RETURN|EXPLAIN|PROFILE)\b", re.IGNORECASE
)


def matches_api_token(auth_header: str, token: str | None) -> bool:
    """Check the expected bearer header without exposing token timing."""
    scheme, separator, presented = auth_header.partition(" ")
    return (
        bool(token)
        and separator == " "
        and scheme == "Bearer"
        and hmac.compare_digest(presented.encode(), token.encode())
    )


def validate_api_cypher(cypher: str) -> str | None:
    """Apply the viewer API's stricter no-procedure read-only policy."""
    if _HIDDEN_TEXT_RE.search(cypher):
        return "Unicode escapes and U+180E are not allowed through the viewer API"
    if has_multiple_cypher_statements(cypher):
        return "Multiple Cypher statements are not allowed through the viewer API"
    cleaned = cypher_code_only(cypher)
    if _CALL_RE.search(cleaned):
        return "Procedures are not allowed through the viewer API"
    if _FORBIDDEN_FUNCTION_RE.search(cypher_code_only(cypher, keep_identifiers=True)):
        return "Administrative or write-capable functions are not allowed through the viewer API"
    if not _ALLOWED_FIRST_KEYWORD_RE.match(cleaned):
        return "Only MATCH/OPTIONAL MATCH/WITH/UNWIND/RETURN/EXPLAIN/PROFILE statements are allowed"
    return validate_read_only_cypher(cypher)


LOOPBACK_HOST_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def host_header_is_loopback(host_header: str) -> bool:
    """Return True when a Host header names the loopback machine, ignoring any port.

    Bracketed IPv6 forms (``[::1]:8000``) are handled, unlike a naive split on
    the first colon.
    """
    value = host_header.strip().lower()
    if not value:
        return False
    if value.startswith("["):
        closing = value.find("]")
        if closing < 0:
            return False
        name = value[1:closing]
        rest = value[closing + 1 :]
        if rest and not re.fullmatch(r":\d{1,5}", rest):
            return False
        return name in LOOPBACK_HOST_NAMES
    name, _, port = value.partition(":")
    if port and not port.isdigit():
        return False
    return name in LOOPBACK_HOST_NAMES


def is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_bind_host(host: str) -> None:
    """Accept only the hosts the Host-header check accepts, or every request would fail."""
    if host in LOOPBACK_HOST_NAMES:
        return
    raise ValueError(
        "Refusing non-loopback bind; alpha is loopback-only (127.0.0.1, ::1 or localhost)"
    )


def is_supported_neo4j_scheme(scheme: str) -> bool:
    return scheme in {"bolt", "neo4j", "bolt+s", "neo4j+s"}


def has_neo4j_uri_credentials(parsed: SplitResult) -> bool:
    return bool(parsed.username or parsed.password)


def has_loopback_neo4j_host(parsed: SplitResult) -> bool:
    return bool(parsed.hostname and is_loopback_host(parsed.hostname))


def has_neo4j_uri_suffix(parsed: SplitResult) -> bool:
    return bool(parsed.path not in {"", "/"} or parsed.query or parsed.fragment)


def validate_neo4j_uri(uri: str) -> None:
    """Keep the alpha server's outbound database connection on loopback."""
    parsed = urlsplit(uri)
    if not is_supported_neo4j_scheme(parsed.scheme):
        raise ValueError("Neo4j URI must use a supported Bolt/Neo4j scheme")
    if has_neo4j_uri_credentials(parsed):
        raise ValueError("Neo4j URI must not contain credentials")
    if not has_loopback_neo4j_host(parsed):
        raise ValueError("Refusing non-loopback Neo4j URI; alpha is local-only")
    if has_neo4j_uri_suffix(parsed):
        raise ValueError("Neo4j URI must not contain a path, query, or fragment")


def validate_api_token(token: str) -> None:
    if len(token.encode("utf-8")) < MIN_API_TOKEN_BYTES:
        raise ValueError(f"ROOTSTOCK_API_TOKEN must be at least {MIN_API_TOKEN_BYTES} bytes")
