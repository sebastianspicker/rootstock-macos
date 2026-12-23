"""infer_recommendations_cleanup.py - Drop earlier advice before and after a scoring run."""

from __future__ import annotations

from neo4j import Session

_DELETE_RECOMMENDATION_EDGES = (
    """
    MATCH ()-[r:HAS_RECOMMENDATION]->(:Recommendation)
    WITH r LIMIT $batch_size
    DELETE r
    RETURN count(*) AS n
    """,
    """
    MATCH (:Recommendation)-[r:MITIGATES]->()
    WITH r LIMIT $batch_size
    DELETE r
    RETURN count(*) AS n
    """,
)
_DELETE_BATCH_SIZE = 1000


def delete_recommendation_edges(session: Session) -> None:
    """Advice follows the current facts, so every run writes it from nothing."""
    for statement in _DELETE_RECOMMENDATION_EDGES:
        while session.run(statement, batch_size=_DELETE_BATCH_SIZE).single()["n"]:
            pass


def delete_unused_recommendations(session: Session, rule_keys: list[str]) -> None:
    """Remove recommendations of this package that no longer apply to anything."""
    session.run(
        """
        MATCH (r:Recommendation)
        WHERE (r.key IN $keys OR r.key STARTS WITH 'patch_') AND NOT (r)--()
        DELETE r
        """,
        keys=rule_keys,
    )
