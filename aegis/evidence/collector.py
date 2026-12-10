"""Evidence collection: capped request/response excerpts, deduplicated by hash."""
from __future__ import annotations

from typing import Optional

from ..core.models import (
    Evidence,
    HTTPRequestRecord,
    HTTPResponseRecord,
    ScanConfig,
)


class EvidenceCollector:
    def __init__(self, config: ScanConfig):
        self.config = config
        self._items: list[Evidence] = []
        self._seen_hashes: set[str] = set()

    def add(
        self,
        finding_id: Optional[str] = None,
        kind: str = "http",
        description: str = "",
        location: str = "",
        request: Optional[HTTPRequestRecord] = None,
        response: Optional[HTTPResponseRecord] = None,
        raw_excerpt: str = "",
    ) -> Evidence:
        cap = self.config.max_evidence_bytes
        if response is not None and len(response.body) > cap:
            response = response.model_copy(update={"body": response.body[:cap] + "\n...[truncated]"})
        if raw_excerpt and len(raw_excerpt) > cap:
            raw_excerpt = raw_excerpt[:cap] + "...[truncated]"
        evidence = Evidence(
            finding_id=finding_id,
            kind=kind,
            description=description,
            location=location,
            request=request,
            response=response,
            raw_excerpt=raw_excerpt,
        )
        digest = evidence.content_hash
        if digest in self._seen_hashes:
            for existing in self._items:
                if existing.content_hash == digest:
                    return existing
        self._seen_hashes.add(digest)
        self._items.append(evidence)
        return evidence

    def all(self) -> list[Evidence]:
        return list(self._items)

    def for_finding(self, finding_id: str) -> list[Evidence]:
        return [e for e in self._items if e.finding_id == finding_id]

    def __len__(self) -> int:
        return len(self._items)
