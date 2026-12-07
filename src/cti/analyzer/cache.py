"""Content-hash cache for AI analyses (architecture doc, section 6.3)."""

from __future__ import annotations

import hashlib
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import AiAnalysis


def content_hash(*parts: object) -> str:
    canonical = json.dumps([str(p) for p in parts], sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def find_cached(session: Session, kind: str, hash_value: str) -> AiAnalysis | None:
    return session.scalar(
        select(AiAnalysis)
        .where(AiAnalysis.kind == kind, AiAnalysis.content_hash == hash_value)
        .order_by(AiAnalysis.created_at.desc())
    )
