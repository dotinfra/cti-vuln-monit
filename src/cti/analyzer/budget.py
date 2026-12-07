"""Daily token budget guard (NFR: cost control on the Mistral Pro subscription)."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.models import AiAnalysis


def _day_start() -> datetime:
    now = datetime.now(UTC)
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def tokens_today(session: Session) -> int:
    """Total prompt + completion tokens consumed since UTC midnight."""
    result = session.execute(
        select(func.coalesce(func.sum(AiAnalysis.tokens_in + AiAnalysis.tokens_out), 0)).where(
            AiAnalysis.created_at >= _day_start()
        )
    ).scalar_one()
    return int(result)


def within_budget(session: Session, limit: int) -> bool:
    return tokens_today(session) <= limit
