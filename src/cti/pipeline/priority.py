"""Priority engine (FR-5): deterministic P0-P3 with machine-readable reasons.

Normative pseudocode lives in docs/architecture.md, section 7. AI analysis never
sets P0; it may contribute to P1 as one explicit, logged rule branch (FR-11).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db.models import Alert, Match

PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}

DEFAULT_THRESHOLDS = {
    "cvss_high": 8.0,
    "epss_attention": 0.1,
    "cvss_http_exploitable": 9.0,
    "ai_confidence": 0.8,
}


@dataclass
class PriorityDecision:
    level: str
    reasons: list[str] = field(default_factory=list)


def compute_priority(
    *,
    kev: bool,
    certfr_alert: bool,
    http_exploitable: bool,
    cvss_score: float,
    epss_score: float,
    exposure: str,
    match_confirmed: bool,
    ai_analysis: dict | None = None,
    thresholds: dict | None = None,
) -> PriorityDecision:
    t = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    kev_signal = kev or certfr_alert
    ai_ok = bool(
        ai_analysis
        and ai_analysis.get("http_exploitable")
        and ai_analysis.get("confidence", 0.0) >= t["ai_confidence"]
    )
    if match_confirmed and kev_signal and exposure == "internet-facing":
        return PriorityDecision(
            "P0", ["KEV/CERT-FR alert", "internet-facing exposure", "confirmed match"]
        )
    if match_confirmed and (
        kev_signal
        or (cvss_score >= t["cvss_high"] and epss_score >= t["epss_attention"])
        or (http_exploitable and cvss_score >= t["cvss_http_exploitable"])
        or (ai_ok and cvss_score >= t["cvss_high"])
    ):
        reasons = ["confirmed match"]
        if kev_signal:
            reasons.append("KEV/CERT-FR alert")
        if http_exploitable:
            reasons.append("HTTP-exploitable")
        if ai_ok:
            reasons.append("AI confirms exploitability")
        return PriorityDecision("P1", reasons)
    if (
        match_confirmed
        and ai_analysis
        and not ai_analysis.get("relevant", True)
        and ai_analysis.get("confidence", 0.0) >= t["ai_confidence"]
    ):
        # AI false-positive filter: a confident "not relevant" verdict downgrades
        # a would-be P2 confirmed match to P3 (no alert). KEV/CERT-FR and the
        # other P1 branches above are never downgraded.
        return PriorityDecision(
            "P3",
            [
                "AI: not relevant for this asset",
                f"confidence={ai_analysis.get('confidence', 0.0):.2f}",
            ],
        )
    if match_confirmed:
        return PriorityDecision("P2", ["confirmed match"])
    return PriorityDecision("P3", ["no inventory match"])


def apply_decision(
    session: Session, match: Match, decision: PriorityDecision, kind: str = "alert"
) -> tuple[Alert, bool]:
    """Create or escalate the alert for a match. Returns (alert, notify_now).

    notify_now is True for a new alert or an escalation to a higher priority;
    it stays False for unchanged alerts (dedup, FR-6). `kind` is "alert" for
    confirmed matches, "candidate" for unconfirmed ones (issue #36).

    A P3 decision on a confirmed match (kind="alert") is the AI false-positive
    filter: the active alert is retired via self-supersede (history kept), no
    new alert is created and nothing is notified. An acknowledged alert is
    never re-notified at the same or a lower priority.
    """
    current = session.scalar(
        select(Alert).where(Alert.match_id == match.id, Alert.superseded_by.is_(None))
    )
    if decision.level == "P3" and kind == "alert":
        if current is not None:
            current.superseded_by = current.id
        return current, False
    if current is None:
        alert = Alert(
            match_id=match.id, priority=decision.level, kind=kind, reasons=decision.reasons
        )
        session.add(alert)
        session.flush()
        return alert, True
    if PRIORITY_ORDER[decision.level] < PRIORITY_ORDER[current.priority]:
        new_alert = Alert(
            match_id=match.id, priority=decision.level, kind=kind, reasons=decision.reasons
        )
        session.add(new_alert)
        session.flush()
        current.superseded_by = new_alert.id
        return new_alert, True
    current.reasons = decision.reasons
    return current, False
