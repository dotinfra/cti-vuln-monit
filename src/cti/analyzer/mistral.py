"""Mistral AI analyzer (FR-11): guarded, cached, budget-limited match analysis.

Design rules (architecture doc, section 6.3):
- the analyzer never raises: any failure returns None and the pipeline continues;
- AI analysis never sets P0 (priority stays deterministic);
- results are cached by content hash and limited by a daily token budget.
"""

from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from ..config import Settings, get_settings
from ..db.models import AiAnalysis
from ..metrics import get_metrics
from . import budget, cache
from .prompts import RELEVANCE_PROMPT

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = "You are a precise CTI triage assistant. Output valid JSON only."


def _message_content(response) -> str:
    """Extract the text content of a chat completion message.

    mistralai < 3 returns a plain string; >= 3 (Speakeasy SDK) may return a
    list of content chunks (TextContent parts with a .text attribute).
    ThinkChunk parts (reasoning effort enabled) carry no .text and are skipped.
    """
    content = response.choices[0].message.content
    if isinstance(content, list):
        return "".join(
            getattr(part, "text", "") or ""
            for part in content
            if getattr(part, "type", None) != "thinking"
        )
    return content or ""


class Analyzer:
    def __init__(self, session: Session, settings: Settings | None = None):
        self._session = session
        self.settings = settings or get_settings()
        self._client = None

    @property
    def client(self):
        if self._client is None:
            # mistralai < 3 exports Mistral at the top level; in 3.x the package
            # is a namespace package and the client lives in mistralai.client.
            try:
                from mistralai import Mistral
            except ImportError:
                from mistralai.client import Mistral

            if not self.settings.mistral_api_key:
                raise RuntimeError("CTI_MISTRAL_API_KEY is not configured")
            self._client = Mistral(api_key=self.settings.mistral_api_key)
        return self._client

    def analyze_match(self, vuln, match, asset, decision) -> dict | None:
        """Assess one match: relevant/http_exploitable/confidence/summary, or None."""
        if not self.settings.mistral_api_key:
            return None
        hash_value = cache.content_hash(
            "match_analysis", vuln.cve_id, asset.name, decision.level, vuln.description[:500]
        )
        cached = cache.find_cached(self._session, "match_analysis", hash_value)
        if cached is not None:
            try:
                result = json.loads(cached.verdict)
            except (TypeError, ValueError):
                result = None
            if result is not None:
                get_metrics().inc_counter("cti_ai_analyses_total", {"status": "cache_hit"})
                return result
        if not budget.within_budget(self._session, self.settings.ai_daily_token_budget):
            get_metrics().inc_counter("cti_ai_analyses_total", {"status": "budget_exhausted"})
            logger.warning("AI daily token budget exhausted, skipping analysis")
            return None
        prompt = RELEVANCE_PROMPT.format(
            cve_id=vuln.cve_id,
            title=vuln.title,
            cvss_score=vuln.cvss_score,
            kev=vuln.kev,
            certfr_alert=vuln.certfr_alert,
            epss_score=vuln.epss_score,
            description=vuln.description[:2000],
            asset_name=asset.name,
            asset_kind=asset.kind,
            exposure=asset.exposure,
            matched_identifiers=match.matched_identifiers,
        )
        try:
            request = {
                "model": self.settings.mistral_model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "response_format": {"type": "json_object"},
            }
            if self.settings.mistral_reasoning_effort:
                request["reasoning_effort"] = self.settings.mistral_reasoning_effort
            response = self.client.chat.complete(**request)
            content = _message_content(response)
            verdict = json.loads(content)
            result = {
                "relevant": bool(verdict.get("relevant", False)),
                "http_exploitable": bool(verdict.get("http_exploitable", False)),
                "confidence": float(verdict.get("confidence", 0.0)),
                "summary": str(verdict.get("summary", ""))[:500],
            }
        except Exception as exc:  # noqa: BLE001 - the analyzer must never break the pipeline
            get_metrics().inc_counter("cti_ai_analyses_total", {"status": "error"})
            logger.warning("Mistral analysis failed for %s: %s", vuln.cve_id, exc)
            return None
        usage = getattr(response, "usage", None)
        tokens_in = int(getattr(usage, "prompt_tokens", 0) or 0)
        tokens_out = int(getattr(usage, "completion_tokens", 0) or 0)
        self._session.add(
            AiAnalysis(
                vulnerability_id=vuln.id,
                asset_id=asset.id,
                kind="match_analysis",
                model=self.settings.mistral_model,
                content_hash=hash_value,
                verdict=json.dumps(result),
                confidence=result["confidence"],
                summary=result["summary"],
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        )
        self._session.flush()
        metrics = get_metrics()
        metrics.inc_counter("cti_ai_tokens_total", {"direction": "prompt"}, tokens_in)
        metrics.inc_counter("cti_ai_tokens_total", {"direction": "completion"}, tokens_out)
        metrics.inc_counter("cti_ai_analyses_total", {"status": "ok"})
        metrics.set_gauge("cti_ai_tokens_used_today", budget.tokens_today(self._session))
        metrics.set_gauge("cti_ai_daily_token_budget", self.settings.ai_daily_token_budget)
        return result
