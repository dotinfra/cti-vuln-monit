"""Mistral analyzer production tests (FR-11, issue #8).

Covers the cost and safety rules of the architecture doc, section 6.3:
budget breaker, content-hash cache, the P1 rule branch, silent degradation
on API failure, and token/model observability in ai_analyses.
"""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from cti.analyzer import Analyzer, budget, cache
from cti.config import Settings
from cti.db import get_engine, init_db, make_session_factory
from cti.db.models import AiAnalysis, Asset, Match, Vulnerability
from cti.pipeline.priority import PriorityDecision, compute_priority

CVE_ID = "CVE-2026-109620"


def make_settings(tmp_path, api_key="test-key", token_budget=200_000, reasoning_effort="high"):
    return Settings(
        sqlite_path=str(tmp_path / "analyzer.db"),
        mistral_api_key=api_key,
        mistral_model="mistral-5-nano",
        mistral_reasoning_effort=reasoning_effort,
        ai_daily_token_budget=token_budget,
    )


@pytest.fixture()
def session(tmp_path):
    engine = get_engine(str(tmp_path / "analyzer.db"))
    init_db(engine)
    factory = make_session_factory(engine)
    with factory() as db_session:
        yield db_session


@pytest.fixture()
def decision():
    return PriorityDecision("P2", ["confirmed match"])


@pytest.fixture()
def world(session):
    """A confirmed match between a vulnerability and an internet-facing asset."""
    vuln = Vulnerability(
        cve_id=CVE_ID,
        title="PHP pre-auth RCE",
        description="Remote code execution through a crafted HTTP request.",
        cvss_score=8.5,
    )
    session.add(vuln)
    asset = Asset(name="web-01", exposure="internet-facing")
    session.add(asset)
    session.flush()
    match = Match(vulnerability_id=vuln.id, asset_id=asset.id, confidence="confirmed")
    session.add(match)
    session.flush()
    return vuln, asset, match


class FakeClient:
    """Mistral client stand-in counting calls, with programmable failures."""

    def __init__(
        self, verdict=None, error=None, tokens_in=120, tokens_out=80, content_as_list=False
    ):
        self.verdict = verdict or {
            "relevant": True,
            "http_exploitable": True,
            "confidence": 0.9,
            "summary": "Genuinely exploitable pre-auth RCE.",
        }
        self.error = error
        self.tokens_in = tokens_in
        self.tokens_out = tokens_out
        self.content_as_list = content_as_list
        self.calls = 0
        self.last_kwargs = None

    class chat:
        @staticmethod
        def complete(**kwargs):
            raise NotImplementedError

    def _complete(self, **kwargs):
        self.calls += 1
        self.last_kwargs = kwargs
        if self.error is not None:
            raise self.error
        content = json.dumps(self.verdict)
        if self.content_as_list:
            # mistralai >= 3 may return message.content as a list of text chunks
            mid = len(content) // 2
            content = [SimpleNamespace(text=content[:mid]), SimpleNamespace(text=content[mid:])]
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
            usage=SimpleNamespace(
                prompt_tokens=self.tokens_in, completion_tokens=self.tokens_out
            ),
        )


def analyzer_with(session, settings, client):
    analyzer = Analyzer(session, settings)
    analyzer._client = client
    # give the fake client a working chat.complete bound method
    client.chat = SimpleNamespace(complete=client._complete)
    return analyzer


# ---------------------------------------------------------- budget breaker


def test_budget_breaker_stops_analysis_without_api_call(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path, token_budget=50)
    client = FakeClient(tokens_in=100, tokens_out=100)
    # Pre-consume the budget with an existing analysis row.
    session.add(
        AiAnalysis(
            vulnerability_id=vuln.id,
            asset_id=asset.id,
            kind="match_analysis",
            model="mistral-5-nano",
            content_hash="x",
            verdict="{}",
            tokens_in=150,
            tokens_out=150,
        )
    )
    session.flush()
    assert budget.tokens_today(session) == 300 > 50

    analyzer = analyzer_with(session, settings, client)
    result = analyzer.analyze_match(vuln, match, asset, decision)
    assert result is None
    assert client.calls == 0  # no API call once over budget


def test_within_budget_boundary(session):
    assert budget.within_budget(session, 0) is True  # 0 tokens spent
    session.add(AiAnalysis(kind="k", content_hash="h", tokens_in=100, tokens_out=100))
    session.flush()
    assert budget.within_budget(session, 200) is True
    assert budget.within_budget(session, 199) is False


# ------------------------------------------------------------------- cache


def test_identical_content_hits_cache_single_api_call(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path)
    client = FakeClient()
    analyzer = analyzer_with(session, settings, client)

    first = analyzer.analyze_match(vuln, match, asset, decision)
    second = analyzer.analyze_match(vuln, match, asset, decision)

    assert first is not None
    assert first == second
    assert client.calls == 1  # second call served from cache

    rows = list(session.scalars(select(AiAnalysis)))
    assert len(rows) == 1  # no duplicate analysis row


def test_different_content_misses_cache(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path)
    client = FakeClient()
    analyzer = analyzer_with(session, settings, client)

    analyzer.analyze_match(vuln, match, asset, decision)
    vuln.description = "Changed description: different content hash."
    analyzer.analyze_match(vuln, match, asset, decision)

    assert client.calls == 2
    assert len(list(session.scalars(select(AiAnalysis)))) == 2


def test_no_api_key_returns_none_without_client(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path, api_key=None)
    analyzer = Analyzer(session, settings)
    assert analyzer.analyze_match(vuln, match, asset, decision) is None


# ------------------------------------------------------------ P1 AI branch


def test_ai_branch_contributes_to_p1_only_when_all_conditions_met():
    base = dict(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        epss_score=0.0,
        exposure="internet-facing",
        match_confirmed=True,
    )
    ai_ok = {"http_exploitable": True, "confidence": 0.9}
    # All conditions met: AI + confidence >= 0.8 + CVSS >= 8.0 -> P1
    assert compute_priority(cvss_score=8.0, ai_analysis=ai_ok, **base).level == "P1"
    # CVSS below 8.0 -> stays P2
    assert compute_priority(cvss_score=7.9, ai_analysis=ai_ok, **base).level == "P2"
    # confidence below 0.8 -> stays P2
    ai_low = {"http_exploitable": True, "confidence": 0.7}
    assert compute_priority(cvss_score=9.0, ai_analysis=ai_low, **base).level == "P2"
    # not http_exploitable -> stays P2
    ai_nohttp = {"http_exploitable": False, "confidence": 0.95}
    assert compute_priority(cvss_score=9.0, ai_analysis=ai_nohttp, **base).level == "P2"


def test_ai_never_sets_p0():
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=False,
        cvss_score=9.9,
        epss_score=0.0,
        exposure="internet-facing",
        match_confirmed=True,
        ai_analysis={"http_exploitable": True, "confidence": 1.0},
    )
    assert decision.level == "P1"
    assert "AI confirms exploitability" in decision.reasons


# ------------------------------------------------------------- degradation


def test_api_failure_returns_none_and_never_raises(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path)
    client = FakeClient(error=RuntimeError("mistral api down"))
    analyzer = analyzer_with(session, settings, client)
    assert analyzer.analyze_match(vuln, match, asset, decision) is None
    assert client.calls == 1
    assert list(session.scalars(select(AiAnalysis))) == []  # no row on failure


def test_invalid_json_response_degrades_to_none(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path)

    class GarbageClient(FakeClient):
        def _complete(self, **kwargs):
            self.calls += 1
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content="not json"))],
                usage=SimpleNamespace(prompt_tokens=1, completion_tokens=1),
            )

    analyzer = analyzer_with(session, settings, GarbageClient())
    assert analyzer.analyze_match(vuln, match, asset, decision) is None


def test_degraded_pipeline_stays_deterministic(world):
    """With the analyzer unavailable (None verdict), priority comes from the
    deterministic rules only."""
    vuln, asset, match = world
    decision = compute_priority(
        kev=False,
        certfr_alert=False,
        http_exploitable=True,
        cvss_score=9.2,
        epss_score=0.0,
        exposure="internet-facing",
        match_confirmed=True,
        ai_analysis=None,
    )
    assert decision.level == "P1"  # via the http_exploitable + cvss branch
    assert "AI confirms exploitability" not in decision.reasons


# ------------------------------------------------------- observability


def test_model_and_tokens_recorded_per_analysis(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path)
    client = FakeClient(tokens_in=333, tokens_out=222)
    analyzer = analyzer_with(session, settings, client)
    analyzer.analyze_match(vuln, match, asset, decision)
    session.commit()

    row = session.scalar(select(AiAnalysis))
    assert row.model == "mistral-5-nano"
    assert row.tokens_in == 333
    assert row.tokens_out == 222
    assert row.confidence == 0.9
    assert row.summary == "Genuinely exploitable pre-auth RCE."
    assert row.vulnerability_id == vuln.id
    assert row.asset_id == asset.id
    verdict = json.loads(row.verdict)
    assert verdict["relevant"] is True
    assert budget.tokens_today(session) == 555


def test_v3_content_chunks_are_reassembled(session, world, decision, tmp_path):
    """mistralai >= 3 may return message.content as a list of text chunks."""
    vuln, asset, match = world
    settings = make_settings(tmp_path)
    client = FakeClient(tokens_in=10, tokens_out=10, content_as_list=True)
    analyzer = analyzer_with(session, settings, client)
    result = analyzer.analyze_match(vuln, match, asset, decision)
    assert result is not None
    assert result["relevant"] is True
    assert result["http_exploitable"] is True
    assert result["confidence"] == 0.9
    assert client.calls == 1


# ---------------------------------------------------- reasoning effort


def test_reasoning_effort_forwarded_when_configured(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path, reasoning_effort="high")
    client = FakeClient()
    analyzer = analyzer_with(session, settings, client)
    result = analyzer.analyze_match(vuln, match, asset, decision)
    assert result is not None
    assert client.last_kwargs["reasoning_effort"] == "high"
    assert client.last_kwargs["model"] == "mistral-5-nano"


def test_reasoning_effort_high_by_default(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path)
    client = FakeClient()
    analyzer = analyzer_with(session, settings, client)
    analyzer.analyze_match(vuln, match, asset, decision)
    assert client.last_kwargs["reasoning_effort"] == "high"


def test_reasoning_effort_omitted_when_disabled(session, world, decision, tmp_path):
    vuln, asset, match = world
    settings = make_settings(tmp_path, reasoning_effort=None)
    client = FakeClient()
    analyzer = analyzer_with(session, settings, client)
    analyzer.analyze_match(vuln, match, asset, decision)
    assert "reasoning_effort" not in client.last_kwargs


def test_thinking_chunks_are_skipped_in_content(session, world, decision, tmp_path):
    """reasoning_effort="high" prepends ThinkChunk parts; only text chunks
    must reach json.loads."""
    from cti.analyzer.mistral import _message_content

    vuln, asset, match = world
    payload = json.dumps(
        {"relevant": True, "http_exploitable": False, "confidence": 0.5, "summary": "s"}
    )

    class ThinkingClient(FakeClient):
        def _complete(self, **kwargs):
            self.calls += 1
            self.last_kwargs = kwargs
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content=[
                                SimpleNamespace(
                                    type="thinking",
                                    thinking=[SimpleNamespace(type="text", text="let me think...")],
                                ),
                                SimpleNamespace(type="text", text=payload[: len(payload) // 2]),
                                SimpleNamespace(type="text", text=payload[len(payload) // 2 :]),
                            ]
                        )
                    )
                ],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=10),
            )

    settings = make_settings(tmp_path, reasoning_effort="high")
    analyzer = analyzer_with(session, settings, ThinkingClient())
    result = analyzer.analyze_match(vuln, match, asset, decision)
    assert result is not None
    assert result["relevant"] is True
    assert result["http_exploitable"] is False

    response = SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(
                    content=[
                        SimpleNamespace(type="thinking", thinking=[]),
                        SimpleNamespace(type="text", text="abc"),
                    ]
                )
            )
        ]
    )
    assert _message_content(response) == "abc"


def test_reasoning_effort_config_validation(tmp_path):
    def effort(name, value):
        return Settings(sqlite_path=str(tmp_path / name), mistral_reasoning_effort=value)

    assert effort("a.db", "HIGH").mistral_reasoning_effort == "high"
    assert effort("b.db", "").mistral_reasoning_effort is None
    assert effort("c.db", "max").mistral_reasoning_effort == "max"
    assert effort("d.db", "none").mistral_reasoning_effort == "none"
    assert Settings(sqlite_path=str(tmp_path / "e.db")).mistral_reasoning_effort == "high"
    with pytest.raises(ValueError):
        effort("f.db", "invalid")


def test_default_budget_is_doubled(tmp_path):
    assert Settings(sqlite_path=str(tmp_path / "e.db")).ai_daily_token_budget == 400_000


def test_content_hash_is_stable_and_content_addressed():
    h1 = cache.content_hash("match_analysis", "CVE-1", "web-01", "P1", "desc")
    h2 = cache.content_hash("match_analysis", "CVE-1", "web-01", "P1", "desc")
    h3 = cache.content_hash("match_analysis", "CVE-1", "web-01", "P2", "desc")
    assert h1 == h2
    assert h1 != h3
