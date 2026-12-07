"""SMS channel tests (FR-6): Free Mobile API default provider, generic gateway fallback."""

import httpx
import pytest
import respx

from cti.config import Settings
from cti.notify.sms import FREE_MOBILE_ENDPOINT, SmsError, send_sms


def test_sms_skipped_when_unconfigured():
    settings = Settings(sms_provider="free")
    assert send_sms(settings, "hello") is None


@respx.mock
def test_free_mobile_success():
    settings = Settings(sms_provider="free", sms_user="12345678", sms_password="api-key")
    route = respx.post(FREE_MOBILE_ENDPOINT).mock(return_value=httpx.Response(200))
    # Issue #41: the Free Mobile API returns no message id, so the channel
    # mints a unique local correlation id instead of the "sent" placeholder.
    message_id = send_sms(settings, "[P0] CVE-2026-109618 on web-01")
    assert message_id and message_id != "sent"
    assert message_id.startswith("free-")
    assert send_sms(settings, "again") != message_id  # unique per send
    assert route.called
    url = str(route.calls.last.request.url)
    assert "user=12345678" in url
    assert "pass=api-key" in url
    assert "msg=" in url


@respx.mock
def test_free_mobile_rejects_wrong_credentials():
    settings = Settings(sms_provider="free", sms_user="12345678", sms_password="bad")
    respx.post(FREE_MOBILE_ENDPOINT).mock(return_value=httpx.Response(403))
    # Since issue #9: a 403 raises SmsError with an operator-facing message
    # (wrong key or option not activated), not a bare HTTPStatusError.
    with pytest.raises(SmsError) as exc_info:
        send_sms(settings, "hello")
    assert exc_info.value.retryable is False
    assert "option is not activated" in str(exc_info.value)


@respx.mock
def test_generic_gateway_still_supported():
    settings = Settings(
        sms_provider="generic",
        sms_base_url="https://sms.example.com/messages",
        sms_user="user",
        sms_password="pass",
        sms_from="cti",
        sms_to="+33612345678",
    )
    route = respx.post("https://sms.example.com/messages").mock(
        return_value=httpx.Response(200, json={"sid": "SM123"})
    )
    assert send_sms(settings, "hello") == "SM123"
    assert route.called
