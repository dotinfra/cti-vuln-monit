"""SMS channel (FR-6): Free Mobile "Notifications par SMS" by default, generic gateway fallback.

Free Mobile API (undocumented but stable since 2014), verified against community docs:
- POST/GET https://smsapi.free-mobile.fr/sendmsg with params user, pass, msg
- delivers only to the subscriber's own line; the option must be activated
  in the subscriber account ("Gérer mes options") to obtain the API key
- status codes: 200 sent, 400 missing parameter, 402 rate limited,
  403 wrong credentials or option not activated, 500 server error

The generic provider keeps a Twilio-compatible HTTP POST gateway for portability.
"""

from __future__ import annotations

import logging
import uuid

import httpx

from ..config import Settings

logger = logging.getLogger(__name__)

FREE_MOBILE_ENDPOINT = "https://smsapi.free-mobile.fr/sendmsg"


class SmsError(Exception):
    """SMS send failure with an operator-facing message and a retryable flag.

    status_code carries the provider HTTP status (402/403/...) so the API can
    report a client-safe error (type + status) without echoing str(exc), which
    may embed the request URL — including the API key in the query string.
    """

    def __init__(self, message: str, retryable: bool = False, status_code: int | None = None):
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code


def _send_free_mobile(settings: Settings, body: str) -> str:
    params = {
        "user": settings.sms_user,
        "pass": settings.sms_password,
        "msg": body[:480],
    }
    with httpx.Client(timeout=10) as client:
        response = client.post(settings.sms_free_endpoint, params=params)
        if response.status_code == 402:
            raise SmsError(
                "Free Mobile SMS rate limited (402): quota exceeded, "
                "retry scheduled; check the email fallback",
                retryable=True,
                status_code=402,
            )
        if response.status_code == 403:
            raise SmsError(
                "Free Mobile SMS rejected (403): wrong credentials or the "
                "'Notifications par SMS' option is not activated on the "
                "subscription (Gérer mes options)",
                retryable=False,
                status_code=403,
            )
        response.raise_for_status()
    # The Free Mobile API answers 200 without any message identifier (issue
    # #41): mint a local correlation id instead of the "sent" placeholder.
    logger.info("SMS sent via Free Mobile API")
    return f"free-{uuid.uuid4().hex}"


def _send_generic(settings: Settings, body: str) -> str:
    payload = {
        "to": settings.sms_to,
        "from": settings.sms_from or "cti-vuln-monit",
        "text": body[:480],
    }
    auth = None
    if settings.sms_user:
        auth = (settings.sms_user, settings.sms_password or "")
    with httpx.Client(timeout=10) as client:
        response = client.post(settings.sms_base_url, json=payload, auth=auth)
        response.raise_for_status()
        data = response.json()
    provider_id = "sent"
    if isinstance(data, dict):
        for key in ("sid", "id", "message_id", "messageId"):
            if data.get(key):
                provider_id = str(data[key])
                break
    logger.info("SMS sent via generic gateway")
    return provider_id


def send_sms(settings: Settings, body: str) -> str | None:
    """Send an SMS. Returns a provider id, or None when the channel is unconfigured."""
    provider = (settings.sms_provider or "free").lower()
    if provider == "generic":
        if not settings.sms_base_url or not settings.sms_to:
            logger.info("SMS gateway not configured, skipping SMS")
            return None
        return _send_generic(settings, body)
    if not settings.sms_user or not settings.sms_password:
        logger.info("Free Mobile SMS not configured, skipping SMS")
        return None
    return _send_free_mobile(settings, body)
