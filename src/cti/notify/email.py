"""Email channel (FR-6): SMTP with STARTTLS, used for P1 and the daily digest."""

from __future__ import annotations

import logging
import smtplib
from email.mime.text import MIMEText
from email.utils import make_msgid

from ..config import Settings

logger = logging.getLogger(__name__)


def send_email(settings: Settings, subject: str, body: str) -> str | None:
    """Send an email to the configured recipients. Returns a message id, or None if unconfigured."""
    if not settings.smtp_host or not settings.email_to:
        logger.info("SMTP not configured, skipping email")
        return None
    message = MIMEText(body, "plain", "utf-8")
    message["Subject"] = subject
    message["From"] = settings.email_from
    message["To"] = ", ".join(settings.email_to)
    # MIMEText does not set a Message-ID by itself (issue #41): generate one so
    # the caller can report a real provider message id instead of an empty one.
    domain = settings.email_from.partition("@")[2] or None
    message["Message-ID"] = make_msgid(domain=domain)
    smtp_cls = smtplib.SMTP_SSL if settings.smtp_secure else smtplib.SMTP
    with smtp_cls(settings.smtp_host, settings.smtp_port, timeout=15) as smtp:
        smtp.ehlo()
        if not settings.smtp_secure:
            try:
                smtp.starttls()
                smtp.ehlo()
            except smtplib.SMTPNotSupportedError:
                pass
        if settings.smtp_user and settings.smtp_password:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.sendmail(settings.email_from, settings.email_to, message.as_string())
    logger.info("email sent: %s", subject)
    return message["Message-ID"]
