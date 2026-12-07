"""Email channel: STARTTLS (587) vs implicit TLS (2465) selection."""

import smtplib

from cti.config import Settings
from cti.notify import email as email_channel


def make_settings(**kw) -> Settings:
    base = dict(
        sqlite_path="/tmp/test-email.db",
        smtp_host="smtp.example.com",
        smtp_port=587,
        smtp_user="user",
        smtp_password="pass",
        email_from="noreply@example.com",
        email_to=["oncall@example.com"],
    )
    base.update(kw)
    return Settings(**base)


class FakeSMTP:
    calls: list = []

    def __init__(self, host, port, timeout=None):
        self.calls.append(("init", host, port))

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self):
        self.calls.append("starttls")

    def login(self, user, password):
        self.calls.append(("login", user))

    def sendmail(self, frm, to, msg):
        self.calls.append(("send", frm))


def _fail(*args, **kwargs):
    raise AssertionError("unexpected SMTP class")


def test_starttls_on_587_by_default(monkeypatch):
    FakeSMTP.calls = []
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _fail)
    email_channel.send_email(make_settings(), "subject", "body")
    assert ("init", "smtp.example.com", 587) in FakeSMTP.calls
    assert "starttls" in FakeSMTP.calls
    assert ("login", "user") in FakeSMTP.calls
    assert ("send", "noreply@example.com") in FakeSMTP.calls


def test_implicit_tls_on_2465_when_secure(monkeypatch):
    FakeSMTP.calls = []
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    monkeypatch.setattr(smtplib, "SMTP", _fail)
    email_channel.send_email(make_settings(smtp_port=2465, smtp_secure=True), "s", "b")
    assert ("init", "smtp.example.com", 2465) in FakeSMTP.calls
    assert "starttls" not in FakeSMTP.calls
    assert ("send", "noreply@example.com") in FakeSMTP.calls


def test_send_email_returns_a_message_id(monkeypatch):
    # Issue #41: MIMEText does not set Message-ID by itself; send_email must
    # mint one so callers can report a real id instead of "skipped" + "".
    sent_messages: list[str] = []

    class CapturingSMTP(FakeSMTP):
        def sendmail(self, frm, to, msg):
            super().sendmail(frm, to, msg)
            sent_messages.append(msg)

    monkeypatch.setattr(smtplib, "SMTP", CapturingSMTP)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _fail)
    message_id = email_channel.send_email(make_settings(), "subject", "body")
    assert message_id
    assert message_id.startswith("<") and message_id.endswith(">")
    assert "@example.com>" in message_id  # domain taken from email_from
    assert f"Message-ID: {message_id}" in sent_messages[0]
