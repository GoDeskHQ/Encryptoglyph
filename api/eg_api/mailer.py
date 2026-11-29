"""Outbound mail for operator login codes. SMTP with STARTTLS/SSL, or an outbox dir for tests."""

from __future__ import annotations

import os
import smtplib
import ssl
import time
from email.message import EmailMessage
from pathlib import Path


class MailError(Exception):
    pass


def _secret(path_var: str) -> str:
    path = os.environ.get(path_var, "")
    return Path(path).read_text().strip() if path else ""


def build_code_message(sender: str, to: str, code: str, minutes: int) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = f"Encryptoglyph sign-in code: {code}"
    msg.set_content(
        f"Your Encryptoglyph operator sign-in code is {code}.\n\n"
        f"It expires in {minutes} minutes and works once. If you did not try to sign in, "
        "ignore this email; nobody can sign in without the code.\n"
    )
    msg.add_alternative(
        "<!doctype html><html><body style=\"margin:0;background:#0b1020;font-family:Inter,"
        "Segoe UI,Arial,sans-serif;color:#e8ecf8\"><table role=\"presentation\" width=\"100%\" "
        "style=\"padding:32px 0\"><tr><td align=\"center\"><table role=\"presentation\" width=\"440\" "
        "style=\"background:rgba(255,255,255,0.06);border:1px solid rgba(255,255,255,0.14);"
        "border-radius:18px;padding:32px\"><tr><td><div style=\"font-size:13px;letter-spacing:.12em;"
        "text-transform:uppercase;color:#9fb0dd\">Encryptoglyph</div><h1 style=\"font-size:20px;"
        "margin:12px 0 20px\">Your sign-in code</h1><div style=\"font-size:34px;font-weight:700;"
        f"letter-spacing:.32em;padding:14px 0\">{code}</div><p style=\"color:#b9c3e6;font-size:14px;"
        f"line-height:1.5\">It expires in {minutes} minutes and works once. If you did not try to "
        "sign in, ignore this email.</p></td></tr></table></td></tr></table></body></html>",
        subtype="html",
    )
    return msg


def send(msg: EmailMessage) -> None:
    outbox = os.environ.get("EG_MAIL_OUTBOX_DIR", "")
    if outbox:
        Path(outbox).mkdir(parents=True, exist_ok=True)
        name = f"{time.time_ns()}.eml"
        (Path(outbox) / name).write_bytes(bytes(msg))
        return
    host = os.environ.get("EG_SMTP_HOST", "")
    if not host:
        raise MailError("mail is not configured")
    port = int(os.environ.get("EG_SMTP_PORT", "587"))
    user = os.environ.get("EG_SMTP_USER", "")
    password = _secret("EG_SMTP_PASSWORD_FILE")
    ctx = ssl.create_default_context()
    try:
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, context=ctx, timeout=15)
        else:
            server = smtplib.SMTP(host, port, timeout=15)
            server.starttls(context=ctx)
        with server:
            if user:
                server.login(user, password)
            server.send_message(msg)
    except (smtplib.SMTPException, OSError):
        raise MailError("mail send failed") from None
