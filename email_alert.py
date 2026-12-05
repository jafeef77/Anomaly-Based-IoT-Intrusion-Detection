"""SMTP alert helper. Configure credentials with environment variables."""
import os
import smtplib
import ssl
from datetime import datetime
from email.message import EmailMessage


def send_email(attack_type):
    sender = os.getenv("IDS_EMAIL_SENDER")
    recipient = os.getenv("IDS_EMAIL_RECIPIENT")
    app_password = os.getenv("IDS_EMAIL_APP_PASSWORD")

    missing = [
        name for name, value in (
            ("IDS_EMAIL_SENDER", sender),
            ("IDS_EMAIL_RECIPIENT", recipient),
            ("IDS_EMAIL_APP_PASSWORD", app_password),
        ) if not value
    ]
    if missing:
        raise RuntimeError("Email alert not configured. Missing: " + ", ".join(missing))

    message = EmailMessage()
    message["Subject"] = "IoT IDS Alert"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "Potential intrusion detected\n\n"
        f"Alert: {attack_type}\n"
        f"Time: {datetime.now().astimezone().isoformat(timespec='seconds')}\n"
        "Device: IoT IDS monitor\n"
    )

    context = ssl.create_default_context()
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=15) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(sender, app_password)
        server.send_message(message)
