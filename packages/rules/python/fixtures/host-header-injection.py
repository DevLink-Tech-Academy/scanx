from django.core.mail import send_mail


def reset(request):
    link = "https://" + request.get_host() + "/reset?t=abc"
    send_mail("Reset", "Click " + link, "noreply@example.com", ["u@example.com"])  # expect-finding: py.host-header-injection covers: Django


# Hardened: configured base URL.
def reset_safe(settings):
    send_mail("Reset", "Click " + settings.BASE_URL + "/reset", "noreply@example.com", ["u@example.com"])


# Depth phase 2: Flask-Mail Message with the Host-derived link passed as a keyword.
def flask_reset(mail):
    from flask import request
    from flask_mail import Message
    link = request.host_url + "reset?t=abc"
    msg = Message("Reset", recipients=["u@example.com"], body="Click " + link)  # expect-finding: py.host-header-injection covers: Flask-Mail
    mail.send(msg)


def flask_reset_html(mail):
    from flask import request
    from flask_mail import Message
    link = request.url_root + "reset?t=abc"
    mail.send(Message(subject="Reset", recipients=["u@example.com"], html="<a href='" + link + "'>reset</a>"))  # expect-finding: py.host-header-injection covers: Flask-Mail


# Hardened: the link comes from configuration.
def flask_reset_safe(mail, app):
    from flask_mail import Message
    link = app.config["BASE_URL"] + "/reset?t=abc"
    mail.send(Message("Reset", recipients=["u@example.com"], body="Click " + link, html="<a href='" + link + "'>reset</a>"))
