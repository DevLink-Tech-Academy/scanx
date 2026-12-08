SECRET_KEY = "django-insecure-9f8e7d6c5b4a3"  # expect-finding: py.hardcoded-credential covers: Django settings
DB_PASSWORD = 'hunter2hunter2'  # expect-finding: py.hardcoded-credential covers: module constants


def connect(psycopg2):
    return psycopg2.connect(host="db", user="app", password="Sup3rS3cret!")  # expect-finding: py.hardcoded-credential covers: DB driver arguments


def configure(app):
    app.config["SECRET_KEY"] = "flask-secret-12345"  # expect-finding: py.hardcoded-credential covers: Flask config


# Hardened.
import os
API_KEY = os.environ["API_KEY"]
PASSWORD_FIELD = "password"
# Documentation placeholders (the iac.secret-in-config / rb.hardcoded-credential
# placeholder shape, plus "not supplied / provided / set") are not credentials.
FLASK_SECRET = "your-secret-key-here"
API_KEY_DEFAULT = 'notsupplied'
SMTP_PASSWORD = "not_provided"
API_TOKEN = "NOT_SET"
ADMIN_PASSWORD = "changeme"
STRIPE_API_KEY = "your_api_key"
APP_SECRET = "<secret>"
VAULT_TOKEN = "${TOKEN}"
JWT_SECRET = "xxxxxxxx"
SESSION_SECRET = "example-session-secret"
LDAP_PASSWORD = "%LDAP_PASSWORD%"
# A real value that merely starts with a placeholder word still counts.
BACKUP_PASSWORD = "notsupplied42!"  # expect-finding: py.hardcoded-credential
