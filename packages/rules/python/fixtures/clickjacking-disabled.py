from django.views.decorators.clickjacking import xframe_options_exempt

X_FRAME_OPTIONS = "ALLOWALL"  # expect-finding: py.clickjacking-disabled covers: Django


@xframe_options_exempt  # expect-finding: py.clickjacking-disabled covers: Django
def embeddable(request):
    return None


# Hardened.
def normal(request):
    return None


# Depth phase 2: Flask-Talisman with the X-Frame-Options header switched off.
def talisman_off(app):
    from flask_talisman import Talisman
    Talisman(app, force_https=True, frame_options=None)  # expect-finding: py.clickjacking-disabled covers: Flask-Talisman


# Hardened: Talisman's default (SAMEORIGIN) and an explicit DENY, with or without a CSP.
def talisman_on(app):
    from flask_talisman import Talisman
    Talisman(app)
    Talisman(app, frame_options="DENY")
    Talisman(app, content_security_policy={"default-src": "'self'"})
