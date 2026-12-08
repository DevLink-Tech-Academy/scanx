import jinja2
from jinja2 import Environment


def make():
    return Environment(loader=None, autoescape=False)  # expect-finding: py.autoescape-disabled covers: Jinja2


def make2():
    return jinja2.Environment(autoescape=False)  # expect-finding: py.autoescape-disabled


# Hardened.
def make_safe():
    return Environment(autoescape=True)


# Depth phase 5: Django templates.
def make_django():
    return Engine(dirs=["templates"], autoescape=False)  # expect-finding: py.autoescape-disabled covers: Django templates


TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "OPTIONS": {
            "context_processors": [],
            "autoescape": False,  # expect-finding: py.autoescape-disabled covers: Django templates
        },
    },
]

PROD_TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "OPTIONS": {"autoescape": True, "context_processors": []},
    },
]


def make_django_safe():
    return Engine(dirs=["templates"])
