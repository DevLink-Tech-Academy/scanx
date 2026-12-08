# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only its own route rule)
# Final review M2: django-axes locks out repeated login failures project-wide
# (its middleware / authentication backend in settings), so the login view is not reported.
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    'axes.middleware.AxesMiddleware',
]
AUTHENTICATION_BACKENDS = [
    "axes.backends.AxesStandaloneBackend",
    "django.contrib.auth.backends.ModelBackend",
]


@require_POST
def login_view(request):
    return 1
